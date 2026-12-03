import { randomUUID } from "node:crypto";
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, rmdir, unlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const PLUGIN_DIRECTORY_NAME = "silmaril-firewall";
const LOCK_DIRECTORY_NAME = `.${PLUGIN_DIRECTORY_NAME}-install-lock`;
const CLAIM_PREFIX = `.${PLUGIN_DIRECTORY_NAME}-install-claim-`;
const STAGING_PREFIX = `.${PLUGIN_DIRECTORY_NAME}-staging-`;
const BACKUP_PREFIX = `.${PLUGIN_DIRECTORY_NAME}-previous-`;
const DISCARD_PREFIX = `.${PLUGIN_DIRECTORY_NAME}-discarded-`;
const RECOVERY_RACES = new Set(["ENOENT", "ENOTEMPTY", "EEXIST"]);
const LOCK_OWNER_PATTERN = /^owner-([1-9][0-9]*)-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const LOCK_POLL_MS = 25;
const LOCK_TIMEOUT_MS = 30_000;
const PORTABLE_HOOK_COMMAND = 'node "$CURSOR_PLUGIN_ROOT/dist/cursor-hook.js"';
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export async function installLocalPlugin({
  sourceRoot = repoRoot,
  localPluginsRoot = path.join(os.homedir(), ".cursor", "plugins", "local"),
} = {}) {
  const packageManifest = JSON.parse(await readFile(path.join(sourceRoot, "package.json"), "utf8"));
  const packageEntries = ["package.json", ...packageManifest.files];
  const target = path.resolve(localPluginsRoot, PLUGIN_DIRECTORY_NAME);

  await mkdir(localPluginsRoot, { recursive: true });
  const release = await acquireInstallLock(localPluginsRoot);
  try {
    await recoverInterruptedReplacements(localPluginsRoot, target);
    await replacePlugin(sourceRoot, packageEntries, localPluginsRoot, target);
    return target;
  } finally {
    await release();
  }
}

async function acquireInstallLock(localPluginsRoot) {
  const lock = path.join(localPluginsRoot, LOCK_DIRECTORY_NAME);
  const owner = `owner-${process.pid}-${randomUUID()}`;
  const claim = await mkdtemp(path.join(localPluginsRoot, `${CLAIM_PREFIX}${process.pid}-`));
  const deadline = performance.now() + LOCK_TIMEOUT_MS;
  let acquired = false;
  try {
    await writeFile(path.join(claim, owner), `${process.pid}\n`, { flag: "wx" });
    while (true) {
      try {
        // The atomic rename can replace an empty lock directory, but never a live, non-empty one.
        await rename(claim, lock);
        acquired = true;
        return () => removeLockOwner(lock, owner);
      } catch (error) {
        const code = error?.code;
        // Windows can report access denied when the rename destination is already a directory.
        const windowsCollision = process.platform === "win32" && (code === "EPERM" || code === "EACCES");
        if (!RECOVERY_RACES.has(code) && !windowsCollision) throw error;
      }

      await recoverInstallLock(lock);
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw new Error(`Timed out waiting for the local plugin install lock: ${lock}`);
      await delay(Math.min(LOCK_POLL_MS, remaining));
    }
  } finally {
    if (!acquired) await rm(claim, { recursive: true, force: true });
  }
}

async function recoverInstallLock(lock) {
  let names;
  try {
    names = await readdir(lock);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  if (names.length === 0) {
    await removeLockOwner(lock);
  } else if (names.length === 1) {
    const [owner] = names;
    const match = LOCK_OWNER_PATTERN.exec(owner);
    if (match && exitedPid(match[1])) await removeLockOwner(lock, owner);
  }
}

async function removeLockOwner(lock, owner) {
  if (owner !== undefined) {
    try {
      await unlink(path.join(lock, owner));
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }
  }
  // Another installer may have acquired the lock since unlink. Never remove its marker.
  try {
    await rmdir(lock);
  } catch (error) {
    if (!RECOVERY_RACES.has(error?.code)) throw error;
  }
}

async function replacePlugin(sourceRoot, packageEntries, localPluginsRoot, target) {
  const backup = path.join(localPluginsRoot, `${BACKUP_PREFIX}${randomUUID()}`);
  const staging = await mkdtemp(path.join(localPluginsRoot, `${STAGING_PREFIX}${process.pid}-`));
  let movedExisting = false;

  try {
    for (const entry of packageEntries) {
      const source = confinedPath(sourceRoot, entry);
      const destination = path.join(staging, entry);
      await mkdir(path.dirname(destination), { recursive: true });
      await cp(source, destination, { recursive: true, errorOnExist: true, force: false });
    }
    await rejectSymbolicLinks(staging);
    await rewriteLocalHookCommands(staging, target);

    if (await exists(target)) {
      await rename(target, backup);
      movedExisting = true;
    }
    await rename(staging, target);
    if (movedExisting) await rm(backup, { recursive: true, force: true });
  } catch (error) {
    try {
      if (movedExisting && !(await exists(target)) && await exists(backup)) {
        await rename(backup, target);
      }
    } finally {
      await rm(staging, { recursive: true, force: true });
    }
    throw error;
  }
}

async function recoverInterruptedReplacements(localPluginsRoot, target) {
  const names = await readdir(localPluginsRoot);
  const backups = (await Promise.all(names
    .filter((name) => name.startsWith(BACKUP_PREFIX))
    .map(async (name) => {
      const backup = path.join(localPluginsRoot, name);
      const metadata = await presentMetadata(backup);
      return metadata && { backup, changed: metadata.ctimeMs };
    })))
    .filter(Boolean)
    .sort((left, right) => right.changed - left.changed)
    .map(({ backup }) => backup);
  let restored;
  for (const backup of backups) {
    if (await exists(target)) break;
    try {
      await rename(backup, target);
      restored = backup;
    } catch (error) {
      if (!RECOVERY_RACES.has(error?.code)) throw error;
    }
  }
  const leftovers = [
    ...backups.filter((backup) => backup !== restored),
    ...names.filter((name) => orphanedDirectory(name, STAGING_PREFIX) || orphanedDirectory(name, CLAIM_PREFIX))
      .map((name) => path.join(localPluginsRoot, name)),
    ...names.filter((name) => name.startsWith(DISCARD_PREFIX)).map((name) => path.join(localPluginsRoot, name)),
  ];
  for (const leftover of leftovers) await discard(localPluginsRoot, leftover);
}

function orphanedDirectory(name, prefix) {
  if (!name.startsWith(prefix)) return false;
  const match = /^([1-9][0-9]*)-[a-zA-Z0-9]{6}$/.exec(name.slice(prefix.length));
  return match !== null && exitedPid(match[1]);
}

function exitedPid(value) {
  const pid = Number(value);
  if (!Number.isInteger(pid) || pid > 0x7fffffff) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return error?.code === "ESRCH";
  }
}

async function discard(localPluginsRoot, leftover) {
  const claimed = path.join(localPluginsRoot, `${DISCARD_PREFIX}${randomUUID()}`);
  try {
    await rename(leftover, claimed);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  await rm(claimed, { recursive: true, force: true });
}

async function rewriteLocalHookCommands(staging, target) {
  const manifestPath = path.join(staging, "hooks", "hooks.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  let rewritten = 0;
  for (const entries of Object.values(manifest.hooks ?? {})) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (entry?.command !== PORTABLE_HOOK_COMMAND) continue;
      entry.command = `node ${shellQuote(path.join(target, "dist", "cursor-hook.js"))}`;
      rewritten += 1;
    }
  }
  if (rewritten === 0) {
    throw new Error("Packaged plugin contains no portable hook commands");
  }
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
}

function shellQuote(value) {
  return `'${value.replaceAll("'", `'\"'\"'`)}'`;
}

function confinedPath(root, entry) {
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(resolvedRoot, entry);
  if (resolved === resolvedRoot || !resolved.startsWith(`${resolvedRoot}${path.sep}`)) {
    throw new Error(`Package entry escapes source root: ${entry}`);
  }
  return resolved;
}

async function rejectSymbolicLinks(root) {
  const pending = [root];
  while (pending.length > 0) {
    const current = pending.pop();
    const metadata = await lstat(current);
    if (metadata.isSymbolicLink()) throw new Error(`Packaged plugin contains a symbolic link: ${current}`);
    if (!metadata.isDirectory()) continue;
    const children = await readdir(current);
    pending.push(...children.map((child) => path.join(current, child)));
  }
}

async function presentMetadata(candidate) {
  try {
    return await lstat(candidate);
  } catch (error) {
    if (error?.code === "ENOENT") return undefined;
    throw error;
  }
}

async function exists(candidate) {
  return await presentMetadata(candidate) !== undefined;
}

async function isDirectInvocation() {
  if (typeof import.meta.main === "boolean") return import.meta.main;
  if (!process.argv[1] || !await exists(process.argv[1])) return false;
  return await realpath(process.argv[1]) === await realpath(fileURLToPath(import.meta.url));
}

if (await isDirectInvocation()) {
  const destination = await installLocalPlugin();
  process.stdout.write(`Installed Silmaril Firewall at ${destination}\n`);
}
