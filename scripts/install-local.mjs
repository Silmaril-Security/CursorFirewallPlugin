import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, rmdir, unlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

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
const IDENTITY_RECHECK_MS = 1_000;
const IDENTITY_LOOKUP_TIMEOUT_MS = 5_000;
const execFileAsync = promisify(execFile);
const PORTABLE_HOOK_COMMAND = 'node "$CURSOR_PLUGIN_ROOT/dist/cursor-hook.js"';
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export async function installLocalPlugin({
  sourceRoot = repoRoot,
  localPluginsRoot = path.join(os.homedir(), ".cursor", "plugins", "local"),
  processStartIdentity = lookupProcessStartIdentity,
  platform = process.platform,
  lockTimeoutMs = LOCK_TIMEOUT_MS,
  removeBackup = (backup) => rm(backup, { recursive: true, force: true }),
  reportWarning = (message) => console.warn(message),
} = {}) {
  const packageManifest = JSON.parse(await readFile(path.join(sourceRoot, "package.json"), "utf8"));
  const packageEntries = ["package.json", ...packageManifest.files];
  const target = path.resolve(localPluginsRoot, PLUGIN_DIRECTORY_NAME);

  await mkdir(localPluginsRoot, { recursive: true });
  const release = await acquireInstallLock(localPluginsRoot, processStartIdentity, lockTimeoutMs);
  try {
    await recoverInterruptedReplacements(localPluginsRoot, target, reportWarning);
    await replacePlugin(sourceRoot, packageEntries, localPluginsRoot, target, platform, removeBackup, reportWarning);
    return target;
  } finally {
    await release();
  }
}

async function acquireInstallLock(localPluginsRoot, lookup, lockTimeoutMs) {
  const lock = path.join(localPluginsRoot, LOCK_DIRECTORY_NAME);
  const owner = `owner-${process.pid}-${randomUUID()}`;
  const deadline = performance.now() + lockTimeoutMs;
  const claim = await mkdtemp(path.join(localPluginsRoot, `${CLAIM_PREFIX}${process.pid}-`));
  const verifiedOwners = new Map();
  let acquired = false;
  try {
    // The marker is complete before the claim directory is atomically published as the lock.
    // Without an identity the marker stays PID-only, which recovery treats conservatively.
    const identity = await safeIdentity(lookup, process.pid, deadline);
    await writeFile(path.join(claim, owner), identity ? `${process.pid}\n${identity}\n` : `${process.pid}\n`, { flag: "wx" });
    while (true) {
      requireLockBudget(deadline, lock);
      try {
        // The atomic rename can replace an empty lock directory, but never a live, non-empty one.
        // Await it without a timeout: abandoning an in-flight rename could leave an unowned live lock.
        await rename(claim, lock);
        acquired = true;
        return () => removeLockOwner(lock, owner);
      } catch (error) {
        const code = error?.code;
        // Windows can report access denied when the rename destination is already a directory.
        const windowsCollision = process.platform === "win32" && (code === "EPERM" || code === "EACCES");
        if (!RECOVERY_RACES.has(code) && !windowsCollision) throw error;
      }

      requireLockBudget(deadline, lock);
      await recoverInstallLock(lock, lookup, verifiedOwners, deadline);
      const remaining = requireLockBudget(deadline, lock);
      await delay(Math.min(LOCK_POLL_MS, remaining));
    }
  } finally {
    if (!acquired) await rm(claim, { recursive: true, force: true });
  }
}

async function recoverInstallLock(lock, lookup, verifiedOwners, deadline) {
  let names;
  try {
    names = await readdir(lock);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  requireLockBudget(deadline, lock);
  if (names.length === 0) {
    await removeLockOwner(lock);
  } else if (names.length === 1) {
    const [owner] = names;
    const match = LOCK_OWNER_PATTERN.exec(owner);
    if (match && await lockOwnerExited(lock, owner, match[1], lookup, verifiedOwners, deadline)) {
      await removeLockOwner(lock, owner);
    }
  }
}

async function lockOwnerExited(lock, owner, pidText, lookup, verifiedOwners, deadline) {
  if (exitedPid(pidText)) return true;
  let content;
  try {
    content = await readFile(path.join(lock, owner), "utf8");
  } catch {
    return false;
  }
  const [markerPid, recorded] = content.split("\n");
  // Legacy PID-only markers, and markers that disagree with their name, are never reclaimed on a live PID.
  if (markerPid !== pidText || !recorded) return false;
  const verifiedAt = verifiedOwners.get(owner);
  if (verifiedAt !== undefined && performance.now() - verifiedAt < IDENTITY_RECHECK_MS) return false;
  requireLockBudget(deadline, lock);
  const current = await safeIdentity(lookup, Number(pidText), deadline);
  verifiedOwners.set(owner, performance.now());
  if (current === undefined) return false;
  const scheme = recorded.slice(0, recorded.indexOf(":") + 1);
  // Identities from different lookup methods are not comparable, so they never prove a different process.
  return scheme !== "" && current.startsWith(scheme) && current !== recorded;
}

async function safeIdentity(lookup, pid, deadline = performance.now() + IDENTITY_LOOKUP_TIMEOUT_MS) {
  const remaining = deadline - performance.now();
  if (remaining <= 0) return undefined;
  const timeoutMs = Math.min(IDENTITY_LOOKUP_TIMEOUT_MS, Math.max(1, Math.ceil(remaining)));
  const controller = new AbortController();
  let timeout;
  try {
    const lookupResult = Promise.resolve().then(() => lookup(pid, {
      signal: controller.signal,
      timeoutMs,
    }));
    const identity = await Promise.race([
      lookupResult,
      new Promise((resolve) => {
        timeout = setTimeout(resolve, timeoutMs);
      }),
    ]);
    return typeof identity === "string" && /^[^:\r\n]+:[^\r\n]+$/.test(identity) ? identity : undefined;
  } catch {
    return undefined;
  } finally {
    clearTimeout(timeout);
    controller.abort();
  }
}

function requireLockBudget(deadline, lock) {
  const remaining = deadline - performance.now();
  if (remaining <= 0) throw new Error(`Timed out waiting for the local plugin install lock: ${lock}`);
  return remaining;
}

// Returns an opaque "scheme:value" start identity for a live process, or undefined when it cannot be read.
export async function lookupProcessStartIdentity(pid, {
  signal,
  timeoutMs = IDENTITY_LOOKUP_TIMEOUT_MS,
} = {}) {
  if (!Number.isInteger(pid) || pid <= 0 || pid > 0x7fffffff) return undefined;
  try {
    if (process.platform === "win32") {
      const { stdout } = await execFileAsync("powershell.exe", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `(Get-Process -Id ${pid} -ErrorAction Stop).StartTime.ToUniversalTime().Ticks`,
      ], { signal, timeout: timeoutMs, windowsHide: true });
      const ticks = stdout.trim();
      return /^[0-9]+$/.test(ticks) ? `win32-start:${ticks}` : undefined;
    }
    const { stdout } = await execFileAsync("ps", ["-o", "lstart=", "-p", String(pid)], {
      env: { ...process.env, LC_ALL: "C", TZ: "UTC" },
      signal,
      timeout: timeoutMs,
    });
    const started = stdout.trim().replace(/\s+/g, " ");
    return started === "" ? undefined : `ps-lstart:${started}`;
  } catch {
    return undefined;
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

async function replacePlugin(sourceRoot, packageEntries, localPluginsRoot, target, platform, removeBackup, reportWarning) {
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
    await rewriteLocalHookCommands(staging, target, platform);

    if (await exists(target)) {
      await rename(target, backup);
      movedExisting = true;
    }
    await rename(staging, target);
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

  if (movedExisting) {
    await cleanupWithWarning(
      () => removeBackup(backup),
      reportWarning,
      `Installed Silmaril Firewall at ${target}, but cleanup of previous installation ${backup} failed`,
    );
  }
}

async function cleanupWithWarning(cleanup, reportWarning, message) {
  try {
    await cleanup();
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    try {
      await reportWarning(`${message}: ${detail}`);
    } catch {
      // A warning sink must not turn obsolete cleanup into a failed install.
    }
  }
}

async function recoverInterruptedReplacements(localPluginsRoot, target, reportWarning) {
  const names = await readdir(localPluginsRoot);
  let hasActiveInstallation = await exists(target);
  let restored;

  if (!hasActiveInstallation) {
    const backups = (await Promise.all(names
      .filter((name) => name.startsWith(BACKUP_PREFIX))
      .map(async (name) => {
        const backup = path.join(localPluginsRoot, name);
        const metadata = await presentMetadata(backup);
        return metadata && { backup, changed: metadata.ctimeMs };
      })))
      .filter(Boolean)
      .sort((left, right) => right.changed - left.changed);
    for (const { backup } of backups) {
      hasActiveInstallation = await exists(target);
      if (hasActiveInstallation) break;
      try {
        await rename(backup, target);
        restored = backup;
        hasActiveInstallation = true;
        break;
      } catch (error) {
        if (!RECOVERY_RACES.has(error?.code)) throw error;
      }
    }
  }

  for (const name of names) {
    const obsolete = name.startsWith(BACKUP_PREFIX) || name.startsWith(DISCARD_PREFIX);
    if (!obsolete && !orphanedDirectory(name, STAGING_PREFIX) && !orphanedDirectory(name, CLAIM_PREFIX)) continue;
    const leftover = path.join(localPluginsRoot, name);
    if (leftover === restored) continue;

    if (hasActiveInstallation && obsolete) {
      await cleanupWithWarning(
        () => discard(localPluginsRoot, leftover),
        reportWarning,
        `Cleanup of obsolete installation ${leftover} failed`,
      );
    } else {
      await discard(localPluginsRoot, leftover);
    }
  }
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

async function rewriteLocalHookCommands(staging, target, platform) {
  const manifestPath = path.join(staging, "hooks", "hooks.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  let rewritten = 0;
  for (const entries of Object.values(manifest.hooks ?? {})) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (entry?.command !== PORTABLE_HOOK_COMMAND) continue;
      entry.command = renderHookCommand(path.join(target, "dist", "cursor-hook.js"), platform);
      rewritten += 1;
    }
  }
  if (rewritten === 0) {
    throw new Error("Packaged plugin contains no portable hook commands");
  }
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
}

// Windows hooks run under PowerShell, which doubles quote characters inside single-quoted strings.
// PowerShell also treats the typographic single quotes U+2018 to U+201B as quote characters.
export function renderHookCommand(scriptPath, platform = process.platform) {
  return `node ${platform === "win32" ? powerShellQuote(scriptPath) : shellQuote(scriptPath)}`;
}

function powerShellQuote(value) {
  return `'${value.replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&")}'`;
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
