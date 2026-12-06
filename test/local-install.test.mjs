import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import { lstat, mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, unlink, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { installLocalPlugin, lookupProcessStartIdentity, renderHookCommand } from "../scripts/install-local.mjs";
import { withMockClassifier } from "./mock-classifier.mjs";

const sourceRoot = fileURLToPath(new URL("..", import.meta.url));
const execFileAsync = promisify(execFile);

function runPackagedCommand(command, input, options) {
  return new Promise((resolve, reject) => {
    const processOptions = { ...options, stdio: ["pipe", "pipe", "pipe"] };
    const child = process.platform === "win32"
      ? spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], processOptions)
      : spawn(command, { ...processOptions, shell: true });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`packaged hook exited ${code}: ${stderr}`));
    });
    child.stdin.end(JSON.stringify(input));
  });
}

test("running the installer through a directory alias installs the packaged hook", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-cli-install-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const alias = path.join(root, "checkout");
  await symlink(sourceRoot, alias, "dir");
  execFileSync(process.execPath, [path.join(alias, "scripts", "install-local.mjs")], {
    env: { ...process.env, HOME: root, USERPROFILE: root },
  });
  const installed = path.join(root, ".cursor", "plugins", "local", "silmaril-firewall");
  assert.deepEqual(
    await readFile(path.join(installed, "dist", "cursor-hook.js")),
    await readFile(path.join(sourceRoot, "dist", "cursor-hook.js")),
  );
});

test("local installer creates a lean non-symlinked Cursor plugin", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-install-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const destination = await installLocalPlugin({ sourceRoot, localPluginsRoot: root });

  assert.equal((await lstat(destination)).isDirectory(), true);
  assert.equal((await lstat(destination)).isSymbolicLink(), false);
  assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
  assert.equal((await stat(path.join(destination, ".cursor-plugin", "plugin.json"))).isFile(), true);
  await assert.rejects(stat(path.join(destination, "node_modules")), { code: "ENOENT" });
  await assert.rejects(stat(path.join(destination, "src")), { code: "ENOENT" });
  await assert.rejects(stat(path.join(destination, "test")), { code: "ENOENT" });
});

test("local installer replaces an out-of-tree symlink without touching its source", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-symlink-install-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const linkedSource = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-linked-source-"));
  t.after(() => rm(linkedSource, { recursive: true, force: true }));
  const sentinel = path.join(linkedSource, "sentinel.txt");
  await writeFile(sentinel, "preserved", "utf8");
  const destination = path.join(root, "silmaril-firewall");
  await symlink(linkedSource, destination, "dir");

  await installLocalPlugin({ sourceRoot, localPluginsRoot: root });

  assert.equal((await lstat(destination)).isDirectory(), true);
  assert.equal((await lstat(destination)).isSymbolicLink(), false);
  assert.equal(await readFile(sentinel, "utf8"), "preserved");
});

async function writeLockOwner(root, pid, identity) {
  const lock = path.join(root, ".silmaril-firewall-install-lock");
  await mkdir(lock);
  const marker = path.join(lock, `owner-${pid}-${randomUUID()}`);
  await writeFile(marker, identity === undefined ? `${pid}\n` : `${pid}\n${identity}\n`);
  return marker;
}

function exitedChildPid() {
  return execFileSync(process.execPath, ["-p", "process.pid"], { encoding: "utf8" }).trim();
}

test("overlapping CLI replacements wait for the live lock and leave one complete plugin", async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-overlapping-install-"));
  const installs = [];
  t.after(async () => {
    for (const { child } of installs) child.kill();
    await Promise.allSettled(installs);
    await rm(home, { recursive: true, force: true });
  });
  const root = path.join(home, ".cursor", "plugins", "local");
  const destination = path.join(root, "silmaril-firewall");
  await mkdir(destination, { recursive: true });
  const previous = path.join(destination, "previous.txt");
  await writeFile(previous, "installed version");
  const backup = path.join(root, ".silmaril-firewall-previous-interrupted");
  await mkdir(backup);
  const marker = await writeLockOwner(root, process.pid);
  for (let index = 0; index < 6; index += 1) {
    installs.push(execFileAsync(process.execPath, [path.join(sourceRoot, "scripts", "install-local.mjs")], {
      env: { ...process.env, HOME: home, USERPROFILE: home },
      timeout: 15_000,
    }));
  }
  const outcomes = Promise.allSettled(installs);

  const deadline = performance.now() + 10_000;
  while (true) {
    const claims = (await readdir(root)).filter((name) => name.startsWith(".silmaril-firewall-install-claim-"));
    if (claims.length === installs.length) break;
    assert.ok(performance.now() < deadline, "all CLI installs should reach the held lock");
    await delay(10);
  }
  assert.equal(await readFile(previous, "utf8"), "installed version");
  assert.equal((await lstat(backup)).isDirectory(), true);
  assert.deepEqual(await readdir(path.dirname(marker)), [path.basename(marker)]);
  await unlink(marker);

  for (const outcome of await outcomes) {
    assert.equal(outcome.status, "fulfilled", outcome.reason?.message);
    assert.equal(outcome.value.stdout, `Installed Silmaril Firewall at ${destination}\n`);
  }
  assert.equal((await lstat(destination)).isDirectory(), true);
  assert.deepEqual(
    await readFile(path.join(destination, "dist", "cursor-hook.js")),
    await readFile(path.join(sourceRoot, "dist", "cursor-hook.js")),
  );
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
});

async function interruptedInstall(t, { published, backups = 1 }) {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-interrupted-install-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  if (published) await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  const leftovers = [];
  for (let index = 0; index < backups; index += 1) {
    const backup = path.join(root, `.silmaril-firewall-previous-${index}`);
    await mkdir(backup);
    await writeFile(path.join(backup, "previous.txt"), "previous", "utf8");
    leftovers.push(backup);
  }
  return { root, backup: leftovers[0], leftovers, destination: path.join(root, "silmaril-firewall") };
}

async function failInstall(t, root) {
  const unbuildable = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-unbuildable-"));
  t.after(() => rm(unbuildable, { recursive: true, force: true }));
  await writeFile(path.join(unbuildable, "package.json"), JSON.stringify({ files: ["dist"] }), "utf8");
  await assert.rejects(installLocalPlugin({ sourceRoot: unbuildable, localPluginsRoot: root }), { code: "ENOENT" });
}

async function withFilesystemFailure(t, operation, matches, run) {
  const original = fs[operation];
  const error = Object.assign(new Error(`simulated ${operation} failure`), { code: "EACCES" });
  const mocked = t.mock.method(fs, operation, async (...args) => {
    if (matches(...args)) throw error;
    return original(...args);
  });
  syncBuiltinESMExports();
  try {
    await run(error);
  } finally {
    mocked.mock.restore();
    syncBuiltinESMExports();
  }
}

test("a replacement interrupted between its renames restores the previous plugin on the next run", async (t) => {
  const { root, backup, destination } = await interruptedInstall(t, { published: false });
  const pid = exitedChildPid();
  await writeLockOwner(root, pid);
  const orphanedClaim = path.join(root, `.silmaril-firewall-install-claim-${pid}-AbCd12`);
  await mkdir(orphanedClaim);

  await failInstall(t, root);
  assert.equal(await readFile(path.join(destination, "previous.txt"), "utf8"), "previous");
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);

  await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
  await assert.rejects(stat(path.join(destination, "previous.txt")), { code: "ENOENT" });
  await assert.rejects(lstat(backup), { code: "ENOENT" });
});

test("a required backup restore failure aborts before replacement and preserves the backup", async (t) => {
  const { root, backup, destination } = await interruptedInstall(t, { published: false });
  const warnings = [];
  await withFilesystemFailure(t, "rename", (from, to) => from === backup && to === destination, async (error) => {
    await assert.rejects(
      installLocalPlugin({ sourceRoot, localPluginsRoot: root, reportWarning: (warning) => warnings.push(warning) }),
      (actual) => actual === error,
    );
  });
  assert.deepEqual(warnings, []);
  await assert.rejects(lstat(destination), { code: "ENOENT" });
  assert.equal(await readFile(path.join(backup, "previous.txt"), "utf8"), "previous");
  assert.deepEqual(await readdir(root), [path.basename(backup)]);
});

test("overlapping interrupted replacements restore one previous plugin and discard the rest", async (t) => {
  const { root, leftovers, destination } = await interruptedInstall(t, { published: false, backups: 2 });

  await failInstall(t, root);
  assert.equal(await readFile(path.join(destination, "previous.txt"), "utf8"), "previous");
  for (const backup of leftovers) await assert.rejects(lstat(backup), { code: "ENOENT" });
});

test("concurrent recoveries reclaim an exited owner's lock and restore one previous plugin", async (t) => {
  const escaping = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-escaping-"));
  t.after(() => rm(escaping, { recursive: true, force: true }));
  await writeFile(path.join(escaping, "package.json"), JSON.stringify({ files: ["../outside"] }), "utf8");
  const pid = exitedChildPid();
  for (let round = 0; round < 10; round += 1) {
    const { root, destination } = await interruptedInstall(t, { published: false, backups: 4 });
    await writeLockOwner(root, pid);
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () =>
      installLocalPlugin({ sourceRoot: escaping, localPluginsRoot: root })));
    for (const outcome of outcomes) {
      assert.equal(outcome.status, "rejected");
      assert.match(outcome.reason.message, /escapes source root/);
    }
    assert.equal(await readFile(path.join(destination, "previous.txt"), "utf8"), "previous");
    assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
  }
});

test("recovery reclaims exited staging owners and preserves live or unowned directories", async (t) => {
  const { root, destination } = await interruptedInstall(t, { published: false, backups: 0 });
  const pid = exitedChildPid();
  const orphan = path.join(root, `.silmaril-firewall-staging-${pid}-AbCd12`);
  const active = path.join(root, `.silmaril-firewall-staging-${process.pid}-aBcD34`);
  const legacy = path.join(root, ".silmaril-firewall-staging-AbCd56");
  const malformed = path.join(root, `.silmaril-firewall-staging-${pid}-unrecognized`);
  const survivors = [active, legacy, malformed];
  await Promise.all([orphan, ...survivors].map((directory) => mkdir(directory)));

  assert.equal(await installLocalPlugin({ sourceRoot, localPluginsRoot: root }), destination);
  await assert.rejects(lstat(orphan), { code: "ENOENT" });
  for (const directory of survivors) {
    assert.equal((await lstat(directory)).isDirectory(), true);
  }
});

test("recovery removes a copy left behind by an interrupted discard", async (t) => {
  const { root, destination } = await interruptedInstall(t, { published: true, backups: 0 });
  const discarded = path.join(root, ".silmaril-firewall-discarded-interrupted");
  await mkdir(discarded);
  await writeFile(path.join(discarded, "previous.txt"), "previous", "utf8");

  await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
  await assert.rejects(lstat(discarded), { code: "ENOENT" });
  assert.deepEqual((await readdir(root)).sort(), ["silmaril-firewall"]);
});

test("a replacement interrupted after publishing discards the leftover previous plugin", async (t) => {
  const { root, backup, destination } = await interruptedInstall(t, { published: true });

  await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
  await assert.rejects(lstat(backup), { code: "ENOENT" });
});

test("persistent obsolete backup removal failure warns without blocking later updates", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-cleanup-warning-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const destination = await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  await writeFile(path.join(destination, "previous.txt"), "previous", "utf8");
  const warnings = [];
  const reportWarning = (warning) => warnings.push(warning);
  let retainedBackup;

  assert.equal(await installLocalPlugin({
    sourceRoot,
    localPluginsRoot: root,
    removeBackup: async (backup) => {
      retainedBackup = backup;
      throw new Error("simulated cleanup failure");
    },
    reportWarning,
  }), destination);

  assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
  await assert.rejects(stat(path.join(destination, "previous.txt")), { code: "ENOENT" });
  assert.equal(await readFile(path.join(retainedBackup, "previous.txt"), "utf8"), "previous");
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /cleanup of previous installation .* failed: simulated cleanup failure/u);

  const discardedPrefix = ".silmaril-firewall-discarded-";
  await withFilesystemFailure(t, "rm", (entry) => path.dirname(entry) === root
    && path.basename(entry).startsWith(discardedPrefix), async () => {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const marker = path.join(destination, "active-version.txt");
      await writeFile(marker, "active");
      assert.equal(await installLocalPlugin({ sourceRoot, localPluginsRoot: root, reportWarning }), destination);
      await assert.rejects(lstat(marker), { code: "ENOENT" });
      assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
      const names = await readdir(root);
      const discarded = names.find((name) => name.startsWith(discardedPrefix));
      assert.ok(discarded);
      assert.deepEqual(names.sort(), [discarded, "silmaril-firewall"]);
      assert.equal(await readFile(path.join(root, discarded, "previous.txt"), "utf8"), "previous");
      assert.equal(warnings.length, attempt + 2);
      assert.match(warnings.at(-1), /cleanup of obsolete installation .* failed: simulated rm failure/iu);
    }
  });

  await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
});

test("the install lock remains held while the committed replacement backup is cleaned up", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-cleanup-lock-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  let releaseCleanup;
  const cleanupReleased = new Promise((resolve) => { releaseCleanup = resolve; });
  let cleanupStarted;
  const startedCleanup = new Promise((resolve) => { cleanupStarted = resolve; });
  const first = installLocalPlugin({
    sourceRoot,
    localPluginsRoot: root,
    removeBackup: async (backup) => {
      cleanupStarted();
      await cleanupReleased;
      await rm(backup, { recursive: true, force: true });
    },
  });
  await startedCleanup;

  const second = installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  try {
    assert.equal(await Promise.race([second.then(() => "installed"), delay(50, "waiting")]), "waiting");
  } finally {
    releaseCleanup();
  }
  await Promise.all([first, second]);
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
});

test("installed stop hooks execute from an unrelated workspace with spaces in the plugin path", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril cursor plugin's "));
  t.after(() => rm(root, { recursive: true, force: true }));
  const workspace = await mkdtemp(path.join(os.tmpdir(), "unrelated cursor workspace "));
  t.after(() => rm(workspace, { recursive: true, force: true, maxRetries: 3 }));
  const destination = await installLocalPlugin({ sourceRoot, localPluginsRoot: root });
  const hooks = JSON.parse(await readFile(path.join(destination, "hooks", "hooks.json"), "utf8")).hooks;
  const expectedHookPath = path.join(destination, "dist", "cursor-hook.js");
  const expectedCommand = renderHookCommand(expectedHookPath, process.platform);
  for (const entries of Object.values(hooks)) {
    assert.ok(entries.every(({ command }) => command === expectedCommand));
    assert.ok(entries.every(({ command }) => !command.includes("CURSOR_PLUGIN_ROOT")));
  }

  await withMockClassifier(async (apiUrl, requests) => {
    const env = {
      ...process.env,
      HOME: workspace,
      SILMARIL_CONFIG_PATH: path.join(workspace, "missing-config.json"),
      SILMARIL_API_KEY: "test-key",
      SILMARIL_API_URL: apiUrl,
      SILMARIL_TIMEOUT_MS: "2500",
      SILMARIL_MODE: "shadow",
      SILMARIL_LOCAL_EVENT_DIR: path.join(workspace, "evidence"),
    };
    const common = {
      conversation_id: "installed-conversation",
      generation_id: "installed-generation",
      workspace_roots: [workspace],
      cursor_version: "test",
    };
    const stopped = await runPackagedCommand(
      hooks.stop[0].command,
      { ...common, hook_event_name: "stop", status: "completed" },
      { cwd: workspace, env },
    );
    assert.equal(stopped.stdout, "");

    const subagentStopped = await runPackagedCommand(
      hooks.subagentStop[0].command,
      { ...common, hook_event_name: "subagentStop", summary: "installed summary" },
      { cwd: workspace, env },
    );
    assert.equal(subagentStopped.stdout, "");
    assert.equal(requests.length, 1);
    assert.equal(requests[0].payload.text, "installed summary");
  });
});

const claimPrefix = ".silmaril-firewall-install-claim-";

async function installBehindLock(t, root, marker, processStartIdentity) {
  const install = installLocalPlugin({ sourceRoot, localPluginsRoot: root, processStartIdentity });
  const settled = install.then(() => "installed", () => "failed");
  t.after(async () => {
    await unlink(marker).catch(() => {});
    await settled;
  });
  return { install, settled };
}

test("an install lock records the owner's process start identity before it is published", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-lock-identity-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const marker = await writeLockOwner(root, process.pid, "fake:holder");
  const lookups = [];
  const { install } = await installBehindLock(t, root, marker, async (pid) => {
    lookups.push(pid);
    // The first lookup records the installer itself. Later lookups verify the holder, which is still live.
    return lookups.length === 1 ? "fake:this-installer" : "fake:holder";
  });
  let claim;
  const deadline = performance.now() + 5_000;
  while (!claim) {
    claim = (await readdir(root)).find((name) => name.startsWith(claimPrefix));
    assert.ok(performance.now() < deadline, "the installer should reach the held lock");
    await delay(10);
  }
  const [owner] = await readdir(path.join(root, claim));
  assert.match(owner, new RegExp(`^owner-${process.pid}-`));
  assert.equal(await readFile(path.join(root, claim, owner), "utf8"), `${process.pid}\nfake:this-installer\n`);
  await unlink(marker);
  await install;
  assert.ok(lookups.includes(process.pid));
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
});

test("the shared lock deadline bounds an injected installer identity lookup before acquisition", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-lock-deadline-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const marker = await writeLockOwner(root, process.pid, "fake:holder");
  const started = performance.now();
  let lookupOptions;

  await assert.rejects(
    installLocalPlugin({
      sourceRoot,
      localPluginsRoot: root,
      lockTimeoutMs: 50,
      processStartIdentity: async (_pid, options) => {
        lookupOptions = options;
        return new Promise(() => {});
      },
    }),
    /Timed out waiting for the local plugin install lock/u,
  );

  assert.ok(performance.now() - started < 1_000, "the injected lookup must not outlive the lock budget");
  assert.ok(lookupOptions.timeoutMs > 0 && lookupOptions.timeoutMs <= 50);
  assert.equal(lookupOptions.signal.aborted, true);
  assert.equal((await lstat(marker)).isFile(), true);
  assert.deepEqual(await readdir(root), [".silmaril-firewall-install-lock"]);
});

test("the shared lock deadline bounds an injected owner recovery lookup", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-recovery-deadline-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const marker = await writeLockOwner(root, process.pid, "fake:holder");
  let lookups = 0;
  const started = performance.now();

  await assert.rejects(
    installLocalPlugin({
      sourceRoot,
      localPluginsRoot: root,
      lockTimeoutMs: 75,
      processStartIdentity: async () => {
        lookups += 1;
        return lookups === 1 ? "fake:installer" : new Promise(() => {});
      },
    }),
    /Timed out waiting for the local plugin install lock/u,
  );

  assert.ok(performance.now() - started < 1_000, "owner recovery must share the lock budget");
  assert.equal(lookups, 2);
  assert.equal((await lstat(marker)).isFile(), true);
  assert.deepEqual(await readdir(root), [".silmaril-firewall-install-lock"]);
});

test("a live owner with a matching start identity keeps its lock", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-live-identity-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const marker = await writeLockOwner(root, process.pid, "fake:same");
  const { install, settled } = await installBehindLock(t, root, marker, async () => "fake:same");
  assert.equal(await Promise.race([settled, delay(600, "waiting")]), "waiting");
  assert.equal(await readFile(marker, "utf8"), `${process.pid}\nfake:same\n`);
  await unlink(marker);
  await install;
});

test("an owner whose start identity cannot be checked is never reclaimed", async (t) => {
  for (const lookup of [async () => undefined, async () => { throw new Error("lookup unavailable"); }, async () => "other-scheme:value"]) {
    const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-uncertain-identity-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    const marker = await writeLockOwner(root, process.pid, "fake:recorded");
    const { install, settled } = await installBehindLock(t, root, marker, lookup);
    assert.equal(await Promise.race([settled, delay(400, "waiting")]), "waiting");
    assert.equal((await lstat(marker)).isFile(), true);
    await unlink(marker);
    await install;
  }
});

test("a live PID with a different process start identity is a reused PID and its lock is reclaimed", async (t) => {
  const { root, backup, destination } = await interruptedInstall(t, { published: false });
  const marker = await writeLockOwner(root, process.pid, "fake:exited-installer");
  await installLocalPlugin({
    sourceRoot,
    localPluginsRoot: root,
    processStartIdentity: async (pid) => pid === process.pid ? "fake:unrelated-process" : undefined,
  });
  await assert.rejects(lstat(marker), { code: "ENOENT" });
  await assert.rejects(lstat(backup), { code: "ENOENT" });
  assert.equal((await stat(path.join(destination, "dist", "cursor-hook.js"))).isFile(), true);
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
});

test("an exited owner's lock with a recorded identity is reclaimed without a lookup", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-exited-identity-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeLockOwner(root, exitedChildPid(), "fake:exited");
  const lookedUp = [];
  await installLocalPlugin({
    sourceRoot,
    localPluginsRoot: root,
    processStartIdentity: async (pid) => { lookedUp.push(pid); return undefined; },
  });
  assert.deepEqual(lookedUp, [process.pid]);
  assert.deepEqual(await readdir(root), ["silmaril-firewall"]);
});

test("a legacy PID-only marker on a live PID is never reclaimed by identity", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-legacy-lock-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const marker = await writeLockOwner(root, process.pid);
  const { install, settled } = await installBehindLock(t, root, marker, async () => "fake:anything");
  assert.equal(await Promise.race([settled, delay(400, "waiting")]), "waiting");
  assert.equal((await lstat(marker)).isFile(), true);
  await unlink(marker);
  await install;
});

test("the default start identity lookup is stable for a live process and absent for an exited one", async () => {
  const first = await lookupProcessStartIdentity(process.pid);
  if (first !== undefined) {
    assert.match(first, /^[^:\r\n]+:[^\r\n]+$/);
    assert.equal(await lookupProcessStartIdentity(process.pid), first);
  }
  assert.equal(await lookupProcessStartIdentity(Number(exitedChildPid())), undefined);
  assert.equal(await lookupProcessStartIdentity(0), undefined);
});

test("hook commands quote the script path for the host shell", () => {
  const windowsPath = "C:\\Users\\Pat O'Brien\\.cursor\\plugins\\local\\silmaril-firewall\\dist\\cursor-hook.js";
  assert.equal(
    renderHookCommand(windowsPath, "win32"),
    "node 'C:\\Users\\Pat O''Brien\\.cursor\\plugins\\local\\silmaril-firewall\\dist\\cursor-hook.js'",
  );
  assert.equal(renderHookCommand("C:\\Users\\Pat Smith\\hook.js", "win32"), "node 'C:\\Users\\Pat Smith\\hook.js'");
  assert.equal(renderHookCommand("C:\\Users\\Pat \u2019s\\hook.js", "win32"), "node 'C:\\Users\\Pat \u2019\u2019s\\hook.js'");
  for (const platform of ["linux", "darwin"]) {
    assert.equal(renderHookCommand("/Users/Pat O'Brien/hook.js", platform), `node '/Users/Pat O'"'"'Brien/hook.js'`);
    assert.equal(renderHookCommand("/Users/Pat Smith/hook.js", platform), "node '/Users/Pat Smith/hook.js'");
  }
});

test("a rendered Windows install preview writes a PowerShell command for a path with a space and apostrophe", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril cursor preview's "));
  t.after(() => rm(root, { recursive: true, force: true }));
  const destination = await installLocalPlugin({ sourceRoot, localPluginsRoot: root, platform: "win32" });
  const hooks = JSON.parse(await readFile(path.join(destination, "hooks", "hooks.json"), "utf8")).hooks;
  const script = path.join(destination, "dist", "cursor-hook.js");
  const expected = `node '${script.replaceAll("'", "''")}'`;
  assert.ok(script.includes("'"));
  for (const entries of Object.values(hooks)) {
    assert.ok(entries.every(({ command }) => command === expected));
  }
});
