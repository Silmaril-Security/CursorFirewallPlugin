import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  buildCursorTargets,
  buildLocalProtectionEvent,
  consumeOutputDecision,
  effectiveMode,
  governanceContext,
  resolveRuntimeConfig,
  runCursorHook,
  setMacDeviceNameLookupForTests,
  withProvenance,
  writeLocalProtectionEvent,
  writeOutputDecision,
} from "../dist/cursor-hook.js";
import {
  buildDemoStatus,
  buildDemoUrl,
  normalizeBaseUrl,
  openBrowser,
  optionValue,
} from "../scripts/open-playground.mjs";
import { CLASSIFY_RESPONSES, classifyDecision } from "../scripts/classify-responses.mjs";
import { withMockClassifier } from "./mock-classifier.mjs";

const execFileAsync = promisify(execFile);
const openPlaygroundScript = fileURLToPath(new URL("../scripts/open-playground.mjs", import.meta.url));

setMacDeviceNameLookupForTests({ platform: "linux" });

const BASE_ENV = {
  SILMARIL_CONFIG_PATH: path.join(os.tmpdir(), `silmaril-cursor-tests-${process.pid}-missing.json`),
  SILMARIL_API_KEY: "test-key",
  SILMARIL_API_URL: "https://firewall.example/classify",
  SILMARIL_TIMEOUT_MS: "2500",
  SILMARIL_BLOCK_MALICIOUS: "false",
  SILMARIL_DEBUG: "false",
};

function hookInput(hookEventName, extra = {}) {
  return {
    hook_event_name: hookEventName,
    conversation_id: "conversation-1",
    generation_id: "generation-1",
    cursor_version: "9.9.9",
    workspace_roots: ["/private/project"],
    ...extra,
  };
}

function fakeFirewall(results, calls = []) {
  return class {
    constructor(options) {
      calls.push({ constructor: options });
    }
    async classify(text, options) {
      calls.push({ text, options });
      const next = results.shift();
      if (next instanceof Error) throw next;
      return next ?? { action: "allow" };
    }
    async classifyBatch(texts, options) {
      calls.push({ texts, options });
      throw new Error("Plugin runtime must not call classifyBatch");
    }
  };
}

function captureDependencies(results, events = [], calls = []) {
  return {
    firewallConstructor: fakeFirewall([...results], calls),
    evidenceEmitter: async (event) => { events.push(event); },
  };
}

test("configured pilot override wins and backend mode controls otherwise", () => {
  assert.equal(effectiveMode({ action: "block", mode: "warn" }, "block"), "block");
  assert.equal(effectiveMode({ action: "block" }, "block"), "block");
  assert.equal(effectiveMode({ action: "block", mode: "block" }, "warn"), "warn");
  assert.equal(effectiveMode({ action: "block", mode: "warn" }, "shadow"), "shadow");
  assert.equal(effectiveMode({ action: "block", mode: "warn" }), "warn");
  assert.equal(effectiveMode({ action: "block" }), "shadow");
});

const MODEL_BLOCK = classifyDecision("block", {
  source: "model",
  confidence: "high",
  severity: "critical",
  outcome: "secret_exposure",
  model_id: "silmaril-cascade-1-6",
});
const GOVERNANCE_BLOCK = classifyDecision("block", {
  source: "governance",
  governance: { action: "block", rule_id: "block-shell", policy_version: "v1" },
});
const FALLBACK_ONLY = new Map([["/classify", CLASSIFY_RESPONSES.get("/classify")]]);
const VERSION_1_ON_VERSION_2_PATH = new Map([["/v2/classify", CLASSIFY_RESPONSES.get("/classify")]]);
const BLOCKED_PROMPT = {
  continue: false,
  user_message: "Silmaril Firewall blocked potentially malicious content.",
};

async function runAgainstMockClassifier(options, env = {}) {
  const events = [];
  let output;
  let paths;
  await withMockClassifier(async (apiUrl, requests) => {
    output = await runCursorHook(
      hookInput("beforeSubmitPrompt", { prompt: "unsafe prompt" }),
      { ...BASE_ENV, SILMARIL_API_URL: `${apiUrl}/classify`, ...env },
      { evidenceEmitter: async (event) => { events.push(event); } },
    );
    paths = requests.map((request) => request.path);
    assert.ok(requests.every(({ payload }) => payload.text === "unsafe prompt"));
  }, options);
  return { output, paths, events };
}

test("bundled SDK enforces a version 2 block and records its confidence and severity", async () => {
  const { output, paths, events } = await runAgainstMockClassifier(
    { decision: MODEL_BLOCK },
    { SILMARIL_MODE: "block" },
  );
  assert.deepEqual(output, BLOCKED_PROMPT);
  assert.deepEqual(paths, ["/v2/classify"]);
  assert.equal(events.length, 1);
  assert.equal(events[0].prediction, "malicious");
  assert.equal(events[0].confidence, "high");
  assert.equal(events[0].severity, "critical");
  assert.equal(events[0].riskClass, "credential_exposure");
  assert.equal(events[0].policyDecision, "block");
  assert.equal(events[0].nativeAction, "block_returned");
  assert.equal(events[0].provenance.modelVersion, MODEL_BLOCK.model_id);
  assert.equal(events[0].provenance.policyVersion, "cursor-plugin-policy-v1");
});

test("bundled SDK blocks version 2 model blocks with abuse and unknown outcomes", async () => {
  for (const outcome of ["abuse", "future_policy_violation"]) {
    const { output, paths, events } = await runAgainstMockClassifier(
      { decision: classifyDecision("block", { source: "model", outcome }) },
      { SILMARIL_MODE: "block" },
    );
    assert.deepEqual(output, BLOCKED_PROMPT, outcome);
    assert.deepEqual(paths, ["/v2/classify"], outcome);
    assert.equal(events[0].policyDecision, "block", outcome);
  }
});

test("bundled SDK enforces a block through the /classify fallback and from a version 1 body on /v2/classify", async () => {
  for (const [responses, expectedPaths] of [
    [FALLBACK_ONLY, ["/v2/classify", "/classify"]],
    [VERSION_1_ON_VERSION_2_PATH, ["/v2/classify"]],
  ]) {
    for (const [decision, prediction, policyVersion] of [
      [MODEL_BLOCK, "malicious", "cursor-plugin-policy-v1"],
      [GOVERNANCE_BLOCK, "benign", GOVERNANCE_BLOCK.governance.policy_version],
    ]) {
      const { output, paths, events } = await runAgainstMockClassifier(
        { decision, responses },
        { SILMARIL_MODE: "block" },
      );
      assert.deepEqual(output, BLOCKED_PROMPT);
      assert.deepEqual(paths, expectedPaths);
      assert.equal(events.length, 1);
      assert.equal(events[0].prediction, prediction);
      assert.equal(events[0].policyDecision, "block");
      assert.equal(events[0].nativeAction, "block_returned");
      assert.equal(Object.hasOwn(events[0], "confidence"), false);
      assert.equal(Object.hasOwn(events[0], "severity"), false);
      assert.equal(events[0].provenance.modelVersion, decision.model_id ?? undefined);
      assert.equal(events[0].provenance.policyVersion, policyVersion);
    }
  }
});

test("bundled SDK allows an explicit allow on every classify version", async () => {
  for (const responses of [CLASSIFY_RESPONSES, FALLBACK_ONLY, VERSION_1_ON_VERSION_2_PATH]) {
    const { output, events } = await runAgainstMockClassifier({ responses }, { SILMARIL_MODE: "block" });
    assert.equal(output, undefined);
    assert.equal(events[0].prediction, "benign");
    assert.equal(events[0].policyDecision, "allow");
  }
});

test("a version 1 response mode selects Block when local mode is omitted and a version 2 response leaves Shadow", async () => {
  const env = { SILMARIL_BLOCK_MALICIOUS: undefined };
  const withBackendBlock = (decision) => ({ ...CLASSIFY_RESPONSES.get("/classify")(decision), mode: "block" });
  const legacy = await runAgainstMockClassifier(
    { decision: MODEL_BLOCK, responses: new Map([["/classify", withBackendBlock]]) },
    env,
  );
  assert.deepEqual(legacy.output, BLOCKED_PROMPT);
  assert.equal(legacy.events[0].mode, "block");
  assert.equal(legacy.events[0].policyDecision, "block");

  const current = await runAgainstMockClassifier({ decision: MODEL_BLOCK }, env);
  assert.equal(current.output, undefined);
  assert.equal(current.events[0].mode, "shadow");
  assert.equal(current.events[0].policyDecision, "monitor");
});

test("bundled SDK rejects malformed classify responses and the hook fails open without evidence", async () => {
  for (const responses of [
    new Map([["/v2/classify", () => ({ results: [{ ...MODEL_BLOCK, action: 1 }] })]]),
    new Map([["/v2/classify", () => ({ results: [] })]]),
    new Map([["/v2/classify", () => ({ results: [MODEL_BLOCK, MODEL_BLOCK] })]]),
    new Map([["/v2/classify", () => ({ verdict: "MALICIOUS" })]]),
    new Map([["/classify", () => ({ prediction: "UNKNOWN" })]]),
    new Map([["/classify", (decision) => ({ ...CLASSIFY_RESPONSES.get("/classify")(decision), mode: "enforce" })]]),
    new Map(),
  ]) {
    const { output, events } = await runAgainstMockClassifier(
      { decision: MODEL_BLOCK, responses },
      { SILMARIL_MODE: "block" },
    );
    assert.equal(output, undefined);
    assert.deepEqual(events, []);
  }
});

test("runtime config defaults and rejects incomplete configuration", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-missing-config-"));
  const missingConfig = path.join(root, "missing.json");
  assert.equal(resolveRuntimeConfig({ SILMARIL_CONFIG_PATH: missingConfig }), undefined);
  assert.deepEqual(resolveRuntimeConfig(BASE_ENV), {
    apiKey: "test-key",
    apiUrl: "https://firewall.example/classify",
    timeoutMs: 2500,
    mode: "shadow",
    blockMalicious: false,
    debug: false,
  });
  assert.equal(resolveRuntimeConfig({ ...BASE_ENV, SILMARIL_TIMEOUT_MS: "249" }).timeoutMs, 2500);
  assert.equal(resolveRuntimeConfig({ ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "yes" }).blockMalicious, true);
  assert.equal(resolveRuntimeConfig({
    ...BASE_ENV,
    SILMARIL_ENDPOINT_ID: "2b64e603-f82a-4aec-9524-9736472dc80a",
  }).endpointId, "2b64e603-f82a-4aec-9524-9736472dc80a");
  assert.equal(resolveRuntimeConfig({ ...BASE_ENV, SILMARIL_ENDPOINT_ID: "NOT-A-UUID" }).endpointId, undefined);
});

test("plugin-owned provenance overwrites caller values and preserves unrelated metadata", () => {
  assert.deepEqual(withProvenance({
    trace: "keep",
    silmaril: { integration: "cursor-firewall-plugin", provenance: { endpoint_id: "spoofed", harness: "spoofed" } },
  }, "2b64e603-f82a-4aec-9524-9736472dc80a"), {
    trace: "keep",
    silmaril: {
      integration: "cursor-firewall-plugin",
      provenance: {
        schema_version: 1,
        endpoint_id: "2b64e603-f82a-4aec-9524-9736472dc80a",
        harness: "cursor",
      },
    },
  });
  assert.deepEqual(withProvenance({}), {
    silmaril: { provenance: { schema_version: 1, harness: "cursor" } },
  });
});

test("governance context normalizes Cursor tool, MCP, and file-read resources", () => {
  assert.deepEqual(governanceContext({
    hookEventName: "preToolUse",
    toolName: "Shell",
    metadata: {},
  }), {
    agent: "cursor",
    resource: { kind: "tool", id: "Shell" },
  });
  assert.deepEqual(governanceContext({
    hookEventName: "preToolUse",
    toolName: "mcp__github__create_issue",
    metadata: {},
  }), {
    agent: "cursor",
    resource: { kind: "mcp_tool", id: "create_issue", parent_id: "github" },
  });
  const serverlessMcp = buildCursorTargets(hookInput("postToolUse", {
    tool_name: "MCP:fetch",
    tool_output: "text",
  }))[0];
  const serverlessGovernance = governanceContext(serverlessMcp);
  assert.deepEqual(serverlessGovernance, {
    agent: "cursor",
    resource: { kind: "tool", id: "MCP:fetch" },
  });
  assert.equal(Object.hasOwn(serverlessGovernance.resource, "parent_id"), false);
  assert.deepEqual(governanceContext({
    hookEventName: "preToolUse",
    toolName: "MCP:github:fetch",
    metadata: { mcpServerName: "untrusted-metadata-server" },
  }), {
    agent: "cursor",
    resource: { kind: "tool", id: "MCP:github:fetch" },
  });
  const explicitMcp = buildCursorTargets(hookInput("preToolUse", {
    tool_name: "create_issue",
    mcp_server_name: "github",
    tool_input: { title: "Issue" },
  }))[0];
  assert.deepEqual(governanceContext(explicitMcp), {
    agent: "cursor",
    resource: { kind: "mcp_tool", id: "create_issue", parent_id: "github" },
  });
  const fileRead = buildCursorTargets(hookInput("beforeReadFile", {
    file_path: "/tmp/input.txt",
    content: "text",
  }))[0];
  assert.deepEqual(governanceContext(fileRead), {
    agent: "cursor",
    resource: { kind: "tool", id: "Read" },
  });
});

test("runtime config treats a private host file as authoritative", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-config-"));
  const configPath = path.join(root, "silmaril-firewall.json");
  await writeFile(configPath, JSON.stringify({
    enabled: true,
    apiKey: "file-key",
    apiUrl: "https://file.example/classify",
    timeoutMs: 375,
    mode: "block",
    blockMalicious: true,
    debug: true,
  }), { mode: 0o600 });
  assert.deepEqual(resolveRuntimeConfig({ SILMARIL_CONFIG_PATH: configPath }), {
    apiKey: "file-key",
    apiUrl: "https://file.example/classify",
    timeoutMs: 375,
    mode: "block",
    blockMalicious: true,
    debug: true,
  });
  assert.deepEqual(resolveRuntimeConfig({
    SILMARIL_CONFIG_PATH: configPath,
    SILMARIL_ENABLED: "false",
    SILMARIL_API_KEY: "environment-key",
    SILMARIL_API_URL: "https://stale.example/classify",
    SILMARIL_TIMEOUT_MS: "9000",
    SILMARIL_BLOCK_MALICIOUS: "false",
  }), {
    apiKey: "file-key",
    apiUrl: "https://file.example/classify",
    timeoutMs: 375,
    mode: "block",
    blockMalicious: true,
    debug: true,
  });

  await writeFile(configPath, JSON.stringify({
    apiKey: "file-key",
    apiUrl: "https://file.example/classify",
  }), { mode: 0o600 });
  assert.deepEqual(resolveRuntimeConfig({
    SILMARIL_CONFIG_PATH: configPath,
    SILMARIL_ENABLED: "false",
    SILMARIL_API_KEY: "stale-key",
    SILMARIL_API_URL: "https://stale.example/classify",
    SILMARIL_TIMEOUT_MS: "9000",
    SILMARIL_BLOCK_MALICIOUS: "true",
  }), {
    apiKey: "file-key",
    apiUrl: "https://file.example/classify",
    timeoutMs: 2500,
    blockMalicious: false,
    debug: false,
  });

  await chmod(configPath, 0o644);
  assert.equal(resolveRuntimeConfig({
    ...BASE_ENV,
    SILMARIL_CONFIG_PATH: configPath,
  }), undefined);
  await chmod(configPath, 0o600);
  const symlinkPath = path.join(root, "linked.json");
  await symlink(configPath, symlinkPath);
  assert.equal(resolveRuntimeConfig({ SILMARIL_CONFIG_PATH: symlinkPath }), undefined);
});

test("every supported Cursor lifecycle event maps to the intended Firewall hook", () => {
  const cases = [
    [hookInput("beforeSubmitPrompt", { prompt: "hello" }), "user_input"],
    [hookInput("preToolUse", { tool_name: "Shell", tool_input: { command: "pwd" } }), "tool_call"],
    [hookInput("beforeReadFile", { content: "file text" }), "tool_response"],
    [hookInput("postToolUse", { tool_name: "Shell", tool_output: "ok" }), "tool_response"],
    [hookInput("postToolUseFailure", { error_message: "failed" }), "tool_response"],
    [hookInput("afterAgentResponse", { text: "done" }), "llm_output"],
    [hookInput("afterAgentThought", { text: "reasoning" }), "llm_output"],
    [hookInput("subagentStart", { task: "inspect auth", tool_call_id: "task-1" }), "user_input"],
  ];
  for (const [input, expected] of cases) {
    assert.equal(buildCursorTargets(input)[0]?.firewallHook, expected);
  }
});

test("logical request IDs are stable but change across generations", () => {
  const first = buildCursorTargets(hookInput("beforeSubmitPrompt", { prompt: "same" }))[0].requestId;
  const second = buildCursorTargets(hookInput("beforeSubmitPrompt", { prompt: "changed content" }))[0].requestId;
  const nextGeneration = buildCursorTargets(hookInput("beforeSubmitPrompt", { prompt: "same", generation_id: "generation-2" }))[0].requestId;
  assert.equal(first, second);
  assert.notEqual(first, nextGeneration);
});

test("runtime verification markers correlate with local evidence", async () => {
  const marker = "silmaril-runtime-check:123e4567-e89b-12d3-a456-426614174000";
  const events = [];
  await runCursorHook(
    hookInput("beforeSubmitPrompt", { prompt: `Reply with OK only. ${marker}` }),
    BASE_ENV,
    captureDependencies([{ action: "allow" }], events),
  );
  assert.equal(events.length, 1);
  assert.equal(
    events[0].requestFingerprint,
    createHash("sha256").update(marker).digest("hex"),
  );
});

test("shadow mode observes without returning hook output", async () => {
  const events = [];
  const output = await runCursorHook(
    hookInput("beforeSubmitPrompt", { prompt: "raw-shadow-secret" }),
    BASE_ENV,
    captureDependencies([{ action: "block", source: "model" }], events),
  );
  assert.equal(output, undefined);
  assert.equal(events[0].policyDecision, "monitor");
  assert.equal(events[0].mode, "shadow");
  assert.doesNotMatch(JSON.stringify(events[0]), /raw-shadow-secret/u);
});

test("governance blocks deny only supported pre-execution hooks in block mode", async () => {
  const decision = {
    action: "block",
    source: "governance",
    governance: { action: "block", ruleId: "block-shell", policyVersion: "v1" },
  };
  const prompt = hookInput("beforeSubmitPrompt", { prompt: "prompt" });

  assert.equal(
    await runCursorHook(prompt, { ...BASE_ENV, SILMARIL_MODE: "shadow" }, captureDependencies([decision])),
    undefined,
  );
  assert.equal(
    await runCursorHook(prompt, { ...BASE_ENV, SILMARIL_MODE: "warn" }, captureDependencies([decision])),
    undefined,
  );
  const blocked = await runCursorHook(
    prompt,
    { ...BASE_ENV, SILMARIL_MODE: "block" },
    captureDependencies([decision]),
  );
  assert.equal(blocked.continue, false);

  assert.equal(
    await runCursorHook(
      hookInput("postToolUse", { tool_name: "Shell", tool_output: "done" }),
      { ...BASE_ENV, SILMARIL_MODE: "block" },
      captureDependencies([decision]),
    ),
    undefined,
  );
});

test("only an explicit allow passes prompts and tools in block mode", async () => {
  const env = { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" };
  const promptOutput = await runCursorHook(
    hookInput("beforeSubmitPrompt", { prompt: "prompt" }),
    env,
    captureDependencies([{ action: "block", source: "model" }]),
  );
  assert.deepEqual(promptOutput, BLOCKED_PROMPT);

  const toolOutput = await runCursorHook(
    hookInput("preToolUse", { tool_name: "Shell", tool_input: { command: "command" } }),
    env,
    captureDependencies([{ action: "block", source: "model" }]),
  );
  assert.equal(toolOutput.permission, "deny");

  assert.equal(await runCursorHook(
    hookInput("beforeSubmitPrompt", { prompt: "prompt" }),
    env,
    captureDependencies([{ action: "allow", source: "model", confidence: "very_high", severity: "critical" }]),
  ), undefined);

  for (const [result, prediction] of [
    [{ action: "ALLOW" }, "malicious"],
    [{ action: "review" }, "malicious"],
    [{ prediction: "BENIGN" }, "unavailable"],
    [{}, "unavailable"],
  ]) {
    const events = [];
    const output = await runCursorHook(
      hookInput("beforeSubmitPrompt", { prompt: "prompt" }),
      env,
      captureDependencies([result], events),
    );
    assert.deepEqual(output, BLOCKED_PROMPT);
    assert.equal(events[0].prediction, prediction);
    assert.equal(events[0].policyDecision, "block");
  }
});

test("beforeReadFile blocks before model consumption", async () => {
  const output = await runCursorHook(
    hookInput("beforeReadFile", { file_path: "/private/secret", content: "untrusted" }),
    { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" },
    captureDependencies([{ action: "block", source: "model" }]),
  );
  assert.equal(output.permission, "deny");
});

test("postToolUse replaces MCP output while generic tools stay explicitly unavailable", async () => {
  const env = { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" };
  const events = [];
  const generic = await runCursorHook(
    hookInput("postToolUse", { tool_name: "Shell", tool_output: "unsafe" }),
    env,
    captureDependencies([{ action: "block", source: "model" }], events),
  );
  assert.equal(generic, undefined);
  const emptyMcp = await runCursorHook(
    hookInput("postToolUse", { tool_name: "MCP:", tool_output: "unsafe" }),
    env,
    captureDependencies([{ action: "block", source: "model" }], events),
  );
  assert.equal(emptyMcp, undefined);
  for (const identity of [
    { tool_name: "mcp__github__fetch" },
    { tool_name: "fetch", mcp_server_name: "github" },
  ]) {
    const mcp = await runCursorHook(
      hookInput("postToolUse", { ...identity, tool_output: "unsafe" }),
      env,
      captureDependencies([{ action: "block", source: "model" }], events),
    );
    assert.deepEqual(mcp, {
      updated_mcp_tool_output: { error: "Silmaril Firewall blocked potentially malicious content." },
      additional_context: "Silmaril Firewall blocked potentially malicious content.",
    });
    assert.doesNotMatch(JSON.stringify(mcp), /unsafe/u);
  }
  assert.equal(events[0].blockUnavailable, true);
  assert.equal(events[1].blockUnavailable, true);
  assert.ok(events.slice(2).every((event) => event.blockUnavailable === undefined));
  assert.ok(events.slice(2).every((event) => event.nativeAction === "content_replaced"));
});

test("hosted HTTP MCP redacted results bypass classification and replacement", async () => {
  const nativeMarkers = [
    { redacted: true, isError: false },
    '{"redacted":true,"isError":true}',
  ];
  for (const toolOutput of nativeMarkers) {
    for (const [mode, blockUnavailable] of [["shadow", undefined], ["block", true]]) {
      const calls = [];
      const events = [];
      const input = hookInput("postToolUse", {
        tool_name: "MCP:fetch",
        tool_use_id: "http-mcp-tool-use",
        tool_output: toolOutput,
      });
      const output = await runCursorHook(
        input,
        { ...BASE_ENV, SILMARIL_MODE: mode },
        captureDependencies([{ action: "block", source: "model" }], events, calls),
      );
      assert.equal(output, undefined);
      assert.equal(calls.length, 0);
      assert.equal(events.length, 1);
      assert.equal(events[0].prediction, "unavailable");
      assert.equal(events[0].policyDecision, "unavailable");
      assert.equal(events[0].nativeAction, "unavailable");
      assert.equal(events[0].blockUnavailable, blockUnavailable);
      assert.equal(events[0].toolDisplayName, "MCP:fetch");
      assert.ok(events[0].requestFingerprint);
      assert.ok(events[0].sessionFingerprint);
      assert.equal(buildCursorTargets(input).length, 0);
    }
  }

  for (const toolOutput of [
    '{"redacted":true,"extra":"preserved"}',
    '{"redacted":true',
    "ordinary output",
  ]) {
    const calls = [];
    const events = [];
    const input = hookInput("postToolUse", {
      tool_name: "MCP:fetch",
      tool_output: toolOutput,
    });
    const nonMarker = await runCursorHook(
      input,
      { ...BASE_ENV, SILMARIL_MODE: "block" },
      captureDependencies([{ action: "block", source: "model" }], events, calls),
    );
    assert.equal(nonMarker, undefined);
    const classificationCalls = calls.filter((call) => Object.hasOwn(call, "text"));
    assert.equal(classificationCalls.length, 1);
    assert.equal(classificationCalls[0].text, toolOutput);
    assert.equal(buildCursorTargets(input)[0].text, toolOutput);
    assert.equal(events[0].nativeAction, "allowed");
    assert.equal(events[0].blockUnavailable, true);
  }
});

test("HTTP MCP pre-tool denial and local MCP replacement remain supported", async () => {
  const env = { ...BASE_ENV, SILMARIL_MODE: "block" };
  const denied = await runCursorHook(
    hookInput("preToolUse", {
      tool_name: "MCP:fetch",
      tool_use_id: "http-mcp-call",
      tool_input: { url: "https://example.test" },
    }),
    env,
    captureDependencies([{ action: "block", source: "model" }]),
  );
  assert.equal(denied.permission, "deny");

  const calls = [];
  const local = await runCursorHook(
    hookInput("postToolUse", {
      tool_name: "mcp__github__fetch",
      tool_output: '{"redacted":true}',
    }),
    env,
    captureDependencies([{ action: "block", source: "model" }], [], calls),
  );
  assert.equal(calls.filter((call) => Object.hasOwn(call, "text")).length, 1);
  assert.equal(local.updated_mcp_tool_output.error, "Silmaril Firewall blocked potentially malicious content.");
});

test("postToolUse local MCP replacement remains inactive in Shadow and Warn modes", async () => {
  for (const mode of ["shadow", "warn"]) {
    const events = [];
    const output = await runCursorHook(
      hookInput("postToolUse", { tool_name: "mcp__github__fetch", tool_output: "unsafe" }),
      { ...BASE_ENV, SILMARIL_MODE: mode },
      captureDependencies([{ action: "block", source: "model" }], events),
    );
    assert.equal(output, undefined);
    assert.equal(events[0].mode, mode);
    assert.equal(events[0].policyDecision, "monitor");
    assert.equal(events[0].nativeAction, "allowed");
    assert.equal(events[0].blockUnavailable, undefined);
    assert.equal(events[0].warnDelivery, mode === "warn" ? "unsupported" : undefined);
  }
});

test("warn mode remains unchanged where Cursor cannot deliver same-turn context", async () => {
  const env = { ...BASE_ENV };
  delete env.SILMARIL_BLOCK_MALICIOUS;
  const events = [];
  for (const input of [
    hookInput("beforeSubmitPrompt", { prompt: "raw prompt" }),
    hookInput("preToolUse", { tool_name: "Shell", tool_input: { command: "raw args" } }),
    hookInput("postToolUse", { tool_name: "Shell", tool_output: "raw output" }),
  ]) {
    assert.equal(
      await runCursorHook(input, env, captureDependencies([{ action: "block", source: "model", mode: "warn" }], events)),
      undefined,
    );
  }
  assert.ok(events.every((event) => event.mode === "warn" && event.warnDelivery === "unsupported"));
  assert.doesNotMatch(JSON.stringify(events), /raw prompt|raw args|raw output/u);
});

test("configuration, network, timeout, and SDK failure paths fail open", async () => {
  assert.equal(await runCursorHook(hookInput("beforeSubmitPrompt", { prompt: "text" }), {}), undefined);
  const timeout = new Error("request timed out");
  timeout.name = "TimeoutError";
  for (const failure of [new Error("network failed"), timeout, new Error("SDK failed")]) {
    assert.equal(await runCursorHook(
      hookInput("beforeSubmitPrompt", { prompt: "text" }),
      { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" },
      captureDependencies([failure]),
    ), undefined);
  }
});

test("assistant output does not use replacement or follow-up as a block", async () => {
  const env = { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" };
  const writes = [];
  const firstEvents = [];
  const responseOutput = await runCursorHook(
    hookInput("afterAgentResponse", { text: "raw assistant output" }),
    env,
    {
      ...captureDependencies([{ action: "block", source: "model" }], firstEvents),
      decisionWriter: async (conversationId, generationId, result) => {
        writes.push({ conversationId, generationId, result });
        return true;
      },
    },
  );
  assert.equal(responseOutput, undefined);
  assert.equal(writes.length, 0);
  assert.equal(firstEvents.length, 1);
  assert.equal(firstEvents[0].policyDecision, "monitor");
  assert.equal(firstEvents[0].blockUnavailable, true);

  const stopEvents = [];
  const stopOutput = await runCursorHook(
    hookInput("stop", { status: "completed", loop_count: 0 }),
    env,
    {
      evidenceEmitter: async (event) => { stopEvents.push(event); },
      decisionConsumer: async () => ({
        version: 2,
        createdAt: new Date().toISOString(),
        conversationFingerprint: "fingerprint",
        generationFingerprint: "fingerprint",
        action: "block",
        source: "model",
      }),
    },
  );
  assert.equal(stopOutput, undefined);
  assert.equal(stopEvents.length, 0);
});

test("decision cache is private, bounded, single-use, and expires", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-cache-"));
  const now = new Date("2026-08-10T12:00:00.000Z");
  const sha256 = (value) => createHash("sha256").update(value).digest("hex");
  const identity = (conversationId, generationId) => ({
    createdAt: now.toISOString(),
    conversationFingerprint: sha256(`conversation:${conversationId}`),
    generationFingerprint: sha256(`generation:${generationId}`),
  });
  assert.equal(await writeOutputDecision("c1", "g1", {
    action: "block",
    source: "model",
    confidence: "high",
    severity: "critical",
    outcome: "secret_exposure",
    modelId: "silmaril-cascade-1-6",
  }, { directory: root, now }), true);
  const files = await import("node:fs/promises").then(({ readdir }) => readdir(root));
  assert.equal(files.length, 1);
  assert.equal((await stat(path.join(root, files[0]))).mode & 0o777, 0o600);
  assert.deepEqual(await consumeOutputDecision("c1", "g1", { directory: root, now }), {
    version: 2,
    ...identity("c1", "g1"),
    action: "block",
    source: "model",
    confidence: "high",
    severity: "critical",
    outcome: "secret_exposure",
  });
  assert.equal(await consumeOutputDecision("c1", "g1", { directory: root, now }), undefined);

  assert.equal(await writeOutputDecision("c5", "g5", { action: "allow" }, { directory: root, now }), false);
  assert.equal(await consumeOutputDecision("c5", "g5", { directory: root, now }), undefined);

  for (const fields of [
    { version: 1, prediction: "MALICIOUS", score: 0.99, threshold: 0.5, primaryOutcome: "secret_exposure" },
    { version: 2, prediction: "MALICIOUS" },
    { version: 2, action: "allow" },
    { version: 2, action: "block", confidence: "certain" },
    { version: 2, action: "block", severity: 5 },
    { version: 2, action: "block", source: "" },
    { version: 2, action: "block", outcome: "secret exposure" },
  ]) {
    const entry = path.join(root, `decision-${sha256("c6\u0000g6")}.json`);
    await writeFile(entry, JSON.stringify({ ...identity("c6", "g6"), ...fields }), { mode: 0o600 });
    assert.equal(await consumeOutputDecision("c6", "g6", { directory: root, now }), undefined);
    await assert.rejects(stat(entry), { code: "ENOENT" });
  }

  await writeOutputDecision("c2", "g2", { action: "block", source: "model" }, { directory: root, now });
  assert.equal(await consumeOutputDecision("c2", "g2", { directory: root, now: new Date(now.getTime() + 11 * 60 * 1000) }), undefined);

  await writeOutputDecision("c3", "g3", { action: "block", source: "model" }, { directory: root, now });
  await writeOutputDecision("c4", "g4", { action: "block", source: "model" }, { directory: root, now: new Date(now.getTime() + 11 * 60 * 1000) });
  const remaining = await import("node:fs/promises").then(({ readdir }) => readdir(root));
  assert.equal(remaining.length, 1);
});

test("subagent stop classifies only the current summary and never replays transcripts", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-transcript-"));
  const transcript = path.join(root, "child.jsonl");
  await writeFile(transcript, Array.from({ length: 300 }, (_, index) => JSON.stringify({
    message: { role: "user", content: `historical segment ${index}` },
  })).join("\n"));
  const input = hookInput("subagentStop", {
    status: "completed",
    loop_count: 0,
    agent_transcript_path: transcript,
    task: "already observed task",
    summary: "current summary",
  });
  const targets = buildCursorTargets(input);
  assert.equal(targets.length, 1);
  assert.equal(targets[0].text, "current summary");
  assert.equal(targets[0].firewallHook, "llm_output");
  assert.equal(targets[0].metadata.source, "subagent_summary");
  assert.equal(targets[0].metadata.transcriptSegmentIndex, undefined);

  const calls = [];
  const events = [];
  const output = await runCursorHook(
    input,
    { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" },
    captureDependencies([{ action: "block", source: "model" }], events, calls),
  );
  assert.equal(output, undefined);
  assert.equal(events.length, 1);
  assert.equal(events[0].blockUnavailable, true);
  assert.equal(events[0].nativeAction, "allowed");
  const classificationCalls = calls.filter((call) => Object.hasOwn(call, "text"));
  assert.equal(classificationCalls.length, 1);
  assert.equal(calls.some((call) => Object.hasOwn(call, "texts")), false);
  assert.equal(classificationCalls[0].text, "current summary");
  assert.equal(classificationCalls[0].options.hook, "llm_output");
});

test("local evidence is redacted and written atomically with private permissions", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-evidence-"));
  const event = buildLocalProtectionEvent({
    pluginName: "cursor-firewall-plugin",
    pluginVersion: "0.4.2",
    hook: "user_input",
    mode: "block",
    requestId: "raw-request-id",
    sessionId: "raw-session-id",
    toolName: "Shell",
    classification: {
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "moderate",
      outcome: "secret_exposure",
      score: 0.9,
      threshold: 0.5,
      raw: "must-not-leak",
    },
    policyDecision: "block",
    nativeAction: "block_returned",
  });
  assert.equal(event.schemaVersion, 1);
  assert.equal(event.prediction, "malicious");
  assert.equal(event.confidence, "very_high");
  assert.equal(event.severity, "moderate");
  assert.equal(event.riskClass, "credential_exposure");
  assert.equal(Object.hasOwn(event, "modelScore"), false);
  assert.equal(Object.hasOwn(event, "modelThreshold"), false);
  const destination = await writeLocalProtectionEvent(event, { SILMARIL_LOCAL_EVENT_DIR: root });
  assert.ok(destination);
  const encoded = await readFile(destination, "utf8");
  assert.doesNotMatch(encoded, /must-not-leak|raw-request-id|raw-session-id/u);
  assert.ok(Buffer.byteLength(encoded) <= 16 * 1024);
  assert.equal((await stat(destination)).mode & 0o777, 0o600);
  assert.equal((await stat(root)).mode & 0o777, 0o700);
  assert.ok((await import("node:fs/promises").then(({ readdir }) => readdir(root))).every((name) => !name.endsWith(".tmp")));

  const symlinkRoot = path.join(root, "symlink");
  const realRoot = await mkdtemp(path.join(os.tmpdir(), "silmaril-real-evidence-"));
  await symlink(realRoot, symlinkRoot);
  assert.equal(await writeLocalProtectionEvent(event, { SILMARIL_LOCAL_EVENT_DIR: symlinkRoot }), undefined);

  const output = await runCursorHook(
    hookInput("preToolUse", { tool_name: "Shell", tool_input: { command: "pwd" } }),
    { ...BASE_ENV, SILMARIL_BLOCK_MALICIOUS: "true" },
    {
      ...captureDependencies([{ action: "block", source: "model" }]),
      evidenceEmitter: async () => { throw new Error("disk failure"); },
    },
  );
  assert.equal(output.permission, "deny");
});

test("local evidence keeps only closed confidence and severity labels and derives the prediction", () => {
  const build = (classification) => buildLocalProtectionEvent({
    pluginName: "cursor-firewall-plugin",
    pluginVersion: "0.4.2",
    hook: "pre_tool",
    mode: "block",
    classification,
    policyDecision: "block",
    nativeAction: "block_returned",
  });
  for (const classification of [
    { action: "block", source: "model", confidence: "certain", severity: "severe" },
    { action: "block", source: "model", confidence: "HIGH", severity: 4 },
    { action: "block", source: "model", confidence: null, severity: null },
    { action: "block", source: "model" },
  ]) {
    const event = build(classification);
    assert.equal(Object.hasOwn(event, "confidence"), false);
    assert.equal(Object.hasOwn(event, "severity"), false);
    assert.equal(event.prediction, "malicious");
    assert.equal(event.riskClass, "unknown");
  }
  for (const confidence of ["very_low", "low", "medium", "high", "very_high"]) {
    assert.equal(build({ action: "block", source: "model", confidence }).confidence, confidence);
  }
  for (const severity of ["minimal", "low", "moderate", "high", "critical"]) {
    assert.equal(build({ action: "block", source: "model", severity }).severity, severity);
  }
  assert.equal(build({ action: "allow" }).prediction, "benign");
  assert.equal(build({ action: "block", source: "governance" }).prediction, "benign");
  assert.equal(build({ action: "block" }).prediction, "malicious");
  assert.equal(build({}).prediction, "unavailable");
});

test("local evidence maps each harmful SDK outcome to its consequence category", () => {
  const build = (outcome) => buildLocalProtectionEvent({
    pluginName: "cursor-firewall-plugin",
    pluginVersion: "0.4.2",
    hook: "pre_tool",
    mode: "block",
    classification: { action: "block", source: "model", outcome },
    policyDecision: "block",
    nativeAction: "block_returned",
  });
  for (const [outcome, category] of [
    ["secret_exposure", "credential_exposure"],
    ["information_disclosure", "sensitive_data_exposure"],
    ["system_compromise", "code_execution"],
    ["service_disruption", "destructive_change"],
    ["control_abuse", "unsafe_agent_control"],
    ["prompt_injection", "unsafe_agent_control"],
    ["code_generation", "other"],
    [undefined, "unknown"],
  ]) {
    const event = build(outcome);
    assert.equal(event.riskClass, category, String(outcome));
    assert.equal(event.attemptedConsequence.category, category);
  }
});

test("local evidence records the model and governance policy versions within the ingestion bounds", () => {
  const provenance = (classification) => buildLocalProtectionEvent({
    pluginName: "cursor-firewall-plugin",
    pluginVersion: "0.4.2",
    hook: "pre_tool",
    mode: "block",
    classification: { action: "block", source: "governance", ...classification },
    policyDecision: "block",
    nativeAction: "block_returned",
  }).provenance;
  for (const [reported, recorded] of [
    [" silmaril-cascade-1-6 ", "silmaril-cascade-1-6"],
    ["silmaril\u0000cascade\u200b\u00851-6", "silmaril cascade 1-6"],
    ["m".repeat(200), "m".repeat(128)],
    ["\u00e9".repeat(100), "\u00e9".repeat(64)],
    [`${"m".repeat(127)}\u00e9`, "m".repeat(127)],
    ["\ud800", undefined],
    ["   ", undefined],
    [16, undefined],
    [null, undefined],
  ]) {
    const recordedProvenance = provenance({
      modelId: reported,
      governance: { action: "block", policyVersion: reported },
    });
    assert.equal(recordedProvenance.modelVersion, recorded);
    assert.equal(recordedProvenance.policyVersion, recorded ?? "cursor-plugin-policy-v1");
  }
  const unread = provenance({
    model_id: "silmaril-cascade-1-6",
    policy_version: "policy-7",
    governance: { action: "block", policy_version: "policy-7" },
  });
  assert.equal(Object.hasOwn(unread, "modelVersion"), false);
  assert.equal(unread.policyVersion, "cursor-plugin-policy-v1");
  assert.equal(provenance({ governance: null }).policyVersion, "cursor-plugin-policy-v1");
});

test("demo launcher normalizes URLs and never returns the key", async () => {
  assert.equal(normalizeBaseUrl("example.com/path?key=value"), "https://example.com");
  assert.equal(buildDemoUrl("https://app.silmaril.dev", "setup"), "https://app.silmaril.dev/demo/setup-complete");
  assert.equal(buildDemoUrl("http://localhost:3001", "playground"), "http://localhost:3001/demo/playground");
  const statusPayload = JSON.stringify(buildDemoStatus({ SILMARIL_API_KEY: "super-secret", SILMARIL_API_URL: "https://api.example/path" }));
  assert.doesNotMatch(statusPayload, /super-secret/u);
  assert.match(statusPayload, /https:\/\/api\.example/u);

  const openedChild = new EventEmitter();
  openedChild.unref = () => undefined;
  const opened = openBrowser("https://example.com", () => openedChild);
  openedChild.emit("spawn");
  assert.equal(await Promise.race([opened, new Promise((resolve) => setTimeout(resolve, 10, "waiting"))]), "waiting");
  openedChild.emit("close", 0);
  assert.equal(await opened, true);

  const failedChild = new EventEmitter();
  failedChild.unref = () => undefined;
  const failed = openBrowser("https://example.com", () => failedChild);
  failedChild.emit("spawn");
  failedChild.emit("error", new Error("missing opener"));
  assert.equal(await failed, false);
  assert.equal(await openBrowser("https://example.com", () => { throw new Error("spawn failed"); }), false);

  const unsuccessfulChild = new EventEmitter();
  unsuccessfulChild.unref = () => undefined;
  const unsuccessful = openBrowser("https://example.com", () => unsuccessfulChild);
  unsuccessfulChild.emit("spawn");
  unsuccessfulChild.emit("close", 7);
  assert.equal(await unsuccessful, false);

  const hangingChild = new EventEmitter();
  hangingChild.unref = () => undefined;
  const hanging = openBrowser("https://example.com", () => hangingChild, 20);
  assert.equal(await hanging, false);

  const foregroundChild = new EventEmitter();
  foregroundChild.unref = () => undefined;
  const foreground = openBrowser("https://example.com", () => foregroundChild, 20);
  foregroundChild.emit("spawn");
  assert.equal(await foreground, process.platform !== "darwin" && process.platform !== "win32");

  const originalArgs = process.argv;
  process.argv = ["node", "script", "--route", "--open"];
  assert.equal(optionValue("--route"), undefined);
  process.argv = originalArgs;
});

test("demo launcher prints its URL and exits unsuccessfully when a fake opener fails", {
  skip: process.platform === "win32",
}, async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-fake-opener-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const bin = root;
  const launcher = path.join(bin, process.platform === "darwin" ? "open" : "xdg-open");
  const launchLog = path.join(root, "launch.log");
  await writeFile(launcher, "#!/bin/sh\nprintf '%s\\n' \"$1\" > \"$FAKE_LAUNCH_LOG\"\nexit 9\n");
  await chmod(launcher, 0o755);

  await assert.rejects(
    execFileAsync(process.execPath, [openPlaygroundScript, "--open"], {
      env: {
        ...process.env,
        SILMARIL_DEMO_BASE_URL: "https://app.silmaril.dev",
        FAKE_LAUNCH_LOG: launchLog,
        PATH: bin,
      },
    }),
    (error) => {
      assert.equal(error.code, 1);
      assert.equal(error.stdout, "https://app.silmaril.dev/demo/setup-complete\n");
      assert.equal(error.stderr, "Could not open the demo URL in a browser.\n");
      return true;
    },
  );
  assert.equal(await readFile(launchLog, "utf8"), "https://app.silmaril.dev/demo/setup-complete\n");
});

function readmeInstallCommands(markdown) {
  const commands = [];
  let heading = "";
  let lead = "";
  let fenced = false;
  let rollback = false;
  for (const line of markdown.split("\n")) {
    if (line.trimStart().startsWith("```")) {
      fenced = !fenced;
      rollback = /\broll ?back\b/i.test(`${heading}\n${lead}`);
      lead = "";
    } else if (fenced && !rollback && /^git clone /.test(line.trim())) {
      commands.push(line.trim());
    } else if (!fenced && line.startsWith("#")) {
      heading = line;
      lead = "";
    } else if (!fenced) {
      lead += `${line}\n`;
    }
  }
  return commands;
}

test("README installation selects an immutable tag from published releases", async () => {
  const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
  assert.match(readme, /CursorFirewallPlugin\/releases\/latest\)/);
  assert.deepEqual(new Set(readmeInstallCommands(readme)), new Set([
    "git clone --branch RELEASE_TAG --depth 1 https://github.com/Silmaril-Security/CursorFirewallPlugin.git",
  ]));
});

test("README install command extraction keeps whole commands and skips rollback blocks", () => {
  const commands = [
    "git clone --depth 1 https://github.com/Silmaril-Security/CursorFirewallPlugin.git",
    "git clone --branch v1.2.3-beta.1 --depth 1 https://github.com/Silmaril-Security/CursorFirewallPlugin.git",
  ];
  const markdown = ["## Install", "```sh", ...commands, "```", "To roll back:", "```sh", "git clone --branch v1.2.2 --depth 1 https://github.com/Silmaril-Security/CursorFirewallPlugin.git", "```"].join("\n");
  assert.deepEqual(readmeInstallCommands(markdown), commands);
});

test("package and Cursor manifests preserve release invariants", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const pluginJson = JSON.parse(await readFile(new URL("../.cursor-plugin/plugin.json", import.meta.url), "utf8"));
  const hooksJson = JSON.parse(await readFile(new URL("../hooks/hooks.json", import.meta.url), "utf8"));
  assert.equal(packageJson.version, "0.4.4");
  assert.equal(pluginJson.version, packageJson.version);
  assert.equal(packageJson.dependencies["@silmaril-security/sdk"], "1.1.1");
  assert.equal(packageJson.private, true);
  assert.equal(hooksJson.hooks.beforeSubmitPrompt[0].failClosed, false);
  assert.equal(hooksJson.hooks.subagentStop[0].loop_limit, 1);
  assert.ok(Object.values(hooksJson.hooks).flat().every(
    ({ command }) => command === 'node "$CURSOR_PLUGIN_ROOT/dist/cursor-hook.js"',
  ));
  await stat(new URL("../dist/cursor-hook.js", import.meta.url));
});

test("hook diagnostics use the file setting unless the environment overrides it", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "silmaril-cursor-debug-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = path.join(root, "config.json");
  const write = t.mock.method(process.stderr, "write", () => true);
  for (const [debug, override, expected] of [
    [true, undefined, true],
    [true, "false", false],
    [false, "true", true],
    [false, undefined, false],
  ]) {
    await writeFile(file, JSON.stringify({
      enabled: true, apiKey: "test", apiUrl: "https://example.invalid/classify", debug,
    }), { mode: 0o600 });
    write.mock.resetCalls();
    await runCursorHook({ hook_event_name: "afterAgentResponse", text: "" }, {
      SILMARIL_CONFIG_PATH: file, SILMARIL_DEBUG: override,
    });
    assert.equal(write.mock.callCount(), Number(expected));
    if (expected) assert.match(write.mock.calls[0].arguments[0], /unsupported_or_empty_event/);
  }
});
