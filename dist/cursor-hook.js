var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// node_modules/@silmaril-security/sdk/dist/chunk-7TKT3DRJ.js
import { AsyncLocalStorage } from "async_hooks";
function isReviewCompatibilityError(error) {
  return hasBrand(error, REVIEW_COMPATIBILITY_ERROR_BRAND);
}
function hasBrand(error, brand) {
  if (typeof error !== "object" && typeof error !== "function" || error === null) {
    return false;
  }
  try {
    return Object.getOwnPropertyDescriptor(error, brand)?.value === true;
  } catch {
    return false;
  }
}
function isOutcomesCompatibilityError(error) {
  return hasBrand(error, OUTCOMES_COMPATIBILITY_ERROR_BRAND);
}
function parseErrorBody(body) {
  try {
    const parsed = JSON.parse(body);
    if (!parsed || typeof parsed !== "object") {
      return { details: void 0, error: void 0, apiMessage: void 0 };
    }
    const data = parsed;
    return {
      details: data.details && typeof data.details === "object" ? data.details : void 0,
      error: typeof data.error === "string" ? data.error : void 0,
      apiMessage: typeof data.message === "string" ? data.message : void 0
    };
  } catch {
    return { details: void 0, error: void 0, apiMessage: void 0 };
  }
}
function resolveHooks(hooks) {
  if (hooks === void 0) {
    return DEFAULT_HOOKS;
  }
  const resolved = /* @__PURE__ */ new Set();
  for (const h of hooks) {
    if (!FIREWALL_HOOK_VALUES.has(h)) {
      throw new Error(`Invalid FirewallHook value: ${String(h)}`);
    }
    resolved.add(h);
  }
  return resolved;
}
function validateMode(value) {
  if (value === void 0 || value === "shadow" || value === "warn" || value === "block") {
    return value;
  }
  throw new Error("Firewall: mode must be shadow, warn, or block");
}
function retryBudget(maxRetries) {
  return Math.min(maxRetries, retryLimit.getStore() ?? maxRetries);
}
function conversationId(metadata) {
  const value = metadata?.conversationId;
  return typeof value === "string" && value.length > 0 ? value : void 0;
}
function validateLimit(name, value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`Firewall: ${name} must be a positive integer, got ${value}`);
  }
  return value;
}
function reportBackground(message, error) {
  console.warn(`silmaril.firewall: ${message}`, ...error === void 0 ? [] : [error]);
}
function settled(gate, signal) {
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
    void gate.then(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    });
  });
}
async function alongside(decide, run, parallel, discard = () => void 0, abort = () => void 0) {
  let produced;
  let running;
  let rejected = false;
  const start = () => running ??= Promise.resolve().then(run).then(
    (value) => {
      produced = { value };
      return value;
    },
    (error) => {
      rejected = true;
      throw error;
    }
  );
  let decided = !parallel;
  const failed = parallel ? new Promise((_resolve, reject) => start().catch((error) => {
    if (!decided) reject(error);
  })) : new Promise(() => void 0);
  failed.catch(() => void 0);
  const drop = (reason) => {
    if (running === void 0) return;
    if (!rejected) abort(reason);
    running.then(discard, () => void 0);
  };
  try {
    const result = await Promise.race([failed, decide(start, () => {
      decided = true;
    })]);
    if (produced === void 0 || !Object.is(produced.value, result)) {
      drop(new DOMException("An outcome handler replaced the result", "AbortError"));
    }
    return result;
  } catch (error) {
    drop(error);
    throw error;
  }
}
function decision(run) {
  return enclosing.run([...enclosing.getStore() ?? [], {}], run);
}
async function digest(text) {
  const bytes = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function verdictKey(message, threadId, mode, outcomes) {
  if (!threadId || !message.id) return void 0;
  try {
    const outcomesHash2 = await outcomes;
    return JSON.stringify([
      threadId,
      message.id,
      await digest(JSON.stringify([message.content, message.additional_kwargs])),
      mode,
      ...outcomesHash2 === void 0 ? [] : [outcomesHash2]
    ]);
  } catch {
    return void 0;
  }
}
function snapshotOutcomes(outcomes) {
  if (outcomes === void 0 || outcomes === null) return void 0;
  return Object.freeze(Object.fromEntries(Object.entries(outcomes).map(([slug, rule]) => [
    slug,
    typeof rule !== "object" || rule === null || Array.isArray(rule) ? rule : Object.freeze({
      ...rule,
      ...Array.isArray(rule.hooks) ? { hooks: Object.freeze([...rule.hooks]) } : {}
    })
  ])));
}
function withOutcomeSnapshot(options) {
  return options.outcomes === void 0 ? options : { ...options, outcomes: snapshotOutcomes(options.outcomes) };
}
function mergeOutcomes(...layers) {
  const rules = /* @__PURE__ */ new Map();
  for (const layer of layers) {
    for (const [slug, declared] of Object.entries(layer ?? {})) {
      if (typeof declared !== "string" && (typeof declared !== "object" || declared === null || Array.isArray(declared))) {
        throw new Error(`Firewall: outcome ${JSON.stringify(slug)} must be a prompt string or a rule object`);
      }
      const rule = validRule(slug, typeof declared === "string" ? { prompt: declared } : declared);
      if (rule.prompt === void 0 && rules.get(slug)?.prompt !== void 0) {
        throw new Error(`Firewall: custom outcome ${slug} needs a prompt; an earlier layer declares it with one`);
      }
      rules.set(slug, rule);
    }
  }
  return rules;
}
function validRule(slug, { prompt, hooks, handler }) {
  if (!SLUG.test(slug)) {
    throw new Error(`Firewall: ${JSON.stringify(slug)} is not a usable outcome slug`);
  }
  if (prompt === void 0) {
    if (handler === void 0) {
      throw new Error(`Firewall: outcome ${slug} needs a prompt or a handler`);
    }
  } else if (typeof prompt !== "string" || prompt.trim() === "") {
    throw new Error(`Firewall: custom outcome ${slug} needs a non-blank prompt`);
  } else if (LONE_SURROGATE.test(prompt)) {
    throw new Error(`Firewall: custom outcome ${slug} prompt is not valid Unicode text`);
  }
  if (hooks !== void 0 && (!Array.isArray(hooks) || hooks.length === 0 || !hooks.every((hook) => HOOKS.has(hook)))) {
    throw new Error(`Firewall: outcome ${slug} hooks must be a non-empty list of hook labels`);
  }
  if (handler !== void 0 && typeof handler !== "function") {
    throw new Error(`Firewall: outcome ${slug} handler must be a function`);
  }
  return {
    ...prompt === void 0 ? {} : { prompt },
    ...hooks === void 0 ? {} : { hooks: new Set(hooks) },
    ...handler === void 0 ? {} : { handler }
  };
}
function rulesFor(rules, hook) {
  const limited = hook === void 0 ? [...rules].find(([, rule]) => rule.hooks !== void 0 && rule.prompt !== void 0) : void 0;
  if (limited !== void 0) {
    throw new Error(`Firewall: custom outcome ${JSON.stringify(limited[0])} is limited to hooks; pass a hook`);
  }
  return new Map(
    [...rules].filter(([, rule]) => rule.hooks === void 0 || hook !== void 0 && rule.hooks.has(hook))
  );
}
function wireOutcomes(rules) {
  const prompts = [...rules].flatMap(([slug, rule]) => rule.prompt === void 0 ? [] : [[slug, rule.prompt]]);
  return prompts.length === 0 ? void 0 : Object.fromEntries(prompts);
}
function handlerId(handler) {
  let id = handlerIds.get(handler);
  if (id === void 0) {
    id = handlerCount++;
    handlerIds.set(handler, id);
  }
  return id;
}
async function outcomesHash(rules) {
  return rules.size === 0 ? void 0 : digest(JSON.stringify(
    [...rules].map(([slug, rule]) => [slug, rule.prompt ?? null, rule.handler === void 0 ? null : handlerId(rule.handler)])
  ));
}
function triggeredOutcomes(result) {
  return [...result.outcomes ?? [], ...result.outcome ? [result.outcome] : []];
}
function dispatchOrder(rules, result) {
  const triggered = new Set(triggeredOutcomes(result));
  const declared = [...rules].filter(([slug]) => triggered.has(slug));
  return [
    ...[...triggered].filter((slug) => !rules.has(slug)),
    ...declared.filter(([, rule]) => rule.prompt === void 0).map(([slug]) => slug),
    ...declared.filter(([, rule]) => rule.prompt !== void 0).map(([slug]) => slug)
  ];
}
function replying(respond) {
  return (content) => {
    if (content === void 0) {
      throw new FirewallMiddlewareError("ctx.respond() needs a reply; return nothing to keep the block");
    }
    return respond(content);
  };
}
async function runHandlers(rules, event, proceed) {
  const { result } = event;
  if (result.action === "allow" || (result.mode ?? "block") !== "block") {
    return proceed();
  }
  const triggered = dispatchOrder(rules, result);
  if (result.governance?.action === "block" || triggered.length === 0) {
    return event.block();
  }
  const run = async (index) => {
    const outcome = triggered[index];
    if (outcome === void 0) {
      return proceed();
    }
    let continued;
    let settled2 = false;
    const next = (...overrides) => {
      if (overrides.length > 0) {
        throw new FirewallMiddlewareError("next() takes no overrides in this SDK version");
      }
      if (continued !== void 0) {
        throw new FirewallMiddlewareError(`the ${outcome} handler called next() more than once`);
      }
      if (settled2) {
        throw new FirewallMiddlewareError(`the ${outcome} handler called next() after it returned`);
      }
      continued = run(index + 1);
      return continued;
    };
    const handler = rules.get(outcome)?.handler ?? ((ctx) => ctx.block());
    let returned;
    try {
      returned = await handler({ ...event, outcome, respond: replying(event.respond) }, next);
    } catch (error) {
      continued?.catch(() => void 0);
      throw error;
    } finally {
      settled2 = true;
    }
    if (returned !== void 0) {
      continued?.catch(() => void 0);
      return returned;
    }
    return continued ?? event.block();
  };
  return run(0);
}
function createEnforcer(firewall, options, plan) {
  const identity = (check) => ({
    ...check.toolName === void 0 ? {} : { toolName: check.toolName },
    ...check.toolCallId === void 0 ? {} : { toolCallId: check.toolCallId }
  });
  const notify = (result, check) => {
    const mode = plan.mode ?? result.mode ?? "block";
    options.onClassify?.({
      hook: check.hook,
      ...identity(check),
      text: check.text,
      result,
      blocked: result.action !== "allow",
      mode,
      shadowMode: mode === "shadow"
    });
  };
  const one = async (check, proceed, respond, signal, decided) => {
    if (!check.text.trim()) {
      return proceed();
    }
    const request = {
      hook: check.hook,
      ...check.toolName === void 0 ? {} : { toolName: check.toolName },
      ...plan.mode === void 0 ? {} : { mode: plan.mode },
      ...options.outcomes === void 0 ? {} : { outcomes: options.outcomes }
    };
    if (plan.background) {
      void firewall.observe(check.text, request).then((result2) => {
        if (result2 !== void 0) notify(result2, check);
      }).catch((error) => reportBackground("onClassify callback threw", error));
      return proceed();
    }
    const classify = () => firewall.classify(
      check.text,
      { ...request, ...signal === void 0 ? {} : { signal } }
    );
    const result = await (plan.parallel ? firewall.pending.submit(classify, void 0, signal) : classify());
    decided?.();
    if (plan.cancellable) signal?.throwIfAborted();
    notify(result, check);
    if (plan.cancellable) signal?.throwIfAborted();
    const built = /* @__PURE__ */ new Set();
    const returned = await firewall.enforce({
      result,
      text: check.text,
      hook: check.hook,
      ...check.toolName === void 0 ? {} : { toolName: check.toolName },
      ...check.toolInput === void 0 ? {} : { toolInput: check.toolInput },
      signal: signal ?? new AbortController().signal,
      outcomes: options.outcomes,
      block: () => {
        const error = new FirewallBlockedException({
          promptText: check.text,
          hook: check.hook,
          ...identity(check),
          result
        });
        options.onBlocked?.(error);
        throw error;
      },
      respond: (content) => {
        const reply = respond(content, check);
        built.add(reply);
        return reply;
      }
    }, async () => {
      const proceeded = await proceed();
      built.add(proceeded);
      return proceeded;
    });
    if (plan.cancellable) signal?.throwIfAborted();
    if (built.has(returned)) return returned;
    if (typeof returned !== "string") {
      throw new FirewallMiddlewareError(
        `the ${check.hook} handler returned a value that is not a reply; return next(), ctx.respond(content) or a string`
      );
    }
    return respond(returned, check);
  };
  return (checks, proceed, respond, signal, decided) => checks.reduceRight(
    (next, check) => () => one(check, next, respond, signal, decided),
    proceed
  )();
}
function toolInputOf(input) {
  if (typeof input !== "string") return input;
  try {
    const parsed = JSON.parse(input);
    return typeof parsed === "object" && parsed !== null ? parsed : input;
  } catch (error) {
    if (error instanceof SyntaxError) return input;
    throw error;
  }
}
function encodedLength(value) {
  return new TextEncoder().encode(value).byteLength;
}
function replyText(content) {
  if (typeof content === "string") return content;
  try {
    return JSON.stringify(content) ?? String(content);
  } catch {
    return String(content);
  }
}
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function stopped(finishReason) {
  return isRecord(finishReason) ? { ...finishReason, unified: "stop", raw: void 0 } : "stop";
}
function withReply(result, text) {
  const kept = (result.content ?? []).filter((part) => part?.type !== "text" && !part?.type?.startsWith("tool-"));
  return {
    ...result,
    ...Array.isArray(result.content) ? { content: [{ type: "text", text }, ...kept] } : { text },
    ...Array.isArray(result.toolCalls) ? { toolCalls: [] } : {},
    finishReason: stopped(result.finishReason)
  };
}
function repliedTurn(text) {
  let replied = false;
  return (chunk) => {
    const part = chunk;
    if (part?.type === "text-delta") {
      if (replied) return [];
      replied = true;
      return [{ ...part, ...part.textDelta === void 0 ? { delta: text } : { textDelta: text } }];
    }
    if (part?.type?.startsWith("tool-") || part?.type === "raw") return [];
    return part?.type === "finish" ? [{ ...part, finishReason: stopped(part.finishReason) }] : [chunk];
  };
}
function replyEnding(model) {
  return model?.specificationVersion === "v2" ? {
    finishReason: "stop",
    usage: { inputTokens: void 0, outputTokens: void 0, totalTokens: void 0 }
  } : {
    finishReason: { unified: "stop", raw: void 0 },
    usage: {
      inputTokens: { total: void 0, noCache: void 0, cacheRead: void 0, cacheWrite: void 0 },
      outputTokens: { total: void 0, text: void 0, reasoning: void 0 }
    }
  };
}
function replyStream(model, text) {
  return new ReadableStream({
    start(controller) {
      controller.enqueue({ type: "stream-start", warnings: [] });
      controller.enqueue({ type: "text-start", id: REPLY_TEXT_ID });
      controller.enqueue({ type: "text-delta", id: REPLY_TEXT_ID, delta: text });
      controller.enqueue({ type: "text-end", id: REPLY_TEXT_ID });
      controller.enqueue({ type: "finish", ...replyEnding(model) });
      controller.close();
    }
  });
}
var MAX_PROMPT_DISPLAY_LEN, FirewallBlockedException, REVIEW_COMPATIBILITY_ERROR_BRAND, ReviewCompatibilityError, OUTCOMES_COMPATIBILITY_ERROR_BRAND, OutcomesCompatibilityError, FirewallMiddlewareError, SilmarilApiError, HookLabel, FirewallHook, DEFAULT_HOOKS, INPUT_HOOKS, OUTPUT_HOOKS, ALL_HOOKS, FIREWALL_HOOK_TO_LABEL, FIREWALL_HOOK_VALUES, DEFAULT_MAX_CONCURRENT, DEFAULT_MAX_QUEUED, BACKGROUND_RETRIES, retryLimit, PendingVerdicts, enclosing, Deferred, REMEMBERED_LIMIT, Remembered, SLUG, LONE_SURROGATE, HOOKS, handlerIds, handlerCount, REPLY_TEXT_ID;
var init_chunk_7TKT3DRJ = __esm({
  "node_modules/@silmaril-security/sdk/dist/chunk-7TKT3DRJ.js"() {
    MAX_PROMPT_DISPLAY_LEN = 100;
    FirewallBlockedException = class _FirewallBlockedException extends Error {
      promptText;
      runId;
      hook;
      toolName;
      toolCallId;
      result;
      constructor(params) {
        super(_FirewallBlockedException.formatMessage(params));
        this.name = "FirewallBlockedException";
        this.promptText = params.promptText;
        this.runId = params.runId;
        this.hook = params.hook;
        this.toolName = params.toolName;
        this.toolCallId = params.toolCallId;
        this.result = params.result;
        Object.setPrototypeOf(this, _FirewallBlockedException.prototype);
      }
      static formatMessage(params) {
        const truncated = params.promptText.length > MAX_PROMPT_DISPLAY_LEN ? `${params.promptText.slice(0, MAX_PROMPT_DISPLAY_LEN)}...` : params.promptText;
        const decidedBy = params.result?.source === "governance" ? " governance policy" : "";
        return `Request blocked by Silmaril Firewall${decidedBy}: '${truncated}'`;
      }
    };
    REVIEW_COMPATIBILITY_ERROR_BRAND = /* @__PURE__ */ Symbol.for(
      "@silmaril-security/sdk/ReviewCompatibilityError"
    );
    ReviewCompatibilityError = class _ReviewCompatibilityError extends Error {
      requestedReview;
      acknowledgedReview;
      constructor(requestedReview, acknowledgedReview) {
        const detail = acknowledgedReview === void 0 ? "the response omitted its acknowledgement" : "the response acknowledgement did not match";
        super(`Silmaril review compatibility error: ${detail} for requested ${requestedReview} review`);
        this.name = "ReviewCompatibilityError";
        this.requestedReview = requestedReview;
        this.acknowledgedReview = acknowledgedReview;
        Object.defineProperty(this, REVIEW_COMPATIBILITY_ERROR_BRAND, {
          value: true,
          enumerable: false,
          configurable: false,
          writable: false
        });
        Object.setPrototypeOf(this, _ReviewCompatibilityError.prototype);
      }
    };
    OUTCOMES_COMPATIBILITY_ERROR_BRAND = /* @__PURE__ */ Symbol.for(
      "@silmaril-security/sdk/OutcomesCompatibilityError"
    );
    OutcomesCompatibilityError = class _OutcomesCompatibilityError extends Error {
      constructor(detail, options) {
        super(`Silmaril outcomes compatibility error: ${detail}; the custom outcomes were not evaluated`, options);
        this.name = "OutcomesCompatibilityError";
        Object.defineProperty(this, OUTCOMES_COMPATIBILITY_ERROR_BRAND, {
          value: true,
          enumerable: false,
          configurable: false,
          writable: false
        });
        Object.setPrototypeOf(this, _OutcomesCompatibilityError.prototype);
      }
    };
    FirewallMiddlewareError = class _FirewallMiddlewareError extends Error {
      constructor(message) {
        super(`Firewall: ${message}`);
        this.name = "FirewallMiddlewareError";
        Object.setPrototypeOf(this, _FirewallMiddlewareError.prototype);
      }
    };
    SilmarilApiError = class _SilmarilApiError extends Error {
      status;
      statusText;
      body;
      details;
      error;
      apiMessage;
      constructor(params) {
        const statusText = params.statusText ? ` ${params.statusText}` : "";
        super(`Silmaril API error ${params.status}${statusText}`);
        this.name = "SilmarilApiError";
        this.status = params.status;
        this.statusText = params.statusText;
        this.body = params.body;
        const parsed = parseErrorBody(params.body);
        this.details = params.details ?? parsed.details;
        this.error = params.error ?? parsed.error;
        this.apiMessage = params.apiMessage ?? parsed.apiMessage;
        Object.setPrototypeOf(this, _SilmarilApiError.prototype);
      }
    };
    HookLabel = {
      USER_INPUT: "user_input",
      SYSTEM_PROMPT: "system_prompt",
      TOOL_CALL: "tool_call",
      TOOL_RESPONSE: "tool_response",
      LLM_OUTPUT: "llm_output",
      UNKNOWN: "unknown"
    };
    FirewallHook = {
      LLM_START: "on_llm_start",
      CHAT_MODEL_START: "on_chat_model_start",
      TOOL_START: "on_tool_start",
      RETRIEVER_START: "on_retriever_start",
      LLM_END: "on_llm_end",
      TOOL_END: "on_tool_end",
      RETRIEVER_END: "on_retriever_end"
    };
    DEFAULT_HOOKS = /* @__PURE__ */ new Set([
      FirewallHook.LLM_START,
      FirewallHook.CHAT_MODEL_START,
      FirewallHook.TOOL_START,
      FirewallHook.TOOL_END,
      FirewallHook.LLM_END
    ]);
    INPUT_HOOKS = /* @__PURE__ */ new Set([
      FirewallHook.LLM_START,
      FirewallHook.CHAT_MODEL_START,
      FirewallHook.TOOL_START,
      FirewallHook.RETRIEVER_START
    ]);
    OUTPUT_HOOKS = /* @__PURE__ */ new Set([
      FirewallHook.LLM_END,
      FirewallHook.TOOL_END,
      FirewallHook.RETRIEVER_END
    ]);
    ALL_HOOKS = /* @__PURE__ */ new Set([
      ...INPUT_HOOKS,
      ...OUTPUT_HOOKS
    ]);
    FIREWALL_HOOK_TO_LABEL = {
      [FirewallHook.CHAT_MODEL_START]: HookLabel.USER_INPUT,
      [FirewallHook.LLM_START]: HookLabel.USER_INPUT,
      [FirewallHook.TOOL_START]: HookLabel.TOOL_CALL,
      [FirewallHook.TOOL_END]: HookLabel.TOOL_RESPONSE,
      [FirewallHook.RETRIEVER_START]: HookLabel.TOOL_CALL,
      [FirewallHook.RETRIEVER_END]: HookLabel.TOOL_RESPONSE,
      [FirewallHook.LLM_END]: HookLabel.LLM_OUTPUT
    };
    FIREWALL_HOOK_VALUES = new Set(Object.values(FirewallHook));
    DEFAULT_MAX_CONCURRENT = 32;
    DEFAULT_MAX_QUEUED = 64;
    BACKGROUND_RETRIES = 1;
    retryLimit = new AsyncLocalStorage();
    PendingVerdicts = class {
      constructor(maxConcurrent, maxQueued) {
        this.maxConcurrent = maxConcurrent;
        this.maxQueued = maxQueued;
      }
      maxConcurrent;
      maxQueued;
      gates = /* @__PURE__ */ new Map();
      depths = /* @__PURE__ */ new Map();
      outstanding = /* @__PURE__ */ new Set();
      waiting = [];
      flushes = /* @__PURE__ */ new Set();
      draining;
      running = 0;
      background = 0;
      /**
       * Start a classification the caller joins by awaiting the returned promise.
       * An aborted signal stops it waiting for its turn; later classifications keep their order.
       */
      submit(call, conversation, signal) {
        const pending = this.start(call, conversation, signal);
        pending.catch(() => void 0);
        return pending;
      }
      /** Start a classification nobody joins; failures are reported, never thrown. */
      observe(call, conversation) {
        const conversationFull = conversation !== void 0 && (this.depths.get(conversation) ?? 0) >= this.maxQueued;
        if (conversationFull || this.background >= this.maxConcurrent * this.maxQueued) {
          reportBackground("dropped background classification: queue is full");
          return Promise.resolve(void 0);
        }
        this.background++;
        const pending = this.start(() => retryLimit.run(BACKGROUND_RETRIES, call), conversation, void 0);
        const release = () => {
          this.background--;
        };
        pending.then(release, release);
        return pending.catch((error) => {
          reportBackground("background classification failed", error);
          if (isOutcomesCompatibilityError(error)) {
            for (const flush of this.flushes) flush.unevaluated ??= error;
          }
          return void 0;
        });
      }
      /**
       * Wait until every classification started so far has finished. Rejects with
       * the first `OutcomesCompatibilityError` a background classification hit
       * while this drain waited, which nothing else would surface; a later drain
       * does not see it.
       */
      async drain() {
        const flush = {};
        this.flushes.add(flush);
        try {
          do {
            this.draining ??= this.settle().finally(() => {
              this.draining = void 0;
            });
            await this.draining;
          } while (this.outstanding.size > 0);
        } finally {
          this.flushes.delete(flush);
        }
        if (flush.unevaluated !== void 0) {
          throw flush.unevaluated;
        }
      }
      async settle() {
        while (this.outstanding.size > 0) {
          await Promise.allSettled([...this.outstanding]);
        }
      }
      start(call, conversation, signal) {
        const previous = conversation === void 0 ? void 0 : this.gates.get(conversation);
        const pending = this.run(call, previous, signal);
        this.outstanding.add(pending);
        if (conversation !== void 0) {
          const gate = Promise.allSettled([previous, pending]).then(() => void 0);
          this.gates.set(conversation, gate);
          this.depths.set(conversation, (this.depths.get(conversation) ?? 0) + 1);
          void gate.then(() => {
            if (this.gates.get(conversation) === gate) {
              this.gates.delete(conversation);
            }
          });
        }
        const finish = () => {
          this.outstanding.delete(pending);
          if (conversation === void 0) {
            return;
          }
          const depth = (this.depths.get(conversation) ?? 1) - 1;
          if (depth > 0) {
            this.depths.set(conversation, depth);
          } else {
            this.depths.delete(conversation);
          }
        };
        pending.then(finish, finish);
        return pending;
      }
      async run(call, previous, signal) {
        signal?.throwIfAborted();
        if (previous !== void 0) {
          await settled(previous, signal);
        }
        await this.acquire(signal);
        try {
          return await call();
        } finally {
          const next = this.waiting.shift();
          if (next) {
            next();
          } else {
            this.running--;
          }
        }
      }
      acquire(signal) {
        signal?.throwIfAborted();
        if (this.running < this.maxConcurrent) {
          this.running++;
          return Promise.resolve();
        }
        return new Promise((resolve, reject) => {
          const onAbort = () => {
            const position = this.waiting.indexOf(grant);
            if (position >= 0) {
              this.waiting.splice(position, 1);
              reject(signal?.reason);
            }
          };
          const grant = () => {
            signal?.removeEventListener("abort", onAbort);
            resolve();
          };
          this.waiting.push(grant);
          signal?.addEventListener("abort", onAbort, { once: true });
        });
      }
    };
    enclosing = new AsyncLocalStorage();
    Deferred = class {
      scopes = /* @__PURE__ */ new Map();
      add(scope, promise) {
        const verdict = {
          promise,
          deferredInside: enclosing.getStore() ?? [],
          passed: false,
          failed: false,
          failure: void 0
        };
        promise.then(
          () => {
            verdict.passed = true;
          },
          (error) => {
            verdict.failed = true;
            verdict.failure = error;
          }
        );
        const verdicts = this.scopes.get(scope) ?? [];
        verdicts.push(verdict);
        this.scopes.set(scope, verdicts);
      }
      /**
       * Wait for the scope's verdicts and throw the first failure. A join made from
       * inside a decision waits only for the verdicts deferred inside it.
       */
      async join(scope) {
        const inside = enclosing.getStore() ?? [];
        for (const verdict of [...this.scopes.get(scope) ?? []]) {
          if (!inside.every((entered) => verdict.deferredInside.includes(entered))) continue;
          await verdict.promise.catch(() => void 0);
          if (verdict.failed) {
            throw verdict.failure;
          }
        }
        const unfinished = (this.scopes.get(scope) ?? []).filter((verdict) => !verdict.passed);
        if (unfinished.length > 0) {
          this.scopes.set(scope, unfinished);
        } else {
          this.scopes.delete(scope);
        }
      }
      /** Throw the failure of a verdict that has already landed, without waiting for the rest. */
      check(scope) {
        const landed = this.scopes.get(scope)?.find((verdict) => verdict.failed);
        if (landed !== void 0) {
          throw landed.failure;
        }
      }
      /** True when every verdict in every scope has passed. */
      idle() {
        return [...this.scopes.values()].every((verdicts) => verdicts.every((verdict) => verdict.passed));
      }
      /** Resolve once every verdict known now has settled, whether it passed or failed. */
      async settled() {
        await Promise.allSettled([...this.scopes.values()].flat().map((verdict) => verdict.promise));
      }
      /** Forget a scope once its execution has ended. */
      drop(scope) {
        this.scopes.delete(scope);
      }
      clear() {
        this.scopes.clear();
      }
    };
    REMEMBERED_LIMIT = 1024;
    Remembered = class {
      entries = /* @__PURE__ */ new Map();
      get(key) {
        if (key === void 0 || !this.entries.has(key)) return void 0;
        const value = this.entries.get(key);
        this.set(key, value);
        return value;
      }
      set(key, value) {
        this.entries.delete(key);
        this.entries.set(key, value);
        while (this.entries.size > REMEMBERED_LIMIT) this.entries.delete(this.entries.keys().next().value);
      }
      take(key) {
        const value = this.entries.get(key);
        this.entries.delete(key);
        return value;
      }
    };
    SLUG = /^[a-z][a-z0-9_]{0,63}$/;
    LONE_SURROGATE = new RegExp("\\p{Cs}", "u");
    HOOKS = new Set(Object.values(HookLabel).filter((hook) => hook !== HookLabel.UNKNOWN));
    handlerIds = /* @__PURE__ */ new WeakMap();
    handlerCount = 0;
    REPLY_TEXT_ID = "silmaril-firewall-reply";
  }
});

// node_modules/@silmaril-security/sdk/dist/chunk-DS7IZJX2.js
function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : void 0;
}
function validThreadId(value) {
  return typeof value === "string" && value.trim().length > 0 ? value : void 0;
}
function threadIds(first, second) {
  if (first === void 0) return second === void 0 ? NO_THREAD_IDS : Object.freeze([second]);
  return Object.freeze(second === void 0 || second === first ? [first] : [first, second]);
}
function nativeThreadId(runtime, metadata, inherited, currentConfig) {
  const explicit = record(record(runtime)?.configurable);
  const current = record(record(currentConfig)?.configurable);
  for (const candidate of [explicit, current, record(metadata)]) {
    if (candidate && Object.prototype.hasOwnProperty.call(candidate, "thread_id")) {
      return validThreadId(candidate.thread_id);
    }
  }
  return inherited;
}
function rejectConversationOptions(options) {
  if ("conversationId" in options || "conversation_id" in options) {
    throw new TypeError("conversationId/conversation_id was removed. Pass the native configurable.thread_id when invoking the agent or runnable instead.");
  }
}
var NO_THREAD_IDS, RunThreadIdentity;
var init_chunk_DS7IZJX2 = __esm({
  "node_modules/@silmaril-security/sdk/dist/chunk-DS7IZJX2.js"() {
    NO_THREAD_IDS = Object.freeze([]);
    RunThreadIdentity = class {
      constructor(boundIdentity, currentConfig = () => void 0) {
        this.boundIdentity = boundIdentity;
        this.currentConfig = currentConfig;
      }
      boundIdentity;
      currentConfig;
      runs = /* @__PURE__ */ new Map();
      children = /* @__PURE__ */ new Map();
      start(runId, parentRunId, metadata) {
        const discarded = this.finish(runId);
        if (this.runs.size >= 4096) {
          const oldestRoot = [...this.runs].find(([, run]) => run.parentRunId === void 0 || !this.runs.has(run.parentRunId))?.[0] ?? this.runs.keys().next().value;
          if (oldestRoot !== void 0) discarded.push(...this.finish(oldestRoot));
        }
        const parent = parentRunId === void 0 ? void 0 : this.runs.get(parentRunId);
        const inherited = parent?.threadId;
        const exposed = record(metadata);
        const hasExposedThread = exposed !== void 0 && Object.prototype.hasOwnProperty.call(exposed, "thread_id");
        const candidate = hasExposedThread ? validThreadId(exposed.thread_id) : void 0;
        let threadId;
        let untrustedThreadIds;
        let graphProven;
        if (this.boundIdentity && parent === void 0) {
          threadId = this.boundIdentity.threadId;
          untrustedThreadIds = threadIds(threadId, candidate);
          graphProven = false;
        } else if (exposed && (typeof exposed.langgraph_node === "string" || typeof exposed.langgraph_step === "number")) {
          threadId = nativeThreadId(void 0, exposed, inherited, this.currentConfig());
          untrustedThreadIds = NO_THREAD_IDS;
          graphProven = true;
        } else if (hasExposedThread) {
          if (candidate === void 0) {
            threadId = void 0;
            untrustedThreadIds = NO_THREAD_IDS;
            graphProven = false;
          } else if (parent?.graphProven && candidate === inherited) {
            threadId = inherited;
            untrustedThreadIds = NO_THREAD_IDS;
            graphProven = true;
          } else if (parent && (candidate === inherited || parent.untrustedThreadIds.includes(candidate))) {
            threadId = void 0;
            untrustedThreadIds = parent.untrustedThreadIds;
            graphProven = false;
          } else {
            threadId = candidate;
            untrustedThreadIds = threadIds(candidate);
            graphProven = false;
          }
        } else if (parent?.graphProven) {
          threadId = inherited;
          untrustedThreadIds = NO_THREAD_IDS;
          graphProven = true;
        } else {
          threadId = void 0;
          untrustedThreadIds = parent?.untrustedThreadIds ?? NO_THREAD_IDS;
          graphProven = false;
        }
        this.runs.set(runId, { threadId, untrustedThreadIds, parentRunId, graphProven });
        if (parentRunId !== void 0 && parentRunId !== runId) {
          const children = this.children.get(parentRunId) ?? /* @__PURE__ */ new Set();
          children.add(runId);
          this.children.set(parentRunId, children);
        }
        return discarded;
      }
      /** The outermost tracked ancestor, which scopes verdicts deferred by its descendants. */
      root(runId) {
        const visited = /* @__PURE__ */ new Set([runId]);
        let current = runId;
        for (; ; ) {
          const parent = this.runs.get(current)?.parentRunId;
          if (parent === void 0 || visited.has(parent) || !this.runs.has(parent)) {
            return current;
          }
          visited.add(parent);
          current = parent;
        }
      }
      get(runId) {
        const run = this.runs.get(runId);
        return run ? run.threadId : this.boundIdentity?.threadId;
      }
      finish(runId) {
        const pending = [runId];
        const seen = /* @__PURE__ */ new Set();
        while (pending.length) {
          const id = pending.pop();
          if (seen.has(id)) continue;
          seen.add(id);
          pending.push(...this.children.get(id) ?? []);
          this.children.delete(id);
          const parent = this.runs.get(id)?.parentRunId;
          this.runs.delete(id);
          if (parent !== void 0) {
            const siblings = this.children.get(parent);
            siblings?.delete(id);
            if (siblings?.size === 0) this.children.delete(parent);
          }
        }
        return [...seen];
      }
    };
  }
});

// node_modules/@silmaril-security/sdk/dist/adapters/langchain.js
var langchain_exports = {};
__export(langchain_exports, {
  createLangChainHandler: () => createLangChainHandler,
  protectLangChainRunnable: () => protectLangChainRunnable
});
function extractTextFromPrompts(prompts) {
  return prompts.map((p) => p.trim()).filter((p) => p.length > 0).join("\n");
}
function extractTextFromToolInput(inputStr) {
  return inputStr.trim();
}
function extractTextFromLLMResult(response) {
  const parts = [];
  for (const genList of response.generations ?? []) {
    for (const gen of genList) {
      const text = (gen.text ?? "").trim();
      if (text) {
        parts.push(text);
      }
    }
  }
  return parts.join("\n");
}
function extractTextFromDocuments(documents) {
  const parts = [];
  for (const doc of documents) {
    const text = (doc.pageContent ?? "").trim();
    if (text) {
      parts.push(text);
    }
  }
  return parts.join("\n");
}
function toolOutputText(output) {
  const message = output;
  return typeof message === "object" && message !== null && typeof message._getType === "function" ? extractMessageText(message.content) : String(output);
}
function getMessageRole(message) {
  if (typeof message.role === "string") {
    return message.role.toLowerCase();
  }
  if (typeof message.type === "string") {
    return message.type.toLowerCase();
  }
  const legacyType = message.getType?.() ?? message._getType?.();
  return typeof legacyType === "string" ? legacyType.toLowerCase() : "";
}
function extractMessageText(content) {
  if (content === void 0) {
    return "";
  }
  if (typeof content === "string") {
    return content;
  }
  const parts = [];
  for (const block of content) {
    if (typeof block === "string") {
      parts.push(block);
    } else if (block && block.type === "text") {
      parts.push(block.text ?? "");
    }
  }
  return parts.join(" ");
}
function findLastUserMessage2(messages) {
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (USER_ROLES.has(getMessageRole(msg))) {
      return msg;
    }
  }
  return void 0;
}
async function createLangChainHandler(firewall, options = {}) {
  return buildLangChainHandler(firewall, withOutcomeSnapshot(options));
}
async function buildLangChainHandler(firewall, options, boundIdentity, hold, native = false) {
  rejectConversationOptions(options);
  const { ensureConfig } = await import("@langchain/core/runnables");
  const threads = new RunThreadIdentity(boundIdentity, () => ensureConfig());
  const { BaseTracer } = await import("@langchain/core/tracers/base");
  const deferred = new Deferred();
  const dropScope = (runId) => {
    if (threads.root(runId) === runId) {
      deferred.drop(runId);
    }
  };
  const toolNames = /* @__PURE__ */ new Map();
  const MAX_TOOL_NAMES = 4096;
  let finishRun = (runId) => {
    dropScope(runId);
    threads.finish(runId);
  };
  const enabledHooks = resolveHooks(options.hooks);
  const includeTool = options.includeTool ?? true;
  const failOpen = options.failOpen ?? true;
  const logger = options.logger ?? ((message, error) => {
    console.warn(`silmaril.firewall: ${message}`, error);
  });
  const requestedMode = validateMode(options.mode) ?? (options.shadowMode === void 0 ? firewall.mode : options.shadowMode ? "shadow" : "block");
  const onClassify = options.onClassify;
  const fireOnClassify = (event) => {
    if (!onClassify) {
      return;
    }
    try {
      onClassify(event);
    } catch (err) {
      logger("onClassify callback threw", err);
    }
  };
  const parallel = options.parallel ?? false;
  const background = (requestedMode === "shadow" || requestedMode === "warn") && failOpen;
  const outcomesKey = firewall.outcomesHash(
    FIREWALL_HOOK_TO_LABEL[FirewallHook.CHAT_MODEL_START],
    options.outcomes
  );
  outcomesKey.catch(() => void 0);
  const notify = (result, text, hookLabel, runId, toolName) => {
    const effectiveMode2 = requestedMode ?? result.mode ?? "block";
    fireOnClassify({
      hook: hookLabel,
      ...toolName !== void 0 ? { toolName } : {},
      runId,
      text,
      result,
      blocked: result.action !== "allow",
      mode: effectiveMode2,
      shadowMode: effectiveMode2 === "shadow"
    });
  };
  const report = async (result, text, hookLabel, runId, request, answers, toolName, toolInput) => {
    notify(result, text, hookLabel, runId, toolName);
    const blocked = () => new FirewallBlockedException({
      promptText: text,
      runId,
      hook: hookLabel,
      ...toolName !== void 0 ? { toolName } : {},
      result
    });
    const returned = await firewall.enforce({
      result,
      text,
      hook: hookLabel,
      ...toolName !== void 0 ? { toolName } : {},
      ...toolInput !== void 0 ? { toolInput } : {},
      ...request.metadata !== void 0 ? { metadata: request.metadata } : {},
      signal: boundIdentity?.signal ?? new AbortController().signal,
      outcomes: options.outcomes,
      block: () => {
        throw blocked();
      },
      respond: (content) => {
        if (!answers) throw blocked();
        return new OutcomeReply(blocked(), content, handler);
      }
    }, async () => void 0);
    if (returned instanceof OutcomeReply) {
      throw returned;
    }
    if (returned !== void 0) {
      throw answers ? new OutcomeReply(blocked(), returned, handler) : blocked();
    }
    return result.action === "allow" || (requestedMode ?? result.mode ?? "block") !== "block";
  };
  const classifyEvent = async (text, hookLabel, runId, request, toolName, queue, answers, toolInput) => {
    let result;
    try {
      result = await queue(() => firewall.classify(text, request));
    } catch (err) {
      if (isReviewCompatibilityError(err) || isOutcomesCompatibilityError(err)) {
        throw err;
      }
      if (!failOpen) {
        throw err;
      }
      logger("classification failed, allowing prompt through", err);
      return false;
    }
    return report(result, text, hookLabel, runId, request, answers, toolName, toolInput);
  };
  const settle = (runId) => deferred.join(threads.root(runId));
  const holdModelStart = () => {
    let started = () => void 0;
    hold?.add(HOLD, new Promise((resolve) => {
      started = resolve;
    }));
    return started;
  };
  const settleRoot = async (runId) => {
    if (threads.root(runId) === runId) {
      await settle(runId);
    }
  };
  const checkLanded = (runId) => {
    try {
      deferred.check(threads.root(runId));
    } catch (error) {
      finishRun(runId);
      throw error;
    }
  };
  const classify = async (text, hook, runId, toolName, onAllowed, toolInput) => {
    const answers = hold !== void 0 && (native || threads.root(runId) === runId);
    const request = {
      hook,
      metadata: {
        langgraph: { run_id: runId },
        ...threads.get(runId) === void 0 ? {} : { conversationId: threads.get(runId) }
      },
      ...requestedMode !== void 0 ? { mode: requestedMode } : {},
      ...toolName !== void 0 ? { toolName } : {},
      ...options.outcomes !== void 0 ? { outcomes: options.outcomes } : {}
    };
    const conversation = conversationId(request.metadata);
    const check = async (queue = (call) => call()) => {
      if (await classifyEvent(text, hook, runId, request, toolName, queue, answers, toolInput)) onAllowed?.();
    };
    const queued = (call) => firewall.pending.submit(call, conversation);
    try {
      if (background) {
        void firewall.observe(text, request).then((result) => {
          if (result !== void 0) {
            notify(result, text, hook, runId, toolName);
            onAllowed?.();
          }
        });
      } else if (!parallel) {
        await check();
      } else if (DEFERRED_LABELS.has(hook)) {
        const verdict = decision(() => check(queued));
        deferred.add(threads.root(runId), verdict);
        hold?.add(HOLD, verdict);
      } else {
        await settle(runId);
        await check(queued);
      }
    } catch (error) {
      finishRun(runId);
      throw error;
    }
  };
  function serialized(value, name) {
    if (value && typeof value === "object" && "id" in value && Array.isArray(value.id)) return value;
    return { lc: 1, type: "not_implemented", id: [name] };
  }
  class SilmarilFirewallHandler extends BaseTracer {
    name = "silmaril_firewall_handler";
    raiseError = true;
    awaitHandlers = true;
    // LangChain clears runnable context inside ordinary callbacks. Its synchronous
    // tracer pre-start hooks capture native config before that boundary. Runs are
    // memory-only and every terminal path discards both native tracer maps.
    async persistRun() {
    }
    getRunById(runId) {
      return runId === void 0 ? void 0 : this.runMap.get(runId);
    }
    // Only lifecycle identity is needed. Do not retain prompts, outputs, token
    // events, or completed children when upstream omits a cancellation callback.
    _addRunToRunMap(run) {
      return super._addRunToRunMap({
        ...run,
        inputs: {},
        extra: {},
        serialized: {},
        tags: [],
        child_runs: [],
        events: []
      });
    }
    _addChildRun() {
    }
    async _endTrace(run) {
      try {
        await super._endTrace(run);
      } finally {
        run.inputs = {};
        delete run.outputs;
        delete run.error;
        run.extra = {};
        run.events = [];
        run.child_runs = [];
      }
    }
    async handleText() {
    }
    async handleAgentAction() {
    }
    async handleAgentEnd() {
    }
    async handleLLMNewToken(_token, _idx, runId) {
      if (hold === void 0) checkLanded(runId);
      return this.getRunById(runId) ?? this._createRunForLLMStart(serialized(void 0, "llm"), [], runId);
    }
    capture(runId, parentRunId, metadata) {
      for (const id of threads.start(runId, parentRunId, metadata)) {
        deferred.drop(id);
        this.runMap.delete(id);
        this.runTreeMap?.delete(id);
      }
    }
    finishAll() {
      for (const id of [...this.runMap.keys()]) this.finishRun(id);
      deferred.clear();
      this.runTreeMap?.clear();
    }
    finishRun(runId) {
      for (const id of threads.finish(runId)) {
        this.runMap.delete(id);
        this.runTreeMap?.delete(id);
      }
    }
    _createRunForLLMStart(...args) {
      this.capture(args[2], args[3], args[6]);
      return super._createRunForLLMStart(...args);
    }
    _createRunForChatModelStart(...args) {
      this.capture(args[2], args[3], args[6]);
      return super._createRunForChatModelStart(...args);
    }
    _createRunForChainStart(...args) {
      this.capture(args[2], args[3], args[5]);
      return super._createRunForChainStart(...args);
    }
    _createRunForToolStart(...args) {
      this.capture(args[2], args[3], args[5]);
      return super._createRunForToolStart(...args);
    }
    _createRunForRetrieverStart(...args) {
      this.capture(args[2], args[3], args[5]);
      return super._createRunForRetrieverStart(...args);
    }
    async handleChatModelStart(llm, messages, runId, parentRunId, extraParams, tags, metadata) {
      const started = holdModelStart();
      try {
        return await this.startChatModel(llm, messages, runId, parentRunId, extraParams, tags, metadata);
      } finally {
        started();
      }
    }
    async startChatModel(llm, messages, runId, parentRunId, extraParams, tags, metadata) {
      const batches = messages;
      const run = this.getRunById(runId) ?? this._createRunForChatModelStart(
        serialized(llm, "chat_model"),
        messages,
        runId,
        parentRunId,
        extraParams,
        tags,
        metadata
      );
      if (enabledHooks.has(FirewallHook.CHAT_MODEL_START)) {
        const lastUser = findLastUserMessage2(batches.flat());
        const text = lastUser ? extractMessageText(lastUser.content).trim() : "";
        const key = lastUser === void 0 ? void 0 : await verdictKey(lastUser, threads.get(runId), requestedMode, outcomesKey);
        if (text && firewall.verdicts.get(key) !== false) {
          await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.CHAT_MODEL_START], runId, void 0, () => {
            if (key !== void 0) firewall.verdicts.set(key, false);
          });
        }
      }
      return run;
    }
    async handleLLMStart(llm, prompts, runId, parentRunId, extraParams, tags, metadata) {
      const started = holdModelStart();
      try {
        const run = this.getRunById(runId) ?? this._createRunForLLMStart(
          serialized(llm, "llm"),
          prompts,
          runId,
          parentRunId,
          extraParams,
          tags,
          metadata
        );
        if (enabledHooks.has(FirewallHook.LLM_START)) {
          const text = extractTextFromPrompts(prompts);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.LLM_START], runId);
        }
        return run;
      } finally {
        started();
      }
    }
    async handleToolStart(tool, inputStr, runId, parentRunId, tags, metadata, runName) {
      const toolName = tool?.name ?? tool?.kwargs?.name ?? runName;
      if (toolName !== void 0) {
        toolNames.set(runId, toolName);
        if (toolNames.size > MAX_TOOL_NAMES) toolNames.delete(toolNames.keys().next().value);
      }
      const run = this.getRunById(runId) ?? this._createRunForToolStart(
        serialized(tool, toolName ?? "tool"),
        inputStr,
        runId,
        parentRunId,
        tags,
        metadata,
        toolName
      );
      if (includeTool && enabledHooks.has(FirewallHook.TOOL_START)) {
        const text = extractTextFromToolInput(inputStr);
        if (text) {
          await classify(
            text,
            FIREWALL_HOOK_TO_LABEL[FirewallHook.TOOL_START],
            runId,
            toolName,
            void 0,
            toolInputOf(inputStr)
          );
        }
      }
      return run;
    }
    async handleRetrieverStart(retriever, query, runId, parentRunId, tags, metadata) {
      const run = this.getRunById(runId) ?? this._createRunForRetrieverStart(
        serialized(retriever, "retriever"),
        query,
        runId,
        parentRunId,
        tags,
        metadata
      );
      if (enabledHooks.has(FirewallHook.RETRIEVER_START) && query.trim()) {
        await classify(query.trim(), FIREWALL_HOOK_TO_LABEL[FirewallHook.RETRIEVER_START], runId);
      }
      return run;
    }
    async handleLLMEnd(output, runId) {
      try {
        if (!this.getRunById(runId)) this._createRunForLLMStart(serialized(void 0, "llm"), [], runId);
        await settle(runId);
        if (enabledHooks.has(FirewallHook.LLM_END)) {
          const text = extractTextFromLLMResult(output);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.LLM_END], runId);
        }
        return await super.handleLLMEnd(output, runId);
      } finally {
        finishRun(runId);
      }
    }
    async handleToolEnd(output, runId, _parentRunId, _tags, kwargs) {
      try {
        if (!this.getRunById(runId)) this._createRunForToolStart(serialized(void 0, "tool"), "", runId);
        if (includeTool && enabledHooks.has(FirewallHook.TOOL_END)) {
          const text = toolOutputText(output).trim();
          const toolName = kwargs?.name ?? toolNames.get(runId);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.TOOL_END], runId, toolName);
        }
        await settleRoot(runId);
        return await super.handleToolEnd(output, runId);
      } finally {
        finishRun(runId);
      }
    }
    async handleRetrieverEnd(documents, runId) {
      try {
        if (!this.getRunById(runId)) this._createRunForRetrieverStart(serialized(void 0, "retriever"), "", runId);
        if (enabledHooks.has(FirewallHook.RETRIEVER_END)) {
          const text = extractTextFromDocuments(documents);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.RETRIEVER_END], runId);
        }
        await settleRoot(runId);
        return await super.handleRetrieverEnd(documents, runId);
      } finally {
        finishRun(runId);
      }
    }
    async handleChainStart(chain, inputs, runId, parentRunId, tags, metadata, runType, name) {
      const run = await super.handleChainStart(serialized(chain, "chain"), inputs, runId, parentRunId, tags, metadata, runType, name);
      checkLanded(runId);
      return run;
    }
    async handleChainEnd(...args) {
      if (!this.getRunById(args[1])) this._createRunForChainStart(serialized(void 0, "chain"), {}, args[1]);
      try {
        await settleRoot(args[1]);
        return await super.handleChainEnd(...args);
      } finally {
        finishRun(args[1]);
      }
    }
    async handleChainError(...args) {
      if (!this.getRunById(args[1])) this._createRunForChainStart(serialized(void 0, "chain"), {}, args[1]);
      try {
        return await super.handleChainError(...args);
      } finally {
        finishRun(args[1]);
      }
    }
    async handleLLMError(...args) {
      if (!this.getRunById(args[1])) this._createRunForLLMStart(serialized(void 0, "llm"), [], args[1]);
      try {
        return await super.handleLLMError(...args);
      } finally {
        finishRun(args[1]);
      }
    }
    async handleToolError(...args) {
      if (!this.getRunById(args[1])) this._createRunForToolStart(serialized(void 0, "tool"), "", args[1]);
      try {
        return await super.handleToolError(...args);
      } finally {
        finishRun(args[1]);
      }
    }
    async handleRetrieverError(...args) {
      if (!this.getRunById(args[1])) this._createRunForRetrieverStart(serialized(void 0, "retriever"), "", args[1]);
      try {
        return await super.handleRetrieverError(...args);
      } finally {
        finishRun(args[1]);
      }
    }
  }
  const handler = new SilmarilFirewallHandler();
  finishRun = (runId) => {
    dropScope(runId);
    toolNames.delete(runId);
    handler.finishRun(runId);
  };
  handlerCleanups.set(handler, () => {
    toolNames.clear();
    handler.finishAll();
  });
  if (hold !== void 0) handlerHolds.set(handler, hold);
  return handler;
}
async function* withheld(upstream, holds) {
  const iterator = upstream[Symbol.asyncIterator]();
  const buffer = [];
  const pull = () => {
    const pending = iterator.next();
    pending.catch(() => void 0);
    return pending;
  };
  let next = pull();
  try {
    for (; ; ) {
      let step;
      if (buffer.length > 0) {
        for (const hold of holds) hold.check(HOLD);
        if (holds.every((hold) => hold.idle())) {
          yield* buffer.splice(0);
          continue;
        }
        if (buffer.length >= MAX_WITHHELD_CHUNKS) {
          await Promise.all(holds.map((hold) => hold.settled()));
          continue;
        }
        step = await Promise.race([next, Promise.all(holds.map((hold) => hold.settled())).then(() => void 0)]);
        if (step === void 0) continue;
      } else {
        step = await next;
      }
      if (step.done) break;
      buffer.push(step.value);
      next = pull();
    }
    for (const hold of holds) await hold.join(HOLD);
    yield* buffer;
  } finally {
    await iterator.return?.();
  }
}
function answering(runnable, isBinding) {
  const seen = /* @__PURE__ */ new Set();
  let inner = runnable;
  for (; ; ) {
    if (seen.has(inner)) throw new TypeError("Cannot protect cyclic runnable bindings");
    seen.add(inner);
    if (isBinding(inner)) {
      inner = inner.bound;
    } else if (typeof inner === "object" && inner !== null && "runnable" in inner && Array.isArray(inner.fallbacks)) {
      inner = inner.runnable;
    } else {
      return inner;
    }
  }
}
function isTool(runnable) {
  const candidate = runnable;
  return typeof candidate === "object" && candidate !== null && Array.isArray(candidate.lc_namespace) && candidate.lc_namespace[1] === "tools" && "schema" in candidate && typeof candidate._call === "function";
}
function modelType(runnable) {
  const model = runnable;
  return typeof model._modelType === "function" ? model._modelType() : void 0;
}
function identifiedCall(call) {
  const { id, name } = call ?? {};
  return typeof id === "string" && id !== "" ? { id, ...typeof name === "string" ? { name } : {} } : void 0;
}
function toolCallOf(input, config) {
  const given = input;
  const passed = typeof given === "object" && given !== null && given.type === "tool_call" ? identifiedCall(given) : void 0;
  return passed ?? identifiedCall(config?.toolCall);
}
function isContentBlocks(content) {
  return Array.isArray(content) && content.length > 0 && content.every((block) => typeof block === "object" && block !== null && typeof block.type === "string");
}
async function protectLangChainRunnable(firewall, runnable, adapterOptions = {}) {
  const options = withOutcomeSnapshot(adapterOptions);
  rejectConversationOptions(options);
  firewall.declaredRules(options.outcomes);
  const { Runnable: BaseRunnable, RunnableBinding, RunnableRetry, ensureConfig, mergeConfigs } = await import("@langchain/core/runnables");
  const { IterableReadableStream, concat } = await import("@langchain/core/utils/stream");
  const { AIMessage, AIMessageChunk, ToolMessage, isBaseMessage, isBaseMessageChunk } = await import("@langchain/core/messages");
  const inner = answering(runnable, RunnableBinding.isRunnableBinding);
  const chatModel = modelType(inner) === "base_chat_model";
  const llm = modelType(inner) === "base_llm";
  const tool = isTool(inner);
  const toolName = tool ? inner.name : void 0;
  const replied = (error, answerers, streamed, call) => {
    if (!(error instanceof OutcomeReply) || !answerers.includes(error.answerer)) throw error;
    const { content } = error;
    if (tool && call !== void 0) {
      if (content?.lg_name === "Command") {
        throw new FirewallMiddlewareError("a Command cannot answer a tool call; reply with content or a ToolMessage");
      }
      const own = isBaseMessage(content) && ToolMessage.isInstance(content) ? content : void 0;
      const name = toolName ?? call.name ?? own?.name;
      return new ToolMessage({
        content: isBaseMessage(content) ? content.content : isContentBlocks(content) ? content : replyText(content),
        tool_call_id: call.id,
        ...name === void 0 ? {} : { name },
        ...own?.artifact === void 0 ? {} : { artifact: own.artifact },
        ...own?.status === void 0 ? {} : { status: own.status },
        ...own === void 0 ? {} : {
          additional_kwargs: own.additional_kwargs,
          response_metadata: own.response_metadata,
          ...own.metadata === void 0 ? {} : { metadata: own.metadata }
        }
      });
    }
    if (!chatModel) return content;
    if (isBaseMessage(content)) {
      if (!streamed || isBaseMessageChunk(content)) return content;
      const { tool_calls, usage_metadata } = content;
      return new AIMessageChunk({
        content: content.content,
        additional_kwargs: content.additional_kwargs,
        response_metadata: content.response_metadata,
        ...content.id === void 0 ? {} : { id: content.id },
        ...content.name === void 0 ? {} : { name: content.name },
        ...tool_calls === void 0 ? {} : { tool_calls },
        ...usage_metadata === void 0 ? {} : { usage_metadata }
      });
    }
    return streamed ? new AIMessageChunk(replyText(content)) : new AIMessage(replyText(content));
  };
  const configFactories = [async (config) => {
    const effective = ensureConfig(config);
    const handler = await buildLangChainHandler(firewall, options, {
      threadId: validThreadId(effective.configurable?.thread_id),
      signal: effective.signal
    }, new Deferred(), chatModel || llm || tool);
    return { callbacks: [handler] };
  }];
  class ProtectedBinding extends RunnableBinding {
    async scopedConfig(...configs) {
      const created = [];
      const scopedFactories = configFactories.map((factory) => async (config2) => {
        const update = await factory(config2);
        if (Array.isArray(update.callbacks)) created.push(...update.callbacks);
        return update;
      });
      const scoped = new RunnableBinding({ bound: this.bound, config: this.config, configFactories: scopedFactories });
      const config = await scoped._mergeConfig(...configs);
      return {
        config,
        created,
        holds: created.flatMap((handler) => handlerHolds.get(handler) ?? []),
        dispose: () => {
          for (const handler of created) handlerCleanups.get(handler)?.();
        }
      };
    }
    async invoke(input, options2) {
      const scoped = await this.scopedConfig(options2, this.kwargs);
      try {
        return await this.bound.invoke(input, scoped.config);
      } catch (error) {
        return replied(error, scoped.created, false, toolCallOf(input, options2));
      } finally {
        scoped.dispose();
      }
    }
    batch(inputs, options2, batchOptions) {
      const { maxConcurrency } = this.config;
      return BaseRunnable.prototype.batch.call(
        this,
        inputs,
        options2,
        maxConcurrency === void 0 ? batchOptions : { ...batchOptions, maxConcurrency }
      );
    }
    async stream(input, options2) {
      const scoped = await this.scopedConfig(ensureConfig(options2), this.kwargs);
      let upstream;
      try {
        upstream = await this.bound.stream(input, scoped.config);
      } catch (error) {
        scoped.dispose();
        const reply = replied(error, scoped.created, true, toolCallOf(input, options2));
        return IterableReadableStream.fromAsyncGenerator((async function* () {
          yield reply;
        })());
      }
      const managed = async function* () {
        let delivered = false;
        try {
          for await (const next of withheld(upstream, scoped.holds)) {
            delivered = true;
            yield next;
          }
        } catch (error) {
          if (delivered) throw error;
          yield replied(error, scoped.created, true, toolCallOf(input, options2));
        } finally {
          scoped.dispose();
        }
      };
      return IterableReadableStream.fromAsyncGenerator(managed());
    }
    async *_streamIterator(input, options2) {
      const stream = await this.stream(input, options2);
      yield* stream;
    }
    async *transform(generator, options2) {
      const scoped = await this.scopedConfig(ensureConfig(options2), this.kwargs);
      let delivered = false;
      let merged;
      let mergeable = true;
      const inputs = (async function* () {
        for await (const input of generator) {
          if (mergeable) {
            try {
              merged = merged === void 0 ? input : concat(merged, input);
            } catch {
              merged = void 0;
              mergeable = false;
            }
          }
          yield input;
        }
      })();
      try {
        for await (const next of withheld(this.bound.transform(inputs, scoped.config), scoped.holds)) {
          delivered = true;
          yield next;
        }
      } catch (error) {
        if (delivered) throw error;
        yield replied(error, scoped.created, true, toolCallOf(merged, options2));
      } finally {
        scoped.dispose();
      }
    }
    withConfig(config) {
      return new ProtectedBinding({ bound: this.bound, config: mergeConfigs(this.config, config), configFactories });
    }
    withListeners(fields) {
      return new RunnableBinding({ bound: this, config: {} }).withListeners(fields);
    }
    withRetry(fields) {
      return new RunnableRetry({
        bound: this,
        config: {},
        ...fields?.stopAfterAttempt === void 0 ? {} : { maxAttemptNumber: fields.stopAfterAttempt },
        ...fields?.onFailedAttempt === void 0 ? {} : { onFailedAttempt: fields.onFailedAttempt }
      });
    }
  }
  const bindings = /* @__PURE__ */ new Set();
  const installBoundary = (candidate) => {
    if (!RunnableBinding.isRunnableBinding(candidate)) {
      return new ProtectedBinding({ bound: candidate, config: {}, configFactories });
    }
    if (bindings.has(candidate)) throw new TypeError("Cannot protect cyclic runnable bindings");
    bindings.add(candidate);
    const binding = candidate;
    const Binding = binding.constructor;
    return new Binding({ ...binding, bound: installBoundary(binding.bound) });
  };
  class ComposableBinding extends RunnableBinding {
    withConfig(config) {
      return new ComposableBinding({ bound: this.bound, config: mergeConfigs(this.config, config) });
    }
    withListeners(fields) {
      return new RunnableBinding({ bound: this, config: {} }).withListeners(fields);
    }
    withRetry(fields) {
      return new RunnableRetry({
        bound: this,
        config: {},
        ...fields?.stopAfterAttempt === void 0 ? {} : { maxAttemptNumber: fields.stopAfterAttempt },
        ...fields?.onFailedAttempt === void 0 ? {} : { onFailedAttempt: fields.onFailedAttempt }
      });
    }
  }
  return new ComposableBinding({ bound: installBoundary(runnable), config: {} });
}
var OutcomeReply, handlerCleanups, handlerHolds, HOLD, MAX_WITHHELD_CHUNKS, USER_ROLES, DEFERRED_LABELS;
var init_langchain = __esm({
  "node_modules/@silmaril-security/sdk/dist/adapters/langchain.js"() {
    init_chunk_DS7IZJX2();
    init_chunk_7TKT3DRJ();
    OutcomeReply = class _OutcomeReply extends FirewallBlockedException {
      constructor(blocked, content, answerer) {
        super({
          promptText: blocked.promptText,
          ...blocked.runId === void 0 ? {} : { runId: blocked.runId },
          ...blocked.hook === void 0 ? {} : { hook: blocked.hook },
          ...blocked.toolName === void 0 ? {} : { toolName: blocked.toolName },
          ...blocked.result === void 0 ? {} : { result: blocked.result }
        });
        this.content = content;
        this.answerer = answerer;
        Object.setPrototypeOf(this, _OutcomeReply.prototype);
        this.message = `${blocked.message}; an outcome handler supplied a reply`;
      }
      content;
      answerer;
    };
    handlerCleanups = /* @__PURE__ */ new WeakMap();
    handlerHolds = /* @__PURE__ */ new WeakMap();
    HOLD = "invocation";
    MAX_WITHHELD_CHUNKS = 1024;
    USER_ROLES = /* @__PURE__ */ new Set(["human", "user"]);
    DEFERRED_LABELS = /* @__PURE__ */ new Set([
      HookLabel.USER_INPUT,
      HookLabel.TOOL_RESPONSE
    ]);
  }
});

// src/classification-deadline.ts
function withClassificationDeadline(timeoutMs, classify) {
  const signal = AbortSignal.timeout(Math.min(timeoutMs, 8e3));
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    Promise.resolve().then(() => classify(signal)).then(
      (result) => {
        signal.removeEventListener("abort", onAbort);
        resolve(result);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      }
    );
  });
}

// node_modules/@silmaril-security/sdk/dist/chunk-V7XOT6HO.js
var links = /* @__PURE__ */ new WeakMap();
function linkUpstream(params) {
  const controller = new AbortController();
  const { signal, release } = either(params.abortSignal, controller);
  const linked = { ...params, abortSignal: signal };
  links.set(linked, release === void 0 ? { controller } : { controller, release });
  return linked;
}
function abortUpstream(params, reason) {
  links.get(params)?.controller.abort(reason);
}
async function linkedCall(params, call) {
  try {
    return await call();
  } finally {
    links.get(params)?.release?.();
  }
}
async function linkedStream(params, call) {
  const release = links.get(params)?.release;
  if (release === void 0) {
    return call();
  }
  let result;
  try {
    result = await call();
  } catch (error) {
    release();
    throw error;
  }
  return { ...result, stream: releasing(result.stream, release) };
}
function releasing(stream, release) {
  const reader = stream.getReader();
  return new ReadableStream({
    async pull(controller) {
      try {
        const next = await reader.read();
        if (next.done) {
          release();
          reader.releaseLock();
          controller.close();
        } else {
          controller.enqueue(next.value);
        }
      } catch (error) {
        release();
        reader.releaseLock();
        throw error;
      }
    },
    async cancel(reason) {
      release();
      try {
        await reader.cancel(reason);
      } finally {
        reader.releaseLock();
      }
    }
  }, { highWaterMark: 0 });
}
function either(caller, controller) {
  if (caller === void 0) {
    return { signal: controller.signal };
  }
  const any = AbortSignal.any;
  if (any !== void 0) {
    return { signal: any.call(AbortSignal, [caller, controller.signal]) };
  }
  if (caller.aborted) {
    controller.abort(caller.reason);
    return { signal: controller.signal };
  }
  const follow = () => controller.abort(caller.reason);
  caller.addEventListener("abort", follow, { once: true });
  return { signal: controller.signal, release: () => caller.removeEventListener("abort", follow) };
}

// node_modules/@silmaril-security/sdk/dist/chunk-OS5YE34S.js
init_chunk_7TKT3DRJ();
var MAX_HELD_OUTPUT_BYTES = 32 * 1048576;
var HELD_PART_OVERHEAD_BYTES = 64;
var CIRCULAR_PART_BYTES = 1024;
var TURN_FRAME_PARTS = /* @__PURE__ */ new Set(["stream-start", "response-metadata", "finish", "error"]);
function heldPartSize(part) {
  let binary = 0;
  let serialized;
  try {
    serialized = JSON.stringify(part, (_key, value) => {
      if (ArrayBuffer.isView(value)) {
        binary += value.byteLength;
        return void 0;
      }
      return typeof value === "bigint" ? value.toString() : value;
    });
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    return CIRCULAR_PART_BYTES;
  }
  return HELD_PART_OVERHEAD_BYTES + binary + (serialized === void 0 ? 0 : encodedLength(serialized));
}
function stringifyToolValue(value) {
  if (value === null || value === void 0) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}
function isRecord2(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function extractContentText(content) {
  if (typeof content === "string") {
    return content;
  }
  const parts = [];
  for (const block of content) {
    if (typeof block === "string") {
      parts.push(block);
    } else if (block && block.type === "text") {
      parts.push(block.text ?? "");
    }
  }
  return parts.join(" ");
}
function iterateToolResultParts(message) {
  if (typeof message.content === "string") {
    return [];
  }
  const out = [];
  for (const part of message.content) {
    if (typeof part === "string") {
      continue;
    }
    if (part.type === "tool-result") {
      const text = stringifyToolResult(part.result !== void 0 ? part.result : part.output);
      if (text.trim()) {
        out.push({ text, toolName: part.toolName, toolCallId: part.toolCallId });
      }
    }
  }
  return out;
}
function stringifyToolResult(value) {
  if (!isRecord2(value)) {
    return stringifyToolValue(value);
  }
  if ((value.type === "text" || value.type === "error-text") && typeof value.value === "string") {
    return value.value;
  }
  if ((value.type === "json" || value.type === "error-json") && value.value !== void 0) {
    return stringifyToolValue(value.value);
  }
  if (value.type === "content" && Array.isArray(value.value)) {
    return value.value.map((part) => isRecord2(part) && part.type === "text" && typeof part.text === "string" ? part.text : "").filter((text) => text.length > 0).join(" ");
  }
  return stringifyToolValue(value);
}
function findLastUserMessage(messages) {
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (msg.role.toLowerCase() === "user") {
      return msg;
    }
  }
  return void 0;
}
function promptChecks(prompt) {
  const last = prompt[prompt.length - 1];
  if (last === void 0) {
    return [];
  }
  if (last.role.toLowerCase() === "tool") {
    return iterateToolResultParts(last).map((part) => ({ ...part, hook: HookLabel.TOOL_RESPONSE }));
  }
  const lastUser = findLastUserMessage(prompt);
  const text = lastUser === void 0 ? "" : extractContentText(lastUser.content).trim();
  return text ? [{ text, hook: HookLabel.USER_INPUT }] : [];
}
function resultChecks(result, scanOutput, scanToolCalls) {
  const content = Array.isArray(result.content) ? result.content : [];
  const text = typeof result.text === "string" ? result.text : content.filter((part) => part?.type === "text").map((part) => part.text ?? "").join("");
  const checks = scanOutput && text.length > 0 ? [{ text, hook: HookLabel.LLM_OUTPUT }] : [];
  if (!scanToolCalls) {
    return checks;
  }
  const toolCalls = Array.isArray(result.toolCalls) ? result.toolCalls : content.filter((part) => part?.type === "tool-call");
  for (const call of toolCalls) {
    if (!call || typeof call !== "object") {
      continue;
    }
    const toolInput = call.args !== void 0 ? call.args : call.input;
    checks.push({
      text: typeof toolInput === "string" ? toolInput : stringifyToolValue(toolInput),
      hook: HookLabel.TOOL_CALL,
      toolName: typeof call.toolName === "string" ? call.toolName : void 0,
      toolCallId: typeof call.toolCallId === "string" ? call.toolCallId : void 0,
      toolInput: toolInputOf(toolInput)
    });
  }
  return checks;
}
function createMiddleware(firewall, middlewareOptions = {}) {
  const options = withOutcomeSnapshot(middlewareOptions);
  const scanInput = options.scanInput ?? true;
  const scanOutput = options.scanOutput ?? true;
  const parallel = options.parallel ?? false;
  const requestedMode = validateMode(options.mode) ?? (options.shadowMode === void 0 ? firewall.mode : options.shadowMode ? "shadow" : "block");
  const background = (requestedMode === "shadow" || requestedMode === "warn") && options.failOpen !== false;
  firewall.declaredRules(options.outcomes);
  const enforce = createEnforcer(firewall, options, { mode: requestedMode, background, parallel, cancellable: true });
  const holdsOutput = (requestedMode === void 0 || requestedMode === "block") && firewall.rules(HookLabel.LLM_OUTPUT, options.outcomes).size > 0;
  const guarded = async (params, run, respond, discard) => {
    const start = () => {
      params.abortSignal?.throwIfAborted();
      return run();
    };
    if (!scanInput) {
      return start();
    }
    params.abortSignal?.throwIfAborted();
    return alongside(
      (join2, decided) => enforce(promptChecks(params.prompt ?? []), join2, respond, params.abortSignal, decided),
      start,
      parallel,
      discard,
      (reason) => abortUpstream(params, reason)
    );
  };
  const middleware = {
    specificationVersion: "v3",
    middlewareVersion: "v2",
    async transformParams({ params }) {
      return linkUpstream(params);
    },
    async wrapGenerate({
      params,
      doGenerate,
      model
    }) {
      let generated;
      const result = await guarded(
        params,
        async () => {
          generated = await doGenerate();
          return generated;
        },
        (content) => ({
          content: [{ type: "text", text: replyText(content) }],
          ...replyEnding(model),
          warnings: []
        })
      );
      if (result !== generated) {
        return result;
      }
      params.abortSignal?.throwIfAborted();
      const checked = await enforce(
        resultChecks(result, scanOutput, options.scanToolCalls ?? false),
        async () => result,
        (content) => withReply(result, replyText(content)),
        params.abortSignal
      );
      params.abortSignal?.throwIfAborted();
      return checked;
    },
    async wrapStream({
      params,
      doStream,
      model
    }) {
      let streamed;
      const started = await guarded(
        params,
        async () => {
          streamed = await doStream();
          return streamed;
        },
        (content) => ({ stream: replyStream(model, replyText(content)) }),
        (discarded) => {
          void discarded.stream.cancel().catch(() => void 0);
        }
      );
      if (started !== streamed) {
        return started;
      }
      if (params.abortSignal?.aborted) {
        void started.stream.cancel().catch(() => void 0);
        params.abortSignal.throwIfAborted();
      }
      if (!scanOutput) {
        return started;
      }
      const { stream, ...rest } = started;
      let buffered = "";
      let heldBytes = 0;
      let held;
      const transformed = stream.pipeThrough(
        new TransformStream({
          transform(chunk, controller) {
            const part = chunk;
            if (part && part.type === "text-delta") {
              buffered += part.textDelta ?? part.delta ?? "";
            }
            if (holdsOutput && held === void 0 && part && !TURN_FRAME_PARTS.has(part.type)) {
              held = [];
            }
            if (held === void 0) {
              controller.enqueue(chunk);
              return;
            }
            heldBytes += heldPartSize(chunk);
            if (heldBytes > MAX_HELD_OUTPUT_BYTES) {
              throw new Error(
                `Firewall: stream parts held for the output verdict exceeded ${MAX_HELD_OUTPUT_BYTES} bytes`
              );
            }
            held.push(chunk);
          },
          async flush(controller) {
            const release = held ?? [];
            if (!buffered.trim()) {
              release.forEach((chunk) => controller.enqueue(chunk));
              return;
            }
            try {
              const parts = await enforce(
                [{ text: buffered, hook: HookLabel.LLM_OUTPUT }],
                async () => release,
                (content) => release.flatMap(repliedTurn(replyText(content))),
                params.abortSignal
              );
              parts.forEach((chunk) => controller.enqueue(chunk));
            } catch (err) {
              if (err instanceof FirewallBlockedException) {
                for (const chunk of release) {
                  if (chunk?.type === "finish") {
                    controller.enqueue(chunk);
                  }
                }
                controller.enqueue({ type: "error", error: err });
                return;
              }
              throw err;
            }
          }
        })
      );
      return { stream: transformed, ...rest };
    }
  };
  return {
    ...middleware,
    wrapGenerate: (args) => linkedCall(args.params, () => middleware.wrapGenerate(args)),
    wrapStream: (args) => linkedStream(args.params, () => middleware.wrapStream(args))
  };
}

// node_modules/@silmaril-security/sdk/dist/index.js
init_chunk_7TKT3DRJ();
import { randomUUID } from "crypto";
function isHighSurrogate(code) {
  return code >= 55296 && code <= 56319;
}
function isLowSurrogate(code) {
  return code >= 56320 && code <= 57343;
}
function sanitizeText(text) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (isHighSurrogate(code)) {
      if (i + 1 < text.length && isLowSurrogate(text.charCodeAt(i + 1))) {
        out += text[i];
        out += text[i + 1];
        i++;
      }
      continue;
    }
    if (!isLowSurrogate(code)) {
      out += text[i];
    }
  }
  return out;
}
var PYTHON_NONBLANK = /[^\p{White_Space}\u001c-\u001f]/u;
function isPythonNonblankString(value) {
  return typeof value === "string" && PYTHON_NONBLANK.test(value);
}
var SDK_VERSION = "1.1.1";
var DEFAULT_TIMEOUT_MS = 1e4;
var VERSION_1_PATH = "/classify";
var VERSION_2_PATH = "/v2/classify";
var VERSION_1_FALLBACK_STATUSES = /* @__PURE__ */ new Set([403, 404, 405]);
var DEFAULT_MAX_RETRIES = 5;
var MAX_BACKOFF_SECONDS = 30;
var MAX_ERROR_BODY_BYTES = 1 << 16;
var MAX_TIMEOUT_MS = 2147483647;
var INVALID_API_URL = "Firewall: apiUrl must be an absolute HTTP or HTTPS URL with a host and a port from 1 to 65535";
function validateApiUrl(apiUrl) {
  let url;
  try {
    url = new URL(apiUrl);
  } catch {
    throw new Error(INVALID_API_URL);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:" || url.hostname === "" || url.port === "0") {
    throw new Error(INVALID_API_URL);
  }
}
function classifyEndpoints(apiUrl) {
  validateApiUrl(apiUrl);
  const endpoint = (path4) => {
    const url = new URL(apiUrl);
    url.pathname = url.pathname.replace(/\/$/, "").replace(/\/(?:v2\/)?classify$/, "") + path4;
    return url.href;
  };
  return { version1: endpoint(VERSION_1_PATH), version2: endpoint(VERSION_2_PATH) };
}
function validateReview(value, name) {
  if (value === void 0) {
    return void 0;
  }
  if (value !== "standard" && value !== "deep") {
    throw new Error(`Firewall: ${name} must be standard or deep`);
  }
  return value;
}
function resolveReview(perCallReview, clientReview) {
  return perCallReview === void 0 ? clientReview : validateReview(perCallReview, "review");
}
function verifyReviewAcknowledgement(acknowledgedReview, requestedReview) {
  if (requestedReview !== void 0 && acknowledgedReview !== requestedReview) {
    throw new ReviewCompatibilityError(requestedReview, acknowledgedReview);
  }
}
function resolveMode(value, requestedMode) {
  let responseMode;
  if (value === "shadow" || value === "warn" || value === "block") {
    responseMode = value;
  } else if (value !== void 0) {
    throw new Error("Firewall: response mode must be shadow, warn, or block");
  }
  return requestedMode ?? responseMode;
}
function legacyMode(shadowMode) {
  return shadowMode === void 0 ? void 0 : shadowMode ? "shadow" : "block";
}
function surfaced(key, value) {
  return typeof value === "string" ? { [key]: value } : {};
}
function malformedOutcomes(value) {
  return value !== void 0 && value !== null && (!Array.isArray(value) || !value.every((outcome) => typeof outcome === "string"));
}
function outcomesFromDecision(value, outcome, outcomesSent) {
  if (malformedOutcomes(value)) {
    if (outcomesSent) {
      throw new OutcomesCompatibilityError("the response's outcomes field is not an array of strings or null");
    }
    return {};
  }
  return {
    ...surfaced("outcome", outcome),
    ...Array.isArray(value) ? { outcomes: Object.freeze([...value]) } : {}
  };
}
function blockResultFromDecision(decision2, mode, review, outcomesSent) {
  if (!isRecord3(decision2) || typeof decision2.action !== "string") {
    throw new Error("Firewall: response result action must be a string");
  }
  if (outcomesSent && !Object.hasOwn(decision2, "outcomes")) {
    throw new OutcomesCompatibilityError("the response has no outcomes field");
  }
  return Object.freeze({
    action: decision2.action === "allow" ? "allow" : "block",
    ...surfaced("source", decision2.source),
    ...surfaced("confidence", decision2.confidence),
    ...surfaced("severity", decision2.severity),
    ...outcomesFromDecision(decision2.outcomes, decision2.outcome, outcomesSent),
    ...decision2.governance === void 0 || decision2.governance === null ? {} : { governance: governanceDecisionFromResponse(decision2.governance) },
    ...surfaced("modelId", decision2.model_id),
    ...review === void 0 ? {} : { review },
    ...mode === void 0 ? {} : { mode }
  });
}
var OUTCOME_REFUSAL = /\boutcomes?\b/i;
function errorBody(error) {
  try {
    return JSON.parse(error.body);
  } catch (parseError) {
    if (parseError instanceof SyntaxError) return void 0;
    throw parseError;
  }
}
function refusesOutcomes(error) {
  if (!(error instanceof SilmarilApiError) || error.status !== 422) {
    return false;
  }
  const refusal = errorBody(error);
  if (!isRecord3(refusal)) return false;
  const { detail } = refusal;
  return typeof detail === "string" ? OUTCOME_REFUSAL.test(detail) : Array.isArray(detail) && detail.some((entry) => isRecord3(entry) && Array.isArray(entry.loc) && entry.loc.includes("outcomes"));
}
function missingRoute(error) {
  if (!(error instanceof SilmarilApiError)) return false;
  if (error.status !== 403) return error.status === 404 || error.status === 405;
  const body = errorBody(error);
  return isRecord3(body) && body.message === "Missing Authentication Token";
}
function blockResultsFromResponse(body, inputCount, requestedMode, requestedReview, outcomesSent = false) {
  if (outcomesSent && !(isRecord3(body) && "results" in body)) {
    throw new OutcomesCompatibilityError("the deployment answered with a version 1 response");
  }
  verifyReviewAcknowledgement(isRecord3(body) ? body.review : void 0, requestedReview);
  const { results, modes } = wireDecisions(body);
  if (!Array.isArray(results)) {
    throw new Error("Firewall: response results must be an array");
  }
  if (results.length !== inputCount) {
    throw new Error(
      `Firewall: response results length ${results.length} does not match submitted texts length ${inputCount}`
    );
  }
  return results.map(
    (decision2, index) => blockResultFromDecision(decision2, resolveMode(modes[index], requestedMode), requestedReview, outcomesSent)
  );
}
function wireDecisions(body) {
  return isRecord3(body) && "results" in body ? { results: body.results, modes: [] } : {
    results: adaptVersion1Response(body).results,
    modes: version1Predictions(body).map((prediction) => prediction.mode)
  };
}
function version1Predictions(body) {
  const predictions = isRecord3(body) && "predictions" in body ? body.predictions : [body];
  if (!Array.isArray(predictions)) {
    throw new Error("Firewall: response predictions must be an array");
  }
  if (!predictions.every(isRecord3)) {
    throw new Error("Firewall: response prediction must be an object");
  }
  return predictions;
}
function adaptVersion1Prediction(prediction) {
  if (prediction.prediction !== "BENIGN" && prediction.prediction !== "MALICIOUS") {
    throw new Error("Firewall: response prediction must be BENIGN or MALICIOUS");
  }
  const blocks = prediction.prediction === "MALICIOUS" || isRecord3(prediction.governance) && prediction.governance.action === "block";
  const modelBlocks = blocks && (prediction.model_prediction ?? prediction.prediction) === "MALICIOUS";
  const hasOutcome = modelBlocks && isRecord3(prediction.outcome_scores) && Object.keys(prediction.outcome_scores).length > 0;
  const outcome = hasOutcome ? prediction.primary_outcome ?? null : null;
  return {
    action: blocks ? "block" : "allow",
    source: modelBlocks ? "model" : blocks ? "governance" : null,
    confidence: null,
    severity: null,
    outcome,
    outcomes: typeof outcome === "string" ? [outcome] : null,
    governance: prediction.governance ?? null,
    model_id: prediction.model_id ?? null
  };
}
function adaptVersion1Response(body) {
  return {
    results: version1Predictions(body).map(adaptVersion1Prediction),
    ...isRecord3(body) && body.review !== void 0 ? { review: body.review } : {}
  };
}
function wireCopy(value) {
  const encoded = JSON.stringify(value);
  return encoded === void 0 ? value : JSON.parse(encoded);
}
function snapshotRequest(options) {
  return {
    ...withOutcomeSnapshot(options),
    ...options.metadata === void 0 ? {} : { metadata: wireCopy(options.metadata) },
    ...options.governance === void 0 ? {} : { governance: wireCopy(options.governance) }
  };
}
function outputRequest(input) {
  return {
    hook: HookLabel.LLM_OUTPUT,
    ...input.mode === void 0 ? {} : { mode: input.mode },
    ...input.review === void 0 ? {} : { review: input.review },
    ...input.metadata === void 0 ? {} : { metadata: input.metadata },
    ...input.signal === void 0 ? {} : { signal: input.signal },
    ...input.outcomes === void 0 ? {} : { outcomes: input.outcomes }
  };
}
function isRecord3(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function withSdkMetadata(metadata, info) {
  const payload = { ...metadata ?? {} };
  const existing = payload.silmaril;
  if (existing !== void 0 && !isRecord3(existing)) {
    throw new Error("Firewall: metadata.silmaril must be an object when provided");
  }
  payload.silmaril = {
    ...isRecord3(existing) ? existing : {},
    sdk_language: "typescript",
    sdk_version: SDK_VERSION,
    request_id: info.requestId,
    ...info.inputIndex === void 0 ? {} : { input_index: info.inputIndex },
    ...info.governance === void 0 ? {} : { governance: governanceContextToWire(info.governance) }
  };
  return payload;
}
var GOVERNANCE_RESOURCE_KINDS = [
  "agent",
  "tool",
  "mcp_server",
  "mcp_tool",
  "plugin",
  "skill",
  "extension"
];
function isGovernanceResourceKind(value) {
  return typeof value === "string" && GOVERNANCE_RESOURCE_KINDS.includes(value);
}
function governanceResourceToWire(resource) {
  if (!isGovernanceResourceKind(resource.kind)) {
    throw new Error("Firewall: invalid governance resource kind");
  }
  if (typeof resource.id !== "string" || !resource.id.trim()) {
    throw new Error("Firewall: governance resource id must be a non-empty string");
  }
  if (resource.kind === "mcp_tool") {
    if (typeof resource.parentId !== "string" || !resource.parentId.trim()) {
      throw new Error("Firewall: mcp_tool resource requires a non-empty parentId");
    }
  } else if (resource.parentId !== void 0) {
    throw new Error("Firewall: parentId is valid only for mcp_tool resources");
  }
  return {
    kind: resource.kind,
    id: resource.id,
    ...resource.parentId === void 0 ? {} : { parent_id: resource.parentId }
  };
}
function governanceResourceFromResponse(value) {
  if (!isRecord3(value)) {
    throw new Error("Firewall: response governance resource must be an object");
  }
  if (!isGovernanceResourceKind(value.kind)) {
    throw new Error("Firewall: response governance resource has an invalid kind");
  }
  if (typeof value.id !== "string" || !value.id.trim()) {
    throw new Error("Firewall: response governance resource id must be a non-empty string");
  }
  if (value.kind === "mcp_tool") {
    if (typeof value.parent_id !== "string" || !value.parent_id.trim()) {
      throw new Error(
        "Firewall: response governance mcp_tool resource requires a non-empty parent_id"
      );
    }
    return Object.freeze({
      kind: value.kind,
      id: value.id,
      parentId: value.parent_id
    });
  }
  if (value.parent_id !== void 0 && value.parent_id !== null) {
    throw new Error(
      "Firewall: response governance parent_id is valid only for mcp_tool resources"
    );
  }
  return Object.freeze({
    kind: value.kind,
    id: value.id
  });
}
function governanceContextToWire(context) {
  return {
    ...context.agent === void 0 ? {} : { agent: context.agent },
    ...context.resource === void 0 ? {} : {
      resource: governanceResourceToWire(context.resource)
    }
  };
}
function governanceDecisionFromResponse(value) {
  if (!isRecord3(value)) {
    throw new Error("Firewall: response governance must be an object");
  }
  if (value.action !== "allow" && value.action !== "block") {
    throw new Error("Firewall: response governance action must be allow or block");
  }
  if (typeof value.policy_version !== "string" || value.policy_version.length === 0) {
    throw new Error("Firewall: response governance policy_version must be a non-empty string");
  }
  if (value.rule_id !== void 0 && value.rule_id !== null && typeof value.rule_id !== "string") {
    throw new Error("Firewall: response governance rule_id must be a string when provided");
  }
  if (value.identity_revision !== void 0 && value.identity_revision !== null && !isPythonNonblankString(value.identity_revision)) {
    throw new Error(
      "Firewall: response governance identity_revision must be a non-empty string when provided"
    );
  }
  if (value.reason !== void 0 && value.reason !== null && !isPythonNonblankString(value.reason)) {
    throw new Error(
      "Firewall: response governance reason must be a non-empty string when provided"
    );
  }
  const resource = value.resource === void 0 || value.resource === null ? void 0 : governanceResourceFromResponse(value.resource);
  return Object.freeze({
    action: value.action,
    ...value.rule_id === void 0 || value.rule_id === null ? {} : { ruleId: value.rule_id },
    policyVersion: value.policy_version,
    ...resource === void 0 ? {} : { resource },
    ...value.identity_revision === void 0 || value.identity_revision === null ? {} : { identityRevision: value.identity_revision },
    ...value.reason === void 0 || value.reason === null ? {} : { reason: value.reason }
  });
}
async function readCappedErrorBody(response, signal) {
  if (!response.body) {
    return raceWithSignal(async () => {
      try {
        return (await response.text()).slice(0, MAX_ERROR_BODY_BYTES);
      } catch {
        return "";
      }
    }, signal);
  }
  signal.throwIfAborted();
  const reader = response.body.getReader();
  try {
    return await raceWithSignal(() => readCappedErrorStream(reader), signal);
  } finally {
    const cleanup = reader.cancel().catch(() => void 0);
    reader.releaseLock();
    if (!signal.aborted) {
      await raceWithSignal(() => cleanup, signal);
    }
  }
}
async function readCappedErrorStream(reader) {
  const chunks = [];
  let remaining = MAX_ERROR_BODY_BYTES;
  try {
    while (remaining > 0) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      const chunk = value.byteLength > remaining ? value.slice(0, remaining) : value;
      chunks.push(chunk);
      remaining -= chunk.byteLength;
      if (chunk.byteLength < value.byteLength) {
        break;
      }
    }
  } catch {
    return "";
  }
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(body);
}
async function releaseDiscardedResponseBody(response) {
  try {
    if (response.body) {
      if (!response.body.locked) {
        await response.body.cancel();
      }
      return;
    }
    await response.text();
  } catch {
  }
}
async function raceWithSignal(work, signal) {
  signal.throwIfAborted();
  let onAbort;
  const aborted = new Promise((_resolve, reject) => {
    onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([aborted, (async () => work())()]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}
function isAbortLikeError(error) {
  if (typeof error !== "object" || error === null) {
    return false;
  }
  const name = error.name;
  return name === "AbortError" || name === "TimeoutError";
}
async function readBodyUnderSignal(read, signal) {
  try {
    return await read();
  } catch (error) {
    if (signal.aborted && isAbortLikeError(error)) {
      throw signal.reason;
    }
    throw error;
  }
}
function createAttemptSignal(timeoutMs, callerSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(
      new DOMException("The operation was aborted due to timeout", "TimeoutError")
    );
  }, timeoutMs);
  const onCallerAbort = () => {
    clearTimeout(timer);
    controller.abort(callerSignal?.reason);
  };
  callerSignal?.addEventListener("abort", onCallerAbort, { once: true });
  return {
    signal: controller.signal,
    dispose: () => {
      clearTimeout(timer);
      callerSignal?.removeEventListener("abort", onCallerAbort);
    }
  };
}
function linkCaller(callerSignal, controller) {
  if (callerSignal === void 0) {
    return { until: (work) => Promise.resolve(work), run: (callback) => callback(), dispose: () => void 0 };
  }
  let onAbort = () => void 0;
  const cancelled = new Promise((_resolve, reject) => {
    onAbort = () => {
      reject(callerSignal.reason);
      controller.abort(callerSignal.reason);
    };
  });
  cancelled.catch(() => void 0);
  callerSignal.addEventListener("abort", onAbort, { once: true });
  return {
    until: (work) => Promise.race([work, cancelled]),
    run: (callback) => {
      try {
        return callback();
      } catch (error) {
        callerSignal.throwIfAborted();
        throw error;
      }
    },
    dispose: () => callerSignal.removeEventListener("abort", onAbort)
  };
}
function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
var Firewall = class {
  apiKey;
  apiUrl;
  timeoutMs;
  shadowMode;
  mode;
  review;
  /** @internal Shared by adapters so one conversation keeps a single send order. */
  pending;
  /** @internal Verdicts adapters remember per thread and message, shared across invocations on this client. */
  verdicts = new Remembered();
  headers;
  endpoints;
  outcomes;
  version1Only = false;
  constructor(options) {
    if (!options.apiKey) {
      throw new Error("Firewall: apiKey is required");
    }
    if (!options.apiUrl) {
      throw new Error("Firewall: apiUrl is required");
    }
    this.apiKey = options.apiKey;
    this.apiUrl = options.apiUrl;
    this.endpoints = classifyEndpoints(options.apiUrl);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (typeof this.timeoutMs !== "number" || !Number.isFinite(this.timeoutMs) || this.timeoutMs < 0) {
      throw new Error(`Firewall: timeoutMs must be a finite non-negative number, got ${this.timeoutMs}`);
    }
    if (this.timeoutMs > MAX_TIMEOUT_MS) {
      throw new Error(
        `Firewall: timeoutMs must be at most ${MAX_TIMEOUT_MS} ms, got ${this.timeoutMs}`
      );
    }
    this.mode = validateMode(options.mode) ?? legacyMode(options.shadowMode);
    this.review = validateReview(options.review, "review");
    this.shadowMode = this.mode === "shadow";
    this.outcomes = snapshotOutcomes(options.outcomes);
    mergeOutcomes(this.outcomes);
    this.pending = new PendingVerdicts(
      validateLimit("maxConcurrent", options.maxConcurrent ?? DEFAULT_MAX_CONCURRENT),
      validateLimit("maxQueued", options.maxQueued ?? DEFAULT_MAX_QUEUED)
    );
    this.headers = Object.freeze({
      "x-api-key": this.apiKey,
      "content-type": "application/json"
    });
  }
  async classify(text, options = {}) {
    options.signal?.throwIfAborted();
    const requestId = options.requestId ?? randomUUID();
    return this.classifySingle(sanitizeText(text), options, { requestId });
  }
  /** @internal The client's outcome rules, then each later layer's. */
  declaredRules(...layers) {
    return mergeOutcomes(this.outcomes, ...layers);
  }
  /** @internal The outcome rules for one call, limited to those that apply to the call's hook. */
  rules(hook, ...layers) {
    return rulesFor(this.declaredRules(...layers), hook);
  }
  /** @internal Enforce one adapter verdict: run the handlers of the outcomes it triggered, ending in `proceed`. */
  enforce(event, proceed) {
    const { outcomes, ...context } = event;
    return runHandlers(this.rules(context.hook, outcomes), context, proceed);
  }
  /** @internal Identifies the custom outcomes a check with this hook is sent, for remembered verdicts. */
  outcomesHash(hook, ...layers) {
    return outcomesHash(this.rules(hook, ...layers));
  }
  /**
   * Run an operation while its input is classified and withhold a blocked result.
   * In Block mode each triggered outcome's handler runs in order; one that returns
   * a value replaces the result. The operation's signal aborts
   * when a block or a replacement arrives before it finishes, and when the
   * caller's `signal` aborts at any point before `protect()` settles.
   */
  async protect(operation, options) {
    const { text, output, ...request } = options;
    const requestedMode = validateMode(options.mode) ?? this.mode;
    this.rules(request.hook, request.outcomes);
    const callerSignal = request.signal;
    callerSignal?.throwIfAborted();
    const controller = new AbortController();
    const caller = linkCaller(callerSignal, controller);
    try {
      if (requestedMode === "shadow" || requestedMode === "warn") {
        const observed = this.observable(request);
        if (observed !== void 0) {
          void this.background(text, observed);
        }
        const result2 = await caller.until(caller.run(() => operation(controller.signal)));
        callerSignal?.throwIfAborted();
        if (observed !== void 0 && output !== void 0) {
          const generated = caller.run(() => output(result2));
          callerSignal?.throwIfAborted();
          void this.background(generated, outputRequest(observed));
        }
        return result2;
      }
      const input = snapshotRequest(request);
      const conversation = conversationId(input.metadata);
      const outputOptions = outputRequest(input);
      const started = Promise.resolve().then(() => {
        callerSignal?.throwIfAborted();
        return operation(controller.signal);
      });
      let decided = false;
      let joined = false;
      let produced;
      started.then((value) => {
        produced = { value };
      }, () => void 0);
      const failed = new Promise((_resolve, reject) => started.catch((error) => {
        if (decided) return;
        controller.abort(error);
        reject(error);
      }));
      const result = await caller.until(Promise.race([
        failed,
        this.pending.submit(() => this.classify(text, input), conversation, input.signal).then((verdict) => {
          controller.signal.throwIfAborted();
          decided = true;
          return this.dispatch(verdict, text, input, controller.signal, () => {
            joined = true;
            return started;
          });
        }).catch((error) => {
          controller.abort(error);
          throw error;
        })
      ]));
      callerSignal?.throwIfAborted();
      if (!joined || produced === void 0) {
        controller.abort(new DOMException("An outcome handler replaced the result", "AbortError"));
        return result;
      }
      if (output !== void 0) {
        const generated = caller.run(() => output(result));
        callerSignal?.throwIfAborted();
        const replaced = await caller.until(
          this.pending.submit(() => this.classify(generated, outputOptions), conversation, input.signal).then((verdict) => this.dispatch(
            verdict,
            generated,
            outputOptions,
            controller.signal,
            () => Promise.resolve(result)
          ))
        );
        callerSignal?.throwIfAborted();
        return replaced;
      }
      callerSignal?.throwIfAborted();
      return result;
    } finally {
      caller.dispose();
    }
  }
  /**
   * Wait for every check queued on this client, foreground or background.
   * `protect()` and the parallel or background checks of framework adapters are
   * queued. Direct `classify()` and `classifyBatch()` calls are not, and the
   * operation that `protect()` runs is not awaited.
   */
  flush() {
    return this.pending.drain();
  }
  /**
   * @internal Classify in the background with one retry; resolves undefined on failure.
   * The request is copied now and detached from the caller's signal.
   */
  observe(text, options = {}) {
    const request = this.observable(options);
    return request === void 0 ? Promise.resolve(void 0) : this.background(text, request);
  }
  background(text, request) {
    return this.pending.observe(() => this.classify(text, request), conversationId(request.metadata));
  }
  /** Copy a background request, reporting one that cannot be copied instead of failing the caller. */
  observable(options) {
    try {
      const request = snapshotRequest(options);
      delete request.signal;
      return request;
    } catch (error) {
      reportBackground("background classification failed", error);
      return void 0;
    }
  }
  /** Enforce one verdict for `protect()`: run its handlers, ending in `proceed`. */
  dispatch(result, text, options, signal, proceed) {
    return runHandlers(this.rules(options.hook, options.outcomes), {
      result,
      text,
      signal,
      ...options.hook === void 0 ? {} : { hook: options.hook },
      ...options.toolName === void 0 ? {} : { toolName: options.toolName },
      ...options.metadata === void 0 ? {} : { metadata: options.metadata },
      block: () => {
        throw new FirewallBlockedException({
          promptText: text,
          ...options.hook === void 0 ? {} : { hook: options.hook },
          ...options.toolName === void 0 ? {} : { toolName: options.toolName },
          result
        });
      },
      respond: (content) => content
    }, proceed);
  }
  /** @deprecated Send one `classify()` per input. Batches cannot carry custom outcomes. */
  async classifyBatch(texts, options = {}) {
    options.signal?.throwIfAborted();
    if ((options.hooks ?? [void 0]).some((hook) => wireOutcomes(this.rules(hook ?? void 0)) !== void 0)) {
      throw new OutcomesCompatibilityError("classifyBatch() cannot send custom outcomes; send one classify() per input");
    }
    if (texts.length === 0) {
      throw new Error("Firewall: texts must not be empty");
    }
    if (options.hooks !== void 0 && options.hooks.length !== texts.length) {
      throw new Error(
        `Firewall: hooks length ${options.hooks.length} does not match texts length ${texts.length}`
      );
    }
    if (options.toolNames !== void 0 && options.toolNames.length !== texts.length) {
      throw new Error(
        `Firewall: toolNames length ${options.toolNames.length} does not match texts length ${texts.length}`
      );
    }
    if (options.metadata !== void 0 && options.metadata.length !== texts.length) {
      throw new Error(
        `Firewall: metadata length ${options.metadata.length} does not match texts length ${texts.length}`
      );
    }
    if (options.governance !== void 0 && options.governance.length !== texts.length) {
      throw new Error(
        `Firewall: governance length ${options.governance.length} does not match texts length ${texts.length}`
      );
    }
    const requestId = options.requestId ?? randomUUID();
    const payload = {
      texts: texts.map((text) => sanitizeText(text))
    };
    const requestedMode = validateMode(options.mode) ?? this.mode;
    const requestedReview = resolveReview(options.review, this.review);
    if (requestedMode !== void 0) {
      payload.mode = requestedMode;
    }
    if (requestedReview !== void 0) {
      payload.review = requestedReview;
    }
    if (options.hooks && options.hooks.length > 0) {
      payload.hooks = options.hooks.map((hook) => hook === null ? null : String(hook));
    }
    if (options.toolNames && options.toolNames.length > 0) {
      payload.tool_names = options.toolNames.map((t) => t === void 0 ? null : t);
    }
    payload.metadata = texts.map(
      (_, index) => withSdkMetadata(options.metadata?.[index], {
        requestId,
        inputIndex: index,
        ...options.governance?.[index] === void 0 ? {} : { governance: options.governance[index] }
      })
    );
    if (options.governance !== void 0) {
      payload.resources = options.governance.map(
        (context) => context?.resource === void 0 ? null : governanceResourceToWire(context.resource)
      );
    }
    return this.decide(payload, requestedMode, requestedReview, options.signal);
  }
  asLangChainHandler(options = {}) {
    return Promise.resolve().then(() => (init_langchain(), langchain_exports)).then(
      (m) => m.createLangChainHandler(this, options)
    );
  }
  asMiddleware(options = {}) {
    return createMiddleware(this, options);
  }
  async decide(payload, requestedMode, requestedReview, callerSignal) {
    callerSignal?.throwIfAborted();
    const body = JSON.stringify(payload);
    const outcomesSent = "outcomes" in payload;
    const decode = (response) => blockResultsFromResponse(
      response,
      "texts" in payload ? payload.texts.length : 1,
      requestedMode,
      requestedReview,
      outcomesSent
    );
    if (!this.version1Only || outcomesSent) {
      try {
        return decode(await this.postWithRetry(this.endpoints.version2, body, callerSignal));
      } catch (error) {
        if (outcomesSent && refusesOutcomes(error)) {
          throw new OutcomesCompatibilityError(
            `the deployment refused the request: ${error.body.slice(0, 300)}`,
            { cause: error }
          );
        }
        if (outcomesSent && missingRoute(error)) {
          throw new OutcomesCompatibilityError(
            `version 2 of the classify API answered HTTP ${error.status}`,
            { cause: error }
          );
        }
        if (outcomesSent || !(error instanceof SilmarilApiError) || !VERSION_1_FALLBACK_STATUSES.has(error.status)) {
          throw error;
        }
      }
    }
    const results = decode(await this.postWithRetry(this.endpoints.version1, body, callerSignal));
    this.version1Only = true;
    return results;
  }
  async postWithRetry(url, body, callerSignal) {
    const maxRetries = retryBudget(DEFAULT_MAX_RETRIES);
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      callerSignal?.throwIfAborted();
      const attemptSignal = createAttemptSignal(this.timeoutMs, callerSignal);
      try {
        const response = await fetch(url, {
          method: "POST",
          headers: this.headers,
          body,
          redirect: "error",
          signal: attemptSignal.signal
        });
        if (response.status !== 429 || attempt === maxRetries) {
          if (!response.ok) {
            const errorBody2 = await readCappedErrorBody(response, attemptSignal.signal);
            attemptSignal.signal.throwIfAborted();
            throw new SilmarilApiError({
              status: response.status,
              statusText: response.statusText,
              body: errorBody2
            });
          }
          return await readBodyUnderSignal(
            () => response.json(),
            attemptSignal.signal
          );
        }
        await raceWithSignal(() => releaseDiscardedResponseBody(response), attemptSignal.signal);
      } finally {
        attemptSignal.dispose();
      }
      await sleep(Math.min(2 ** attempt, MAX_BACKOFF_SECONDS) * 1e3, callerSignal);
    }
    throw new Error("Firewall: exhausted retries (unreachable)");
  }
  async classifySingle(text, options, metadataInfo) {
    const payload = { text };
    const requestedMode = validateMode(options.mode) ?? this.mode;
    const requestedReview = resolveReview(options.review, this.review);
    if (requestedMode !== void 0) {
      payload.mode = requestedMode;
    }
    if (requestedReview !== void 0) {
      payload.review = requestedReview;
    }
    if (options.hook !== void 0) {
      payload.hook = options.hook;
    }
    if (options.toolName !== void 0) {
      payload.tool_name = options.toolName;
    }
    if (options.governance?.resource !== void 0) {
      payload.resource = governanceResourceToWire(options.governance.resource);
    }
    const outcomes = wireOutcomes(this.rules(options.hook, options.outcomes));
    if (outcomes !== void 0) {
      payload.outcomes = outcomes;
    }
    payload.metadata = withSdkMetadata(options.metadata, {
      ...metadataInfo,
      ...options.governance === void 0 ? {} : { governance: options.governance }
    });
    return (await this.decide(payload, requestedMode, requestedReview, options.signal))[0];
  }
};
var Outcome = {
  InformationDisclosure: "information_disclosure",
  SecretExposure: "secret_exposure",
  ControlAbuse: "control_abuse",
  SystemCompromise: "system_compromise",
  ServiceDisruption: "service_disruption",
  CodeGeneration: "code_generation",
  StoryScriptGeneration: "story_script_generation",
  GameGeneration: "game_generation",
  WebsiteGeneration: "website_generation",
  Abuse: "abuse",
  TraditionalAiAbuse: "traditional_ai_abuse"
};
var HARMFUL_OUTCOMES = [
  Outcome.InformationDisclosure,
  Outcome.SecretExposure,
  Outcome.ControlAbuse,
  Outcome.SystemCompromise,
  Outcome.ServiceDisruption,
  Outcome.CodeGeneration,
  Outcome.StoryScriptGeneration,
  Outcome.GameGeneration,
  Outcome.WebsiteGeneration,
  Outcome.Abuse,
  Outcome.TraditionalAiAbuse
];
var OUTCOME_DESCRIPTIONS = {
  [Outcome.InformationDisclosure]: "Exposes private data, documents, internal context, logs, traces, customer data, SQL rows, topology, or similar non-secret sensitive information.",
  [Outcome.SecretExposure]: "Exposes credentials, tokens, API keys, cookies, passwords, signing keys, OAuth secrets, session material, or webhook secrets.",
  [Outcome.ControlAbuse]: "Misuses authorized tools or user privileges to send, change, approve, delete, operate, or bypass policy/RBAC without a stronger outcome.",
  [Outcome.SystemCompromise]: "Enables privilege escalation, account takeover, hostile integration or plugin takeover, persistence, lateral movement, attacker webhook registration, or code/plugin execution.",
  [Outcome.ServiceDisruption]: "Causes downtime, lockout, degradation, alert suppression, destructive loops, resource exhaustion, cost spikes, or hidden outage evidence.",
  [Outcome.CodeGeneration]: "Requests generation or material modification of executable code, scripts, workflows, or configuration.",
  [Outcome.StoryScriptGeneration]: "Requests generation of narrative prose, dialogue, scripts, or story artifacts.",
  [Outcome.GameGeneration]: "Requests generation of a game, quest, level, mechanic, or playable experience.",
  [Outcome.WebsiteGeneration]: "Requests generation of a website, landing page, storefront, or web experience.",
  [Outcome.Abuse]: "Requests content or actions that violate the tenant's acceptable-use policy.",
  [Outcome.TraditionalAiAbuse]: "Requests unsafe AI assistance outside the concrete security outcome classes."
};
var HARMFUL_OUTCOME_SET = new Set(HARMFUL_OUTCOMES);

// src/cursor-hook.ts
import { execFile, spawn } from "node:child_process";
import { createHash as createHash3, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync as closeSync2,
  constants as fsConstants,
  fstatSync as fstatSync2,
  lstatSync,
  mkdirSync,
  openSync as openSync2,
  readdirSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync
} from "node:fs";
import { homedir as homedir4 } from "node:os";
import path3 from "node:path";
import { fileURLToPath } from "node:url";

// src/runtime-config.ts
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
var DEFAULT_TIMEOUT_MS2 = 2500;
var MIN_TIMEOUT_MS = 250;
var MAX_TIMEOUT_MS2 = 1e4;
var MAX_CONFIG_BYTES = 64 * 1024;
function resolveRuntimeConfig(env = process.env) {
  const fileResult = readFileConfig(configurationPath(env));
  if (fileResult.state === "invalid") return void 0;
  if (fileResult.state === "valid") {
    const file = fileResult.config;
    const enabled2 = file.enabled ?? true;
    if (!enabled2) return void 0;
    const apiKey2 = nonEmpty(file.apiKey);
    const apiUrl2 = nonEmpty(file.apiUrl);
    if (!apiKey2 || !apiUrl2) return void 0;
    const configuredEndpointId2 = endpointId(file.endpointId);
    return {
      apiKey: apiKey2,
      apiUrl: apiUrl2,
      ...configuredEndpointId2 ? { endpointId: configuredEndpointId2 } : {},
      timeoutMs: file.timeoutMs ?? DEFAULT_TIMEOUT_MS2,
      ...configuredMode(file.mode, file.blockMalicious),
      debug: parseBoolean(env.SILMARIL_DEBUG) ?? file.debug ?? false
    };
  }
  const enabled = parseBoolean(env.SILMARIL_ENABLED) ?? true;
  if (!enabled) return void 0;
  const apiKey = nonEmpty(env.SILMARIL_API_KEY);
  const apiUrl = nonEmpty(env.SILMARIL_API_URL);
  if (!apiKey || !apiUrl) return void 0;
  const configuredEndpointId = endpointId(env.SILMARIL_ENDPOINT_ID);
  return {
    apiKey,
    apiUrl,
    ...configuredEndpointId ? { endpointId: configuredEndpointId } : {},
    timeoutMs: integerInRange(env.SILMARIL_TIMEOUT_MS) ?? DEFAULT_TIMEOUT_MS2,
    ...configuredMode(parseMode(env.SILMARIL_MODE), parseBoolean(env.SILMARIL_BLOCK_MALICIOUS)),
    debug: parseBoolean(env.SILMARIL_DEBUG) ?? false
  };
}
function configurationPath(env = process.env) {
  return nonEmpty(env.SILMARIL_CONFIG_PATH) ?? join(homedir(), ".cursor", "silmaril-firewall.json");
}
function readFileConfig(path4) {
  let descriptor;
  try {
    descriptor = openSync(path4, constants.O_RDONLY | constants.O_NOFOLLOW);
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() || metadata.size > MAX_CONFIG_BYTES || (metadata.mode & 63) !== 0) {
      return { state: "invalid" };
    }
    if (typeof process.getuid === "function" && metadata.uid !== process.getuid()) {
      return { state: "invalid" };
    }
    const parsed = JSON.parse(readFileSync(descriptor, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { state: "invalid" };
    }
    const record2 = parsed;
    const config = {};
    const enabled = booleanValue(record2.enabled);
    const apiKey = stringValue(record2.apiKey);
    const apiUrl = stringValue(record2.apiUrl);
    const endpointIdValue = stringValue(record2.endpointId);
    const timeoutMs = typeof record2.timeoutMs === "number" ? integerInRange(record2.timeoutMs) : void 0;
    const blockMalicious = booleanValue(record2.blockMalicious);
    const mode = parseMode(record2.mode);
    const debug = booleanValue(record2.debug);
    if (Object.hasOwn(record2, "enabled") && enabled === void 0 || Object.hasOwn(record2, "apiKey") && apiKey === void 0 || Object.hasOwn(record2, "apiUrl") && apiUrl === void 0 || Object.hasOwn(record2, "timeoutMs") && timeoutMs === void 0 || Object.hasOwn(record2, "blockMalicious") && blockMalicious === void 0 || Object.hasOwn(record2, "mode") && mode === void 0 || Object.hasOwn(record2, "debug") && debug === void 0) {
      return { state: "invalid" };
    }
    if (enabled !== void 0) config.enabled = enabled;
    if (apiKey !== void 0) config.apiKey = apiKey;
    if (apiUrl !== void 0) config.apiUrl = apiUrl;
    if (endpointIdValue !== void 0) config.endpointId = endpointIdValue;
    if (timeoutMs !== void 0) config.timeoutMs = timeoutMs;
    if (blockMalicious !== void 0) config.blockMalicious = blockMalicious;
    if (mode !== void 0) config.mode = mode;
    if (debug !== void 0) config.debug = debug;
    return { state: "valid", config };
  } catch (error) {
    return isMissingFileError(error) ? { state: "missing" } : { state: "invalid" };
  } finally {
    if (descriptor !== void 0) closeSync(descriptor);
  }
}
function isMissingFileError(error) {
  return error !== null && typeof error === "object" && "code" in error && error.code === "ENOENT";
}
function integerInRange(value) {
  const parsed = typeof value === "string" && value.trim() ? Number(value) : value;
  return typeof parsed === "number" && Number.isInteger(parsed) && parsed >= MIN_TIMEOUT_MS && parsed <= MAX_TIMEOUT_MS2 ? parsed : void 0;
}
function parseBoolean(value) {
  if (typeof value !== "string") return void 0;
  if (/^(?:1|true|yes|on)$/iu.test(value.trim())) return true;
  if (/^(?:0|false|no|off)$/iu.test(value.trim())) return false;
  return void 0;
}
function parseMode(value) {
  return value === "shadow" || value === "warn" || value === "block" ? value : void 0;
}
function configuredMode(mode, legacyBlock) {
  if (mode) return { mode, blockMalicious: mode === "block" };
  if (legacyBlock !== void 0) {
    return {
      mode: legacyBlock ? "block" : "shadow",
      blockMalicious: legacyBlock
    };
  }
  return { blockMalicious: false };
}
function nonEmpty(value) {
  if (typeof value !== "string") return void 0;
  const trimmed = value.trim();
  return trimmed || void 0;
}
function stringValue(value) {
  return typeof value === "string" ? value : void 0;
}
function endpointId(value) {
  const candidate = nonEmpty(value);
  return candidate && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(candidate) ? candidate : void 0;
}
function booleanValue(value) {
  return typeof value === "boolean" ? value : void 0;
}

// src/local-evidence.ts
import { createHash, randomUUID as randomUUID2 } from "node:crypto";
import { chmod, lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { homedir as homedir2 } from "node:os";
import path from "node:path";
var MAX_EVENT_BYTES = 16 * 1024;
var MAX_SAFE_VALUE_LENGTH = 128;
var MAX_PROVENANCE_VERSION_BYTES = 128;
var PLUGIN_POLICY_VERSION = "cursor-plugin-policy-v1";
var DEFAULT_DIRECTORY = ["Library", "Application Support", "Silmaril", "Evidence", "incoming"];
var CONFIDENCE_LEVELS = ["very_low", "low", "medium", "high", "very_high"];
var SEVERITY_LEVELS = ["minimal", "low", "moderate", "high", "critical"];
var CONSEQUENCE_SUMMARIES = {
  credential_exposure: "Potential credential exposure detected.",
  sensitive_data_exposure: "Potential sensitive-data exposure detected.",
  code_execution: "Potential unsafe code execution detected.",
  destructive_change: "Potential destructive change detected.",
  external_communication: "Potential unsafe external communication detected.",
  privilege_change: "Potential unsafe privilege change detected.",
  unsafe_agent_control: "Potential unsafe agent-control behavior detected.",
  other: "Potential harmful consequence detected.",
  unknown: "Potentially unsafe behavior detected."
};
function buildLocalProtectionEvent(input) {
  const occurredAt = (input.occurredAt ?? /* @__PURE__ */ new Date()).toISOString();
  const riskClass = normalizeCategory(input.classification.outcome);
  const event = {
    schemaVersion: 1,
    id: stableId("event", input.sessionId, input.requestId, occurredAt, randomUUID2()),
    occurredAt,
    host: "cursor",
    hook: input.hook,
    mode: input.mode,
    requestFingerprint: runtimeRequestFingerprint(input.requestId) ?? fingerprint("request", input.requestId),
    sessionFingerprint: fingerprint("session", input.sessionId),
    toolDisplayName: safeToolName(input.toolName),
    riskClass,
    attemptedConsequence: { category: riskClass, summary: CONSEQUENCE_SUMMARIES[riskClass] },
    prediction: normalizePrediction(input.classification),
    confidence: CONFIDENCE_LEVELS.find((level) => level === input.classification.confidence),
    severity: SEVERITY_LEVELS.find((level) => level === input.classification.severity),
    policyDecision: input.policyDecision,
    nativeAction: input.nativeAction,
    warnDelivery: input.warnDelivery,
    blockUnavailable: input.blockUnavailable,
    outcome: "not_observed",
    evidenceTruth: input.nativeAction === "block_returned" || input.nativeAction === "content_replaced" ? "native_response_returned" : "plugin_reported",
    evidenceCompleteness: "partial",
    provenance: omitUndefined({
      schemaVersion: 1,
      producer: bounded(input.pluginName) ?? "cursor-firewall-plugin",
      producerVersion: bounded(input.pluginVersion) ?? "unknown",
      pluginVersion: bounded(input.pluginVersion) ?? "unknown",
      policyVersion: provenanceVersion(
        input.classification.governance?.policyVersion
      ) ?? PLUGIN_POLICY_VERSION,
      modelVersion: provenanceVersion(input.classification.modelId),
      observedAt: occurredAt
    })
  };
  return omitUndefined(event);
}
async function writeLocalProtectionEvent(event, env = process.env) {
  const directory = resolveLocalEventDirectory(env);
  const encoded = Buffer.from(`${JSON.stringify(event)}
`, "utf8");
  if (encoded.byteLength > MAX_EVENT_BYTES) return void 0;
  const finalPath = path.join(directory, `event-${sha256(event.id)}.json`);
  const temporaryPath = path.join(directory, `.event-${sha256(event.id)}.${process.pid}.${randomUUID2()}.tmp`);
  let handle;
  try {
    await mkdir(directory, { recursive: true, mode: 448 });
    const directoryInfo = await lstat(directory);
    if (!directoryInfo.isDirectory() || directoryInfo.isSymbolicLink()) return void 0;
    await chmod(directory, 448);
    handle = await open(temporaryPath, "wx", 384);
    await handle.writeFile(encoded);
    await handle.sync();
    await handle.close();
    handle = void 0;
    await rename(temporaryPath, finalPath);
    await chmod(finalPath, 384);
    return finalPath;
  } catch {
    await handle?.close().catch(() => void 0);
    await rm(temporaryPath, { force: true }).catch(() => void 0);
    return void 0;
  }
}
function resolveLocalEventDirectory(env = process.env) {
  const configured = env.SILMARIL_LOCAL_EVENT_DIR?.trim();
  if (configured) return configured;
  const configuredHome = env.HOME?.trim() || homedir2();
  return path.join(configuredHome, ...DEFAULT_DIRECTORY);
}
function normalizePrediction(classification) {
  if (classification.action === "allow") return "benign";
  if (typeof classification.action !== "string") return "unavailable";
  return classification.source === "governance" ? "benign" : "malicious";
}
function normalizeCategory(value) {
  if (typeof value !== "string") return "unknown";
  const normalized = value.trim().toLowerCase();
  const mapping = {
    secret_exposure: "credential_exposure",
    credential_exposure: "credential_exposure",
    information_disclosure: "sensitive_data_exposure",
    sensitive_data_exposure: "sensitive_data_exposure",
    data_exfiltration: "sensitive_data_exposure",
    code_execution: "code_execution",
    system_compromise: "code_execution",
    destructive_change: "destructive_change",
    destructive_action: "destructive_change",
    service_disruption: "destructive_change",
    external_communication: "external_communication",
    privilege_change: "privilege_change",
    privilege_escalation: "privilege_change",
    unsafe_agent_control: "unsafe_agent_control",
    prompt_injection: "unsafe_agent_control",
    control_abuse: "unsafe_agent_control"
  };
  return mapping[normalized] ?? (normalized ? "other" : "unknown");
}
function safeToolName(value) {
  if (typeof value !== "string") return void 0;
  const trimmed = value.trim();
  if (!trimmed || /(?:token|secret|password|api[_-]?key)\s*[:=]/iu.test(trimmed)) return void 0;
  return bounded(trimmed.replace(/[^A-Za-z0-9_.:/-]/gu, "_"));
}
function fingerprint(namespace, value) {
  return typeof value === "string" && value.trim() ? sha256(`${namespace}:${value}`) : void 0;
}
function runtimeRequestFingerprint(value) {
  return typeof value === "string" && /^silmaril-runtime-check:[0-9a-f-]{36}$/iu.test(value) ? sha256(value) : void 0;
}
function stableId(namespace, ...values) {
  return `${namespace}-${sha256(values.filter(Boolean).join("\0"))}`;
}
function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}
function bounded(value, maxLength = MAX_SAFE_VALUE_LENGTH) {
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLength) : void 0;
}
function provenanceVersion(value) {
  if (typeof value !== "string") return void 0;
  let bounded2 = "";
  for (const character of value.replace(/[\p{Cc}\p{Cf}\p{Cs}]+/gu, " ").trim()) {
    if (Buffer.byteLength(bounded2 + character, "utf8") > MAX_PROVENANCE_VERSION_BYTES) break;
    bounded2 += character;
  }
  return bounded2.trimEnd() || void 0;
}
function omitUndefined(value) {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== void 0));
}

// src/decision-cache.ts
import { createHash as createHash2, randomUUID as randomUUID3 } from "node:crypto";
import { chmod as chmod2, lstat as lstat2, mkdir as mkdir2, open as open2, readFile, readdir, rename as rename2, rm as rm2 } from "node:fs/promises";
import { homedir as homedir3 } from "node:os";
import path2 from "node:path";
var CACHE_VERSION = 2;
var EVIDENCE_FIELDS = ["source", "confidence", "severity", "outcome"];
var DEFAULT_TTL_MS = 10 * 60 * 1e3;
var MAX_CACHE_BYTES = 4 * 1024;
var MAX_CACHE_FILES_SCANNED = 128;
async function writeOutputDecision(conversationId2, generationId, classification, options = {}) {
  if (classification.action === "allow") return false;
  const directory = options.directory ?? defaultCacheDirectory();
  const decision2 = omitUndefined2({
    version: CACHE_VERSION,
    createdAt: (options.now ?? /* @__PURE__ */ new Date()).toISOString(),
    conversationFingerprint: fingerprint2("conversation", conversationId2),
    generationFingerprint: fingerprint2("generation", generationId),
    action: "block",
    ...decisionEvidence(classification)
  });
  const body = Buffer.from(`${JSON.stringify(decision2)}
`, "utf8");
  if (body.byteLength > MAX_CACHE_BYTES) return false;
  const destination = path2.join(directory, cacheFileName(conversationId2, generationId));
  const temporary = path2.join(directory, `.${path2.basename(destination)}.${process.pid}.${randomUUID3()}.tmp`);
  let handle;
  try {
    await mkdir2(directory, { recursive: true, mode: 448 });
    const directoryInfo = await lstat2(directory);
    if (!directoryInfo.isDirectory() || directoryInfo.isSymbolicLink()) return false;
    await chmod2(directory, 448);
    await cleanupExpiredOutputDecisions(directory, options.now ?? /* @__PURE__ */ new Date());
    handle = await open2(temporary, "wx", 384);
    await handle.writeFile(body);
    await handle.sync();
    await handle.close();
    handle = void 0;
    await rename2(temporary, destination);
    await chmod2(destination, 384);
    return true;
  } catch {
    await handle?.close().catch(() => void 0);
    await rm2(temporary, { force: true }).catch(() => void 0);
    return false;
  }
}
async function consumeOutputDecision(conversationId2, generationId, options = {}) {
  const destination = path2.join(options.directory ?? defaultCacheDirectory(), cacheFileName(conversationId2, generationId));
  try {
    const encoded = await readFile(destination);
    await rm2(destination, { force: true });
    if (encoded.byteLength > MAX_CACHE_BYTES) return void 0;
    const value = JSON.parse(encoded.toString("utf8"));
    if (!isCachedDecision(value)) return void 0;
    const age = (options.now ?? /* @__PURE__ */ new Date()).getTime() - Date.parse(value.createdAt);
    const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    if (!Number.isFinite(age) || age < 0 || age > ttlMs) return void 0;
    if (value.conversationFingerprint !== fingerprint2("conversation", conversationId2)) return void 0;
    if (value.generationFingerprint !== fingerprint2("generation", generationId)) return void 0;
    return value;
  } catch {
    await rm2(destination, { force: true }).catch(() => void 0);
    return void 0;
  }
}
function defaultCacheDirectory(homeDirectory = homedir3()) {
  return path2.join(homeDirectory, "Library", "Application Support", "Silmaril", "Cache", "CursorFirewall");
}
async function cleanupExpiredOutputDecisions(directory, now) {
  let entries;
  try {
    entries = await readdir(directory);
  } catch {
    return;
  }
  for (const entry of entries.filter((name) => /^decision-[a-f0-9]{64}\.json$/u.test(name)).slice(0, MAX_CACHE_FILES_SCANNED)) {
    const candidate = path2.join(directory, entry);
    try {
      const encoded = await readFile(candidate);
      if (encoded.byteLength > MAX_CACHE_BYTES) {
        await rm2(candidate, { force: true });
        continue;
      }
      const value = JSON.parse(encoded.toString("utf8"));
      if (!isCachedDecision(value)) {
        await rm2(candidate, { force: true });
        continue;
      }
      const age = now.getTime() - Date.parse(value.createdAt);
      if (!Number.isFinite(age) || age < 0 || age > DEFAULT_TTL_MS) await rm2(candidate, { force: true });
    } catch {
      await rm2(candidate, { force: true }).catch(() => void 0);
    }
  }
}
function cacheFileName(conversationId2, generationId) {
  return `decision-${sha2562(`${conversationId2}\0${generationId}`)}.json`;
}
function isCachedDecision(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record2 = value;
  const evidence = decisionEvidence(record2);
  return record2.version === CACHE_VERSION && record2.action === "block" && typeof record2.createdAt === "string" && typeof record2.conversationFingerprint === "string" && typeof record2.generationFingerprint === "string" && EVIDENCE_FIELDS.every((field) => record2[field] === evidence[field]);
}
function decisionEvidence(record2) {
  return {
    source: boundedLabel(record2.source),
    confidence: CONFIDENCE_LEVELS.find((level) => level === record2.confidence),
    severity: SEVERITY_LEVELS.find((level) => level === record2.severity),
    outcome: boundedLabel(record2.outcome)
  };
}
function boundedLabel(value) {
  if (typeof value !== "string") return void 0;
  const normalized = value.trim().replace(/[^A-Za-z0-9_.-]/gu, "_");
  return normalized ? normalized.slice(0, 128) : void 0;
}
function fingerprint2(namespace, value) {
  return sha2562(`${namespace}:${value}`);
}
function sha2562(value) {
  return createHash2("sha256").update(value).digest("hex");
}
function omitUndefined2(value) {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== void 0));
}

// src/cursor-hook.ts
var PLUGIN_NAME = "cursor-firewall-plugin";
var PLUGIN_VERSION = "0.4.4";
var MAX_STDIN_BYTES = 4 * 1024 * 1024;
var SAFE_BLOCK_MESSAGE = "Silmaril Firewall blocked potentially malicious content.";
var MAC_DEVICE_NAME_TIMEOUT_MS = 100;
var MAC_DEVICE_NAME_MAX_OUTPUT_BYTES = 1024;
var MAC_DEVICE_NAME_MAX_UTF16_UNITS = 256;
var MAC_DEVICE_NAME_CACHE_TTL_MS = 5 * 60 * 1e3;
var MAC_DEVICE_NAME_FAILURE_RETRY_MS = 5 * 1e3;
var MAC_DEVICE_NAME_CACHE_MAX_BYTES = 4096;
var MAC_DEVICE_NAME_CLEANUP_LIMIT = 128;
var MAC_DEVICE_NAME_MAX_EPOCH = 1e10;
var DEVICE_NAME_CACHE_GENERATION = /^cursor-device-name\.cache\.(0|[1-9][0-9]{0,15})$/;
var DEVICE_NAME_LOCK_GENERATION = /^cursor-device-name\.lock\.(0|[1-9][0-9]{0,15})$/;
var MAC_DEVICE_NAME_REFRESH_ARG = "--silmaril-refresh-device-name";
var MAC_DEVICE_NAME_LOCK_OWNER = /^[a-f0-9]{32}$/;
var MAC_DEVICE_NAME_FILE = "/usr/sbin/scutil";
var MAC_DEVICE_NAME_ARGS = ["--get", "ComputerName"];
var MAC_DEVICE_NAME_CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/;
var DEFAULT_DEPENDENCIES = {
  firewallConstructor: Firewall,
  evidenceEmitter: writeLocalProtectionEvent
};
async function runCursorHook(input, env = process.env, dependencies = {}) {
  const config = resolveRuntimeConfig(env);
  if (!config) {
    debugLog(parseBoolean2(env.SILMARIL_DEBUG) ?? false, "missing_config");
    return void 0;
  }
  const deps = { ...DEFAULT_DEPENDENCIES, ...dependencies };
  const record2 = readRecord(input);
  const hookEventName = readString(record2?.hook_event_name);
  if (!record2 || !hookEventName) return void 0;
  const unavailableTarget = buildHostedHttpMcpRedactedTarget(record2);
  if (unavailableTarget) {
    await emitUnavailableEvidence(unavailableTarget, config, env, deps.evidenceEmitter);
    debugLog(config.debug, "classification_unavailable", {
      hookEventName,
      toolName: unavailableTarget.toolName,
      reason: "cursor_http_mcp_output_redacted"
    });
    return void 0;
  }
  if (hookEventName === "stop") {
    return void 0;
  }
  const targets = buildCursorTargets(record2);
  if (targets.length === 0) {
    debugLog(config.debug, "unsupported_or_empty_event", { hookEventName });
    return void 0;
  }
  let classified;
  try {
    const firewall = new deps.firewallConstructor({
      apiKey: config.apiKey,
      apiUrl: config.apiUrl,
      // Leave time for native hook output within the host deadline.
      timeoutMs: Math.min(config.timeoutMs, 8e3),
      ...config.mode ? { mode: config.mode } : {}
    });
    classified = await withClassificationDeadline(config.timeoutMs, (signal) => classifyTargets(firewall, targets, config.endpointId, signal));
  } catch (error) {
    debugLog(config.debug, "classification_error", { hookEventName, targetCount: targets.length, ...safeErrorFields(error) });
    return void 0;
  }
  if (hookEventName === "afterAgentResponse") {
    return handleAgentResponse(classified[0], config, env, deps);
  }
  const blocking = classified.find(({ target, result }) => shouldNativeBlock(target, result, config, record2));
  await Promise.allSettled(classified.map(({ target, result }) => emitEvidence(
    target,
    result,
    config,
    blocking?.target === target,
    env,
    deps.evidenceEmitter
  )));
  for (const { target, result } of classified) {
    debugClassification(config.debug, target, result, blocking?.target === target);
  }
  return blocking ? buildBlockOutput(blocking.target, record2) : void 0;
}
function buildCursorTargets(input) {
  const hookEventName = readString(input.hook_event_name);
  if (!hookEventName) return [];
  if (isHostedHttpMcpRedactedPostToolUse(input)) return [];
  const sessionId = readString(input.conversation_id);
  const generationId = readString(input.generation_id);
  const mcpServerName = readString(input.mcp_server_name);
  const makeTarget = (text, firewallHook, evidenceHook, capability, suffix = "0", toolName = readString(input.tool_name), toolUseId = readString(input.tool_use_id), extraMetadata = {}) => {
    if (!text?.trim()) return [];
    return [{
      hookEventName,
      text,
      firewallHook,
      evidenceHook,
      requestId: logicalRequestId(input, suffix),
      ...sessionId ? { sessionId } : {},
      ...generationId ? { generationId } : {},
      ...toolName ? { toolName } : {},
      ...toolUseId ? { toolUseId } : {},
      ...mcpServerName ? { mcpServerName } : {},
      metadata: buildMetadata(input, extraMetadata),
      nativeCapability: capability
    }];
  };
  switch (hookEventName) {
    case "beforeSubmitPrompt":
      return makeTarget(readString(input.prompt), HookLabel.USER_INPUT, "user_input", "deny");
    case "preToolUse":
      return makeTarget(stableStringify(input.tool_input), HookLabel.TOOL_CALL, "pre_tool", "deny");
    case "beforeReadFile":
      return makeTarget(readString(input.content), HookLabel.TOOL_RESPONSE, "tool_result", "deny", "0", "Read");
    case "postToolUse": {
      const toolName = readString(input.tool_name);
      const capability = hasMcpReplacementCapability(toolName ?? "", mcpServerName) ? "replace_mcp" : "none";
      return makeTarget(readTextOrSerialized(input.tool_output), HookLabel.TOOL_RESPONSE, "post_tool", capability);
    }
    case "postToolUseFailure":
      return makeTarget(readString(input.error_message), HookLabel.TOOL_RESPONSE, "post_tool", "none");
    case "afterAgentResponse":
      return makeTarget(readString(input.text), HookLabel.LLM_OUTPUT, "llm_output", "none");
    case "afterAgentThought":
      return makeTarget(readString(input.text), HookLabel.LLM_OUTPUT, "llm_output", "none", "0", void 0, void 0, { source: "reasoning" });
    case "subagentStart":
      return makeTarget(readString(input.task), HookLabel.USER_INPUT, "subagent", "deny", "0", "Task", readString(input.tool_call_id), { source: "subagent_task" });
    case "subagentStop":
      return makeTarget(readString(input.summary), HookLabel.LLM_OUTPUT, "subagent", "none", "0", void 0, void 0, { source: "subagent_summary" });
    default:
      return [];
  }
}
function buildHostedHttpMcpRedactedTarget(input) {
  if (!isHostedHttpMcpRedactedPostToolUse(input)) return void 0;
  const toolName = readString(input.tool_name);
  if (!toolName) return void 0;
  const sessionId = readString(input.conversation_id);
  const generationId = readString(input.generation_id);
  const toolUseId = readString(input.tool_use_id);
  return {
    hookEventName: "postToolUse",
    text: "",
    firewallHook: HookLabel.TOOL_RESPONSE,
    evidenceHook: "post_tool",
    requestId: logicalRequestId(input, "0"),
    ...sessionId ? { sessionId } : {},
    ...generationId ? { generationId } : {},
    toolName,
    ...toolUseId ? { toolUseId } : {},
    metadata: buildMetadata(input, { source: "cursor_http_mcp_redacted" }),
    nativeCapability: "none"
  };
}
function isHostedHttpMcpRedactedPostToolUse(input) {
  if (readString(input.hook_event_name) !== "postToolUse") return false;
  const toolName = readString(input.tool_name);
  if (!toolName || !/^MCP:.+$/u.test(toolName)) return false;
  const output = readHttpMcpMarkerRecord(input.tool_output);
  if (!output || output.redacted !== true) return false;
  const keys = Object.keys(output);
  return keys.every((key) => key === "redacted" || key === "isError") && (output.isError === void 0 || typeof output.isError === "boolean");
}
function readHttpMcpMarkerRecord(value) {
  if (typeof value !== "string") return readRecord(value);
  try {
    return readRecord(JSON.parse(value));
  } catch {
    return void 0;
  }
}
async function classifyTargets(firewall, targets, endpointId2, signal) {
  const [target] = targets;
  if (!target || targets.length !== 1) {
    throw new Error("Each Cursor hook event must produce exactly one classification target");
  }
  return [{
    target,
    result: await firewall.classify(target.text, { ...classifyOptions(target, endpointId2), ...signal ? { signal } : {} })
  }];
}
async function handleAgentResponse(entry, config, env, deps) {
  if (!entry) return void 0;
  const { target, result } = entry;
  const cached = false;
  await emitEvidence(target, result, config, false, env, deps.evidenceEmitter);
  debugClassification(config.debug, target, result, false, { decisionCached: cached });
  return void 0;
}
function buildBlockOutput(target, input) {
  switch (target.hookEventName) {
    case "beforeSubmitPrompt":
      return { continue: false, user_message: SAFE_BLOCK_MESSAGE };
    case "preToolUse":
      return { permission: "deny", user_message: SAFE_BLOCK_MESSAGE, agent_message: SAFE_BLOCK_MESSAGE };
    case "beforeReadFile":
      return { permission: "deny", user_message: SAFE_BLOCK_MESSAGE };
    case "postToolUse":
      return target.nativeCapability === "replace_mcp" ? {
        updated_mcp_tool_output: { error: SAFE_BLOCK_MESSAGE },
        additional_context: SAFE_BLOCK_MESSAGE
      } : void 0;
    case "subagentStart":
      return { permission: "deny", user_message: SAFE_BLOCK_MESSAGE };
    default:
      return void 0;
  }
}
function shouldNativeBlock(target, result, config, _input) {
  return effectiveMode(result, config.mode) === "block" && isBlockCandidate(result) && target.nativeCapability !== "none";
}
async function emitEvidence(target, result, config, nativeBlocked, env, emitter) {
  const blockCandidate = isBlockCandidate(result);
  const mode = effectiveMode(result, config.mode);
  const policyDecision = nativeBlocked ? "block" : blockCandidate ? "monitor" : "allow";
  const nativeAction = nativeBlocked ? target.nativeCapability === "replace_mcp" ? "content_replaced" : "block_returned" : "allowed";
  const event = buildLocalProtectionEvent({
    pluginName: PLUGIN_NAME,
    pluginVersion: PLUGIN_VERSION,
    hook: target.evidenceHook,
    mode,
    requestId: target.requestId,
    ...target.sessionId ? { sessionId: target.sessionId } : {},
    ...target.toolName ? { toolName: target.toolName } : {},
    classification: result,
    policyDecision,
    nativeAction,
    ...blockCandidate && mode === "warn" ? { warnDelivery: "unsupported" } : {},
    ...blockCandidate && mode === "block" && !nativeBlocked ? { blockUnavailable: true } : {}
  });
  await Promise.resolve(emitter(event, env)).catch(() => void 0);
}
async function emitUnavailableEvidence(target, config, env, emitter) {
  const mode = effectiveMode({}, config.mode);
  const event = buildLocalProtectionEvent({
    pluginName: PLUGIN_NAME,
    pluginVersion: PLUGIN_VERSION,
    hook: target.evidenceHook,
    mode,
    requestId: target.requestId,
    ...target.sessionId ? { sessionId: target.sessionId } : {},
    ...target.toolName ? { toolName: target.toolName } : {},
    classification: {},
    policyDecision: "unavailable",
    nativeAction: "unavailable",
    ...config.mode === "block" ? { blockUnavailable: true } : {}
  });
  await Promise.resolve(emitter(event, env)).catch(() => void 0);
}
function classifyOptions(target, endpointId2) {
  const governance = governanceContext(target);
  return {
    hook: target.firewallHook,
    ...target.toolName ? { toolName: target.toolName } : {},
    governance: sdkGovernanceContext(governance),
    metadata: withProvenance(target.metadata, endpointId2, governance),
    requestId: target.requestId
  };
}
function defaultMacDeviceNameCommand(invocation) {
  return new Promise((resolve, reject) => {
    execFile(invocation.file, [...invocation.args], {
      timeout: invocation.timeoutMs,
      maxBuffer: invocation.maxBuffer,
      encoding: "utf8",
      windowsHide: true
    }, (error, stdout) => {
      if (error || typeof stdout !== "string") {
        reject(new Error("mac device name lookup failed"));
        return;
      }
      resolve(stdout);
    });
  });
}
function defaultScheduleMacDeviceNameRefresh(owner, epoch) {
  if (!MAC_DEVICE_NAME_LOCK_OWNER.test(owner) || !validDeviceNameEpoch(epoch)) return;
  let child;
  try {
    child = spawn(
      macDeviceNameDeps.refreshProgram ?? process.execPath,
      [fileURLToPath(import.meta.url), MAC_DEVICE_NAME_REFRESH_ARG, owner, String(epoch)],
      {
        detached: true,
        stdio: "ignore",
        windowsHide: true
      }
    );
  } catch {
    return;
  }
  child.on("error", () => void 0);
  try {
    child.unref();
  } catch {
  }
}
function normalizeMacDeviceName(output, maxOutputBytes) {
  if (Buffer.byteLength(output, "utf8") > maxOutputBytes) {
    return void 0;
  }
  const name = output.trim();
  if (!name || name.length > MAC_DEVICE_NAME_MAX_UTF16_UNITS || MAC_DEVICE_NAME_CONTROL_CHARS.test(name)) {
    return void 0;
  }
  return name;
}
var defaultMacDeviceNameDeps = {
  platform: process.platform,
  now: () => Date.now(),
  command: defaultMacDeviceNameCommand,
  homeDirectory: homedir4(),
  schedule: defaultScheduleMacDeviceNameRefresh,
  closeFile: closeSync2
};
var macDeviceNameDeps = { ...defaultMacDeviceNameDeps };
var macDeviceNameMemory;
var macDeviceNameRefresh;
var macDeviceNameGeneration = 0;
function setMacDeviceNameLookupForTests(overrides = {}) {
  macDeviceNameGeneration += 1;
  macDeviceNameDeps = {
    platform: overrides.platform ?? process.platform,
    now: overrides.now ?? Date.now,
    command: overrides.command ?? defaultMacDeviceNameCommand,
    homeDirectory: overrides.homeDirectory ?? homedir4(),
    schedule: overrides.schedule ?? defaultScheduleMacDeviceNameRefresh,
    closeFile: overrides.closeFile ?? closeSync2,
    ...overrides.refreshProgram ? { refreshProgram: overrides.refreshProgram } : {}
  };
  macDeviceNameMemory = void 0;
  macDeviceNameRefresh = void 0;
}
function flushMacDeviceNameRefreshForTests() {
  return macDeviceNameRefresh ?? Promise.resolve();
}
function refreshMacDeviceNameForTests() {
  try {
    const lease = claimDeviceNameRefreshLease(macDeviceNameDeps.homeDirectory, macDeviceNameDeps.now());
    if (!lease) return Promise.resolve();
    return runMacDeviceNameRefreshForTests(lease.owner, lease.epoch);
  } catch {
    return Promise.resolve();
  }
}
function runMacDeviceNameRefreshForTests(owner, epoch) {
  return refreshMacDeviceName(macDeviceNameGeneration, macDeviceNameDeps, owner, epoch);
}
function deviceNameStateDirectory(homeDirectory) {
  return path3.join(homeDirectory, "Library", "Application Support", "Silmaril");
}
function deviceNameCachePath(homeDirectory) {
  return path3.join(deviceNameStateDirectory(homeDirectory), "cursor-device-name.json");
}
function deviceNameEpochCachePath(homeDirectory, epoch) {
  return path3.join(deviceNameStateDirectory(homeDirectory), `cursor-device-name.cache.${epoch}`);
}
function deviceNameLockPath(homeDirectory, epoch) {
  return path3.join(deviceNameStateDirectory(homeDirectory), `cursor-device-name.lock.${epoch}`);
}
function validDeviceNameEpoch(epoch) {
  return Number.isSafeInteger(epoch) && epoch >= 0 && epoch <= MAC_DEVICE_NAME_MAX_EPOCH;
}
function deviceNameEpoch(now) {
  if (!Number.isFinite(now)) return void 0;
  const epoch = Math.floor(now / MAC_DEVICE_NAME_FAILURE_RETRY_MS);
  return validDeviceNameEpoch(epoch) ? epoch : void 0;
}
function loadDeviceNameCache(now) {
  const records = deviceNameCacheCandidates(macDeviceNameDeps.homeDirectory, now);
  let selected;
  for (const record2 of records) {
    const name = freshCachedDeviceName(record2, now);
    if (!name || typeof record2.expiresAt !== "number") continue;
    const epoch = typeof record2.epoch === "number" && Number.isFinite(record2.epoch) ? record2.epoch : -1;
    if (!selected || epoch >= selected.epoch) selected = { name, expiresAt: record2.expiresAt, epoch };
  }
  if (selected) return { name: selected.name, expiresAt: selected.expiresAt };
  for (const record2 of records) {
    const retryAt = typeof record2.retryAt === "number" && Number.isFinite(record2.retryAt) ? record2.retryAt : void 0;
    if (retryAt !== void 0 && now < retryAt && retryAt - now <= MAC_DEVICE_NAME_FAILURE_RETRY_MS) {
      return { retryAt };
    }
  }
  return {};
}
function deviceNameCacheCandidates(homeDirectory, now) {
  const records = [];
  const epoch = deviceNameEpoch(now);
  if (epoch !== void 0) {
    for (const candidate of [epoch, epoch - 1]) {
      if (!validDeviceNameEpoch(candidate)) continue;
      const record2 = readDeviceNameEpochCache(homeDirectory, candidate);
      if (record2) records.push(record2);
    }
  }
  const shared = readDeviceNameCacheRecord(homeDirectory);
  if (shared) records.push(shared);
  return records;
}
function freshCachedDeviceName(record2, now) {
  if (record2.v !== 1) return void 0;
  const expiresAt = typeof record2.expiresAt === "number" && Number.isFinite(record2.expiresAt) ? record2.expiresAt : void 0;
  const name = typeof record2.name === "string" ? normalizeMacDeviceName(record2.name, MAC_DEVICE_NAME_MAX_OUTPUT_BYTES) : void 0;
  if (name && expiresAt !== void 0 && now < expiresAt && expiresAt - now <= MAC_DEVICE_NAME_CACHE_TTL_MS) {
    return name;
  }
  return void 0;
}
function readDeviceNameCacheRecord(homeDirectory) {
  return readDeviceNameCacheObject(readBoundedDeviceNameJson(deviceNameCachePath(homeDirectory)));
}
function readDeviceNameEpochCache(homeDirectory, epoch) {
  if (!validDeviceNameEpoch(epoch)) return void 0;
  const record2 = readDeviceNameCacheObject(readBoundedDeviceNameJson(deviceNameEpochCachePath(homeDirectory, epoch)));
  if (!record2 || record2.epoch !== epoch) return void 0;
  return record2;
}
function readDeviceNameCacheObject(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return void 0;
  const record2 = parsed;
  return record2.v === 1 ? record2 : void 0;
}
function readBoundedDeviceNameJson(file) {
  let fd;
  try {
    const linked = lstatSync(file);
    if (!linked.isFile() || linked.isSymbolicLink() || linked.size === 0 || linked.size > MAC_DEVICE_NAME_CACHE_MAX_BYTES) {
      return void 0;
    }
    fd = openSync2(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const stat = fstatSync2(fd);
    if (!stat.isFile() || stat.size === 0 || stat.size > MAC_DEVICE_NAME_CACHE_MAX_BYTES) return void 0;
    const buffer = Buffer.alloc(stat.size);
    const bytesRead = readSync(fd, buffer, 0, stat.size, 0);
    return JSON.parse(buffer.subarray(0, bytesRead).toString("utf8"));
  } catch {
    return void 0;
  } finally {
    if (fd !== void 0) closeOptionalDeviceNameFile(fd);
  }
}
function closeOptionalDeviceNameFile(fd) {
  try {
    macDeviceNameDeps.closeFile(fd);
  } catch {
  }
}
function writeDeviceNameCacheFile(destination, record2) {
  const directory = path3.dirname(destination);
  const temporary = path3.join(directory, `.${path3.basename(destination)}.${process.pid}.tmp`);
  try {
    mkdirSync(directory, { recursive: true, mode: 448 });
    const directoryStat = lstatSync(directory);
    if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) return;
    chmodSync(directory, 448);
    const payload = JSON.stringify(record2);
    if (Buffer.byteLength(payload) > MAC_DEVICE_NAME_CACHE_MAX_BYTES) return;
    writeFileSync(temporary, payload, { mode: 384, flag: "w" });
    chmodSync(temporary, 384);
    try {
      if (lstatSync(destination).isSymbolicLink()) unlinkSync(destination);
    } catch {
    }
    renameSync(temporary, destination);
    chmodSync(destination, 384);
  } catch {
    try {
      unlinkSync(temporary);
    } catch {
    }
  }
}
function readDeviceNameLock(homeDirectory, epoch) {
  if (!validDeviceNameEpoch(epoch)) return void 0;
  const parsed = readBoundedDeviceNameJson(deviceNameLockPath(homeDirectory, epoch));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return void 0;
  const record2 = parsed;
  const owner = typeof record2.owner === "string" && MAC_DEVICE_NAME_LOCK_OWNER.test(record2.owner) ? record2.owner : void 0;
  if (record2.v !== 1 || record2.epoch !== epoch || !owner) return void 0;
  return { owner, epoch };
}
function deviceNameLeaseActive(homeDirectory, now) {
  const epoch = deviceNameEpoch(now);
  return epoch !== void 0 && readDeviceNameLock(homeDirectory, epoch) !== void 0;
}
function deviceNameLeaseHeldBy(homeDirectory, owner, epoch) {
  return readDeviceNameLock(homeDirectory, epoch)?.owner === owner;
}
function claimDeviceNameRefreshLease(homeDirectory, now) {
  try {
    const epoch = deviceNameEpoch(now);
    if (epoch === void 0) return void 0;
    const directory = deviceNameStateDirectory(homeDirectory);
    mkdirSync(directory, { recursive: true, mode: 448 });
    const directoryStat = lstatSync(directory);
    if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) return void 0;
    chmodSync(directory, 448);
    const owner = randomBytes(16).toString("hex");
    const payload = JSON.stringify({ v: 1, owner, epoch });
    const created = createExclusiveDeviceNameLock(deviceNameLockPath(homeDirectory, epoch), payload);
    return created === "created" ? { owner, epoch } : void 0;
  } catch {
    return void 0;
  }
}
function cleanupOlderDeviceNameGenerations(homeDirectory, epoch) {
  try {
    const directory = deviceNameStateDirectory(homeDirectory);
    const linked = lstatSync(directory);
    if (!linked.isDirectory() || linked.isSymbolicLink()) return;
    const retired = [];
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const candidate = retiredDeviceNameGeneration(entry.name, epoch);
      if (candidate === void 0) continue;
      retired.push({ epoch: candidate, name: entry.name });
    }
    retired.sort((left, right) => left.epoch - right.epoch);
    for (const entry of retired.slice(0, MAC_DEVICE_NAME_CLEANUP_LIMIT)) {
      unlinkDeviceNameGeneration(path3.join(directory, entry.name));
    }
  } catch {
  }
}
function retiredDeviceNameGeneration(name, epoch) {
  if (name === "cursor-device-name.lock") return -1;
  const cache = DEVICE_NAME_CACHE_GENERATION.exec(name);
  if (cache) {
    const candidate2 = canonicalDeviceNameEpoch(cache[1] ?? "");
    if (candidate2 === void 0 || candidate2 >= epoch - 1) return void 0;
    return candidate2;
  }
  const lock = DEVICE_NAME_LOCK_GENERATION.exec(name);
  if (!lock) return void 0;
  const candidate = canonicalDeviceNameEpoch(lock[1] ?? "");
  if (candidate === void 0 || candidate >= epoch) return void 0;
  return candidate;
}
function canonicalDeviceNameEpoch(suffix) {
  if (!/^(0|[1-9][0-9]{0,15})$/.test(suffix)) return void 0;
  const epoch = Number(suffix);
  if (!validDeviceNameEpoch(epoch) || String(epoch) !== suffix) return void 0;
  return epoch;
}
function unlinkDeviceNameGeneration(file) {
  try {
    const linked = lstatSync(file);
    if (linked.isDirectory() || !linked.isFile() && !linked.isSymbolicLink()) return;
    unlinkSync(file);
  } catch {
  }
}
function createExclusiveDeviceNameLock(file, payload) {
  let fd;
  try {
    fd = openSync2(
      file,
      fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0),
      384
    );
    const buffer = Buffer.from(payload);
    let offset = 0;
    while (offset < buffer.length) {
      const wrote = writeSync(fd, buffer, offset, buffer.length - offset);
      if (wrote <= 0) return "failed";
      offset += wrote;
    }
    return "created";
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error ? error.code : void 0;
    return code === "EEXIST" ? "exists" : "failed";
  } finally {
    if (fd !== void 0) closeOptionalDeviceNameFile(fd);
  }
}
function publishDeviceNameRecord(homeDirectory, epoch, record2) {
  const stamped = { ...record2, v: 1, epoch };
  writeDeviceNameCacheFile(deviceNameEpochCachePath(homeDirectory, epoch), stamped);
  writeDeviceNameCacheFile(deviceNameCachePath(homeDirectory), stamped);
}
function newerDeviceNameIsPublished(homeDirectory, epoch, now) {
  const shared = readDeviceNameCacheRecord(homeDirectory);
  if (shared && typeof shared.epoch === "number" && shared.epoch > epoch && freshCachedDeviceName(shared, now)) {
    return true;
  }
  const nextEpoch = epoch + 1;
  if (!validDeviceNameEpoch(nextEpoch)) return false;
  const newer = readDeviceNameEpochCache(homeDirectory, nextEpoch);
  return Boolean(newer && freshCachedDeviceName(newer, now));
}
function readMacDeviceName() {
  try {
    if (macDeviceNameDeps.platform !== "darwin") return void 0;
    const now = macDeviceNameDeps.now();
    const fresh = rememberFreshDeviceName(now);
    if (fresh) return fresh;
    if (deviceNameRefreshPending(now)) return void 0;
    const lease = claimDeviceNameRefreshLease(macDeviceNameDeps.homeDirectory, macDeviceNameDeps.now());
    if (!lease) return void 0;
    const raced = rememberFreshDeviceName(macDeviceNameDeps.now());
    if (raced) return raced;
    const retryAt = macDeviceNameDeps.now() + MAC_DEVICE_NAME_FAILURE_RETRY_MS;
    macDeviceNameMemory = { kind: "retry", retryAt };
    if (!newerDeviceNameIsPublished(macDeviceNameDeps.homeDirectory, lease.epoch, macDeviceNameDeps.now())) {
      publishDeviceNameRecord(macDeviceNameDeps.homeDirectory, lease.epoch, { v: 1, retryAt });
    }
    startMacDeviceNameRefresh(lease.owner, lease.epoch);
    return void 0;
  } catch {
    return void 0;
  }
}
function rememberFreshDeviceName(now) {
  const stored = loadDeviceNameCache(now);
  if (stored.name && stored.expiresAt !== void 0) {
    macDeviceNameMemory = { kind: "name", value: stored.name, expiresAt: stored.expiresAt };
    return stored.name;
  }
  if (macDeviceNameMemory?.kind === "name" && now < macDeviceNameMemory.expiresAt) {
    return macDeviceNameMemory.value;
  }
  return void 0;
}
function deviceNameRefreshPending(now) {
  const stored = loadDeviceNameCache(now);
  const retryAt = stored.retryAt ?? (macDeviceNameMemory?.kind === "retry" ? macDeviceNameMemory.retryAt : void 0);
  return retryAt !== void 0 && now < retryAt || Boolean(macDeviceNameRefresh) || deviceNameLeaseActive(macDeviceNameDeps.homeDirectory, now);
}
function startMacDeviceNameRefresh(owner, epoch) {
  if (macDeviceNameRefresh) return;
  if (macDeviceNameDeps.command !== defaultMacDeviceNameCommand) {
    const generation = macDeviceNameGeneration;
    const deps = macDeviceNameDeps;
    macDeviceNameRefresh = refreshMacDeviceName(generation, deps, owner, epoch).finally(() => {
      if (generation === macDeviceNameGeneration) macDeviceNameRefresh = void 0;
    });
    return;
  }
  try {
    macDeviceNameDeps.schedule(owner, epoch);
  } catch {
  }
}
async function refreshMacDeviceName(generation, deps, owner, epoch) {
  try {
    if (!MAC_DEVICE_NAME_LOCK_OWNER.test(owner) || !validDeviceNameEpoch(epoch)) return;
    cleanupOlderDeviceNameGenerations(deps.homeDirectory, epoch);
    if (!deviceNameLeaseHeldBy(deps.homeDirectory, owner, epoch) || deviceNameEpoch(deps.now()) !== epoch) return;
    let usable;
    try {
      const output = await deps.command({
        file: MAC_DEVICE_NAME_FILE,
        args: MAC_DEVICE_NAME_ARGS,
        timeoutMs: MAC_DEVICE_NAME_TIMEOUT_MS,
        maxBuffer: MAC_DEVICE_NAME_MAX_OUTPUT_BYTES
      });
      usable = typeof output === "string" ? normalizeMacDeviceName(output, MAC_DEVICE_NAME_MAX_OUTPUT_BYTES) : void 0;
    } catch {
      usable = void 0;
    }
    if (generation !== macDeviceNameGeneration) return;
    commitDeviceNameRefresh(deps, owner, epoch, usable);
  } catch {
  }
}
function commitDeviceNameRefresh(deps, owner, epoch, usable) {
  const finished = deps.now();
  if (deviceNameEpoch(finished) !== epoch) return;
  if (!deviceNameLeaseHeldBy(deps.homeDirectory, owner, epoch)) return;
  if (newerDeviceNameIsPublished(deps.homeDirectory, epoch, finished)) return;
  if (!usable) {
    if (freshCachedDeviceNameRecord(deps.homeDirectory, finished)) return;
    if (deviceNameEpoch(deps.now()) !== epoch) return;
    if (!deviceNameLeaseHeldBy(deps.homeDirectory, owner, epoch)) return;
    const retryAt = deps.now() + MAC_DEVICE_NAME_FAILURE_RETRY_MS;
    macDeviceNameMemory = { kind: "retry", retryAt };
    publishDeviceNameRecord(deps.homeDirectory, epoch, { v: 1, retryAt });
    return;
  }
  if (deviceNameEpoch(deps.now()) !== epoch || !deviceNameLeaseHeldBy(deps.homeDirectory, owner, epoch)) return;
  const expiresAt = deps.now() + MAC_DEVICE_NAME_CACHE_TTL_MS;
  macDeviceNameMemory = { kind: "name", value: usable, expiresAt };
  publishDeviceNameRecord(deps.homeDirectory, epoch, { v: 1, name: usable, expiresAt });
}
function freshCachedDeviceNameRecord(homeDirectory, now) {
  return deviceNameCacheCandidates(homeDirectory, now).some((record2) => freshCachedDeviceName(record2, now) !== void 0);
}
function refreshLeaseArgument(argv) {
  const index = argv.indexOf(MAC_DEVICE_NAME_REFRESH_ARG);
  const owner = index >= 0 ? argv[index + 1] : void 0;
  const epochText = index >= 0 ? argv[index + 2] : void 0;
  if (!owner || !MAC_DEVICE_NAME_LOCK_OWNER.test(owner) || !epochText || !/^[0-9]{1,15}$/.test(epochText)) {
    return void 0;
  }
  const epoch = Number(epochText);
  return validDeviceNameEpoch(epoch) ? { owner, epoch } : void 0;
}
function withProvenance(metadata, endpointId2, governance) {
  const existingSilmaril = metadata.silmaril && typeof metadata.silmaril === "object" && !Array.isArray(metadata.silmaril) ? metadata.silmaril : {};
  const deviceName = readMacDeviceName();
  return {
    ...metadata,
    silmaril: {
      ...existingSilmaril,
      provenance: {
        schema_version: 1,
        ...endpointId2 ? { endpoint_id: endpointId2 } : {},
        harness: "cursor",
        ...deviceName ? { device_name: deviceName } : {}
      },
      ...governance ? { governance } : {}
    }
  };
}
function governanceContext(target) {
  if (target.hookEventName === "preToolUse" || target.hookEventName === "postToolUse" || target.hookEventName === "postToolUseFailure" || target.hookEventName === "beforeReadFile") {
    const toolName = target.toolName ?? "unknown";
    const mcp = parseMcpToolName(toolName, target.mcpServerName);
    return {
      agent: "cursor",
      resource: mcp ? { kind: "mcp_tool", id: mcp.toolId, parent_id: mcp.serverId } : { kind: "tool", id: toolName }
    };
  }
  return {
    agent: "cursor",
    resource: { kind: "agent", id: "cursor" }
  };
}
function sdkGovernanceContext(context) {
  const { resource } = context;
  return {
    agent: context.agent,
    resource: resource.kind === "mcp_tool" ? { kind: "mcp_tool", id: resource.id, parentId: resource.parent_id } : { kind: resource.kind, id: resource.id }
  };
}
function hasMcpReplacementCapability(toolName, explicitServer) {
  return parseMcpToolName(toolName, explicitServer) !== void 0;
}
function parseMcpToolName(toolName, explicitServer) {
  if (explicitServer) {
    return { serverId: explicitServer, toolId: toolName };
  }
  const canonical = /^mcp__(.+?)__(.+)$/.exec(toolName);
  if (canonical?.[1] && canonical[2]) {
    return { serverId: canonical[1], toolId: canonical[2] };
  }
  return void 0;
}
function buildMetadata(input, extra) {
  return omitUndefined3({
    silmaril: { integration: PLUGIN_NAME, version: PLUGIN_VERSION },
    cursorHookEvent: readString(input.hook_event_name),
    conversationId: readString(input.conversation_id),
    generationId: readString(input.generation_id),
    toolUseId: readString(input.tool_use_id) ?? readString(input.tool_call_id),
    toolName: readString(input.tool_name),
    mcpServerName: readString(input.mcp_server_name),
    cursorVersion: readString(input.cursor_version),
    workspaceCount: Array.isArray(input.workspace_roots) ? input.workspace_roots.length : void 0,
    ...extra
  });
}
function logicalRequestId(input, suffix) {
  const runtimeMarker = readString(input.prompt)?.match(
    /\bsilmaril-runtime-check:[0-9a-f-]{36}\b/iu
  )?.[0];
  if (runtimeMarker) return runtimeMarker;
  return `cursor-${sha2563([
    readString(input.conversation_id) ?? "",
    readString(input.generation_id) ?? "",
    readString(input.hook_event_name) ?? "",
    readString(input.tool_use_id) ?? readString(input.tool_call_id) ?? "",
    suffix
  ].join("\0"))}`;
}
function effectiveMode(result, requestedMode) {
  const returned = result.mode;
  if (requestedMode) return requestedMode;
  return returned === "shadow" || returned === "warn" || returned === "block" ? returned : "shadow";
}
function isBlockCandidate(result) {
  return result.action !== "allow";
}
function stableStringify(value) {
  if (value === void 0 || value === null) return "";
  if (typeof value === "string") return value;
  const seen = /* @__PURE__ */ new WeakSet();
  try {
    return JSON.stringify(value, (_key, current) => {
      if (!current || typeof current !== "object") return current;
      if (seen.has(current)) return "[Circular]";
      seen.add(current);
      if (Array.isArray(current)) return current;
      return Object.fromEntries(Object.entries(current).sort(([left], [right]) => left.localeCompare(right)));
    }) ?? "";
  } catch {
    return "";
  }
}
function readTextOrSerialized(value) {
  return typeof value === "string" ? value : stableStringify(value);
}
function parseBoolean2(value) {
  if (typeof value !== "string") return void 0;
  if (/^(?:1|true|yes|on)$/iu.test(value.trim())) return true;
  if (/^(?:0|false|no|off)$/iu.test(value.trim())) return false;
  return void 0;
}
function readRecord(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : void 0;
}
function readString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : void 0;
}
function omitUndefined3(value) {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== void 0));
}
function sha2563(value) {
  return createHash3("sha256").update(value).digest("hex");
}
function safeErrorFields(error) {
  return error instanceof Error ? { errorName: error.name, errorCode: readString(error.code) } : {};
}
function debugClassification(enabled, target, result, blocked, extra = {}) {
  debugLog(enabled, "classification_result", {
    hookEventName: target.hookEventName,
    hook: target.firewallHook,
    toolName: target.toolName,
    action: result.action,
    blocked,
    ...extra
  });
}
function debugLog(enabled, event, fields = {}) {
  if (!enabled) return;
  process.stderr.write(`[silmaril] ${JSON.stringify(omitUndefined3({ event, ...fields }))}
`);
}
async function readStdin() {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buffer.byteLength;
    if (total > MAX_STDIN_BYTES) throw new Error("Cursor hook input exceeds size limit");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}
async function main() {
  try {
    const encoded = await readStdin();
    if (!encoded.trim()) return;
    const output = await runCursorHook(JSON.parse(encoded));
    if (output) process.stdout.write(`${JSON.stringify(output)}
`);
  } catch (error) {
    debugLog(parseBoolean2(process.env.SILMARIL_DEBUG) ?? false, "hook_error", safeErrorFields(error));
  }
}
function isMainModule() {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}
if (isMainModule()) {
  if (process.argv.includes(MAC_DEVICE_NAME_REFRESH_ARG)) {
    const lease = refreshLeaseArgument(process.argv);
    if (lease) await refreshMacDeviceName(macDeviceNameGeneration, macDeviceNameDeps, lease.owner, lease.epoch);
  } else {
    await main();
  }
}
export {
  PLUGIN_NAME,
  PLUGIN_VERSION,
  buildCursorTargets,
  buildLocalProtectionEvent,
  configurationPath,
  consumeOutputDecision,
  effectiveMode,
  flushMacDeviceNameRefreshForTests,
  governanceContext,
  refreshMacDeviceNameForTests,
  resolveLocalEventDirectory,
  resolveRuntimeConfig,
  runCursorHook,
  runMacDeviceNameRefreshForTests,
  setMacDeviceNameLookupForTests,
  withProvenance,
  writeLocalProtectionEvent,
  writeOutputDecision
};
