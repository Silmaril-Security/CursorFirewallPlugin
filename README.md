# Cursor Firewall Plugin

Silmaril Firewall lifecycle protection for Cursor agents and subagents.

The plugin classifies host-visible prompts, tool calls, tool results, file reads, assistant output, reasoning blocks, and subagent activity with the bundled `@silmaril-security/sdk` 1.1.1. Shadow and Warn return no hook output. Block acts at native denial boundaries, and replaces blocked locally exposed MCP tool results, for every classify decision whose `action` is not `allow`, whether the model or a governance policy decided it. Other completed-output boundaries remain unchanged and record `block_unavailable`.

## Install

Copy the tag from the [latest published release](https://github.com/Silmaril-Security/CursorFirewallPlugin/releases/latest).
The release tag contains the built `dist/cursor-hook.js`, so
the installer writes a lean copy into Cursor's local plugin directory without
installing dependencies or rebuilding. Node.js 22 or newer is required. Cursor must allow local plugin imports. On Enterprise, local imports default to off and an administrator manages the setting. See [Cursor's local plugin instructions](https://cursor.com/docs/plugins#test-plugins-locally).

Use the bundled installer below. It copies the prebuilt hook without installing dependencies or rebuilding. The guide inside the v0.3.6 archive runs `npm ci` and `npm run install:local`, which rebuild the shipped hook, and omits the local import setting, so follow this guide for any release.

Replace `RELEASE_TAG` in the command with the tag you copied.

```sh
git clone --branch RELEASE_TAG --depth 1 https://github.com/Silmaril-Security/CursorFirewallPlugin.git
cd CursorFirewallPlugin
node scripts/install-local.mjs
```

Cursor rejects local-plugin symlinks whose targets are outside `~/.cursor/plugins/local`. The installer writes only the packaged runtime, manifests, hooks, skill, and documentation; it excludes `node_modules`, source, and tests. A filesystem lock in the local plugin directory serializes recovery and replacement across installer processes. Installers wait up to 30 seconds for the lock. The lock records the owner's PID and process start time, so a lock whose owner has exited is reclaimed even when the OS reuses that PID. When the start time cannot be read, or the lock came from an older installer that recorded only a PID, a live PID keeps the lock. On Windows the installed hook command quotes the script path for PowerShell. While holding the lock, the installer stages the new copy, moves an existing plugin to a uniquely named `.silmaril-firewall-previous-*` directory, and publishes the staged copy as a real directory with a second rename. The plugin path may be briefly absent between those renames. If an install stops in that gap, the next run restores a previous plugin before replacing it and removes abandoned copies.

Restart Cursor or run **Developer: Reload Window**. Confirm **Silmaril Firewall** appears under **Customize → Plugins** and inspect the Hooks output channel for loading errors.

This repository intentionally has no Cursor Marketplace manifest or submission. Local plugin loading is the supported distribution path.
Use the default branch instead only when intentionally testing current source.

## Configure

The macOS app writes a private configuration file at `~/.cursor/silmaril-firewall.json`:

```json
{
  "enabled": true,
  "apiUrl": "https://...",
  "apiKey": "...",
  "endpointId": "2b64e603-f82a-4aec-9524-9736472dc80a",
  "timeoutMs": 2500,
  "mode": "warn",
  "debug": false
}
```

The file must be a regular file owned by the current user with no group or world permissions. Omitting both `mode` and `blockMalicious` falls back to Shadow on current classify responses. Set `shadow`, `warn`, or `block` explicitly; explicit mode wins over legacy booleans. Symbolic links, files larger than 64 KiB, malformed JSON, invalid recognized fields, and insecure permissions are rejected without falling back to ambient credentials. `SILMARIL_CONFIG_PATH` can select a different private file.

Environment variables remain supported as a fallback when the private file is missing. When the private file exists, it is authoritative for enabled state, credentials, timeout, and mode so ambient shell variables cannot silently replace app-managed protection. `SILMARIL_DEBUG` remains an explicit diagnostic override.

```sh
export SILMARIL_API_URL="https://..."
export SILMARIL_API_KEY="..."
export SILMARIL_ENDPOINT_ID="2b64e603-f82a-4aec-9524-9736472dc80a"
export SILMARIL_TIMEOUT_MS="2500"
export SILMARIL_BLOCK_MALICIOUS="false"
export SILMARIL_DEBUG="false"
export SILMARIL_ENABLED="true"
```

`SILMARIL_TIMEOUT_MS` accepts `250` through `10000`. A value outside that range keeps the 2500 ms default. An invalid `timeoutMs` in the private file rejects the file. `SILMARIL_BLOCK_MALICIOUS=false` selects shadow; omitting both `SILMARIL_MODE` and `SILMARIL_BLOCK_MALICIOUS` falls back to shadow on current responses. Missing or insecure configuration, malformed hook input, invalid classifier responses, SDK failures, network errors, and timeouts fail open. `SILMARIL_DEBUG=true` writes metadata-only diagnostics to stderr; raw classified content is never logged.

Every classifier request carries plugin-owned `metadata.silmaril.provenance` with `schema_version` 1 and `harness` `cursor`. Governed resources use the SDK's canonical top-level `resource` field while retaining `metadata.silmaril.governance` as compatibility attribution. A canonical UUID v4 is sent as `endpoint_id` when configured; otherwise that field is omitted and classification continues. `device_name` is included only when a previously validated macOS Computer Name is available.

Set `SILMARIL_LOCAL_EVENT_DIR` only when the default private evidence spool must be overridden.

### Classification deadline

The configured timeout bounds the entire classification, including throttling retries and response reads. Classification is capped at 8 seconds to leave time for hook output before the host deadline. Deadline errors follow the existing hook error behavior.


## Coverage

| Cursor hook | Firewall label | Shadow behavior | Block-mode capability |
| --- | --- | --- | --- |
| `beforeSubmitPrompt` | `user_input` | Observe | Prevent prompt submission |
| `preToolUse` | `tool_call` | Observe | Deny tool execution |
| `beforeReadFile` | `tool_response` | Observe | Deny content before model consumption |
| `postToolUse` | `tool_response` | Observe | Replace locally exposed MCP tool output; generic and hosted HTTP MCP results cannot be replaced |
| `postToolUseFailure` | `tool_response` | Observe | Preserve the failure and record `block_unavailable` |
| `afterAgentResponse` | `llm_output` | Observe | Preserve completed response and record `block_unavailable` |
| `stop` | None | No classification | No mutation |
| `afterAgentThought` | `llm_output` | Observe | Preserve the thought and record `block_unavailable` |
| `subagentStart` | `user_input` | Observe | Deny spawn |
| `subagentStop` | `llm_output` | Observe current summary | Preserve completed output and record `block_unavailable` |

The generic `preToolUse` hook covers Shell, Read, Write, Delete, Task, and MCP tools. The separate `beforeReadFile` hook is retained because it exposes file contents before they reach the model.

Every native hook event produces at most one classification. `subagentStop` classifies only the current `summary` and ignores `agent_transcript_path`; historical state is accumulated by the Firewall sequence cache from earlier incremental hooks. Reasoning is classified only through Cursor's native `afterAgentThought` event.

Cursor Tab/inline-completion hooks are not included. Local plugin installation does not establish a supported cloud-agent distribution path, so cloud coverage is not claimed.

## Enforcement semantics

Shadow and Warn return no hook output. Malicious Warn records `warnDelivery` as `unsupported`. Current responses omit mode, so omitting local mode and the legacy boolean selects shadow. Set `SILMARIL_MODE=block` for explicit enforcement, or use the legacy block boolean. Explicit mode wins over that boolean and over the backend mode. If the backend omits mode, the plugin uses shadow. A native block requires effective mode `block` and a classify decision whose `action` is anything other than `allow`. Model and governance blocks both arrive through that field.

Post-execution hooks cannot undo tool side effects. Block replaces a malicious local/canonical MCP result with `updated_mcp_tool_output` and the same safe message in `additional_context` before model reuse. Cursor Cloud HTTP MCP `postToolUse` events expose only `{ "redacted": true }` (optionally with `isError`), so the plugin does not classify that placeholder or return replacement output; it records classification, policy decision, and native action as unavailable. Generic tool results and other unsupported completed-output boundaries remain unchanged and record `block_unavailable`.

## Local evidence

Each completed classification emits a bounded `LocalProtectionEventV1` record to:

```text
~/Library/Application Support/Silmaril/Evidence/incoming
```

The spool directory is private (`0700`), files are private (`0600`), and each event is written to a temporary file before atomic rename. Events contain fingerprints, policy/native decisions, bounded consequence metadata, and version provenance. A block records the Firewall's `confidence` and `severity` labels when the decision carries them. Events no longer carry a model score or threshold. Provenance records the result's `modelId` as `modelVersion` when present. Its `policyVersion` is the governance decision's `policyVersion`, or the fixed `cursor-plugin-policy-v1` without one. Both have control and format characters removed and are at most 128 UTF-8 bytes. They never contain prompts, reasoning, assistant output, tool arguments/results, API keys, endpoints, transcripts, workspace paths, or user email. Evidence failures never change a Cursor decision.

## Demo

The bundled `silmaril-demo` skill and launcher point to the hosted demo:

```sh
node scripts/open-playground.mjs
node scripts/open-playground.mjs --open
node scripts/open-playground.mjs --route playground --json
SILMARIL_DEMO_BASE_URL="http://localhost:3001" node scripts/open-playground.mjs
```

The JSON report checks environment variables only. The v0.4.4 launcher omits `configurationSource`. Launchers that include this field report `environment`. A managed file can configure the plugin even when the launcher reports `configured: false`. The report includes the demo URL, key presence and API origin. It never prints the key.

## Development

```sh
npm ci
npm run lint
npm test
npm run pack:dry
npm run install:local
```

`npm run install:local` rebuilds `dist/cursor-hook.js` from TypeScript before installing. The committed bundle includes the pinned `@silmaril-security/sdk@1.1.1`, which calls `/v2/classify` on the configured endpoint and falls back to `/classify` on deployments that predate it. It preserves explicit local modes, compatible legacy response modes, canonical governance resources, and governance decisions, and a release installation runs `node scripts/install-local.mjs` without installing dependencies.

## Release acceptance

The release job installs the exact tagged source candidate under a fresh home on the dedicated `silmaril-macstadium-gui` runner. It uses Cursor CLI `2026.11.19-f005e9d` in read-only Ask mode. Provision the Test Tenant endpoint and key. For Cursor, use `CUSTOMER_CURSOR_API_KEY` or the dedicated macOS login. For browser sign-in, the lab operator records the standard console account and approved Cursor email in a root-owned `/Users/Shared/silmaril-release-qa/cursor-qa-identity.json` with fields `account` and `email`. The driver checks the identity with `agent status --format json` before each acceptance run. The CLI reads its normal login while its configuration, the tested plugin and the evidence spool use per-run directories. The job asks the real agent to read a randomly named note, verifies its reply contains an unprompted value from that note, and verifies the installed plugin’s tool-call and tool-result evidence in the same session. On CLI build `2026.11.19-f005e9d`, a missing `beforeSubmitPrompt` callback is recorded as unverified prompt coverage. If the callback appears, it must pass the normal checks. Other CLI builds require prompt evidence. The note value is two random words from a checked-in plain word list joined together, because the Cursor service interrupts replies that echo random hex or digit strings. If the client disconnects after the verified tool action, the driver may resume that same conversation and ask for the original answer without tools. It allows one continuation for a successful read. Cursor prompts the model again after a failed read, so a denied-read continuation may retry the read only if every tool call in it is a retry the installed plugin denies again and no file value is returned. Cursor's own question tool, which headless mode rejects without touching the workspace, is also accepted. For a denied read, it allows a second continuation only if the first also disconnects without a terminal reply, an unapproved tool call, or disclosure of the file value. The resumed client must return a successful terminal reply with the original session ID. It runs once against loopback and once against the Test Tenant. A separate controlled read-deny case applies a deterministic governance rule to a harmless local filename, requires the installed pre-tool block decision, and checks that the client returns the rule denial without returning the file value. A missing credential or host permission leaves the release unpublished.

## Security and license

Report vulnerabilities through GitHub private vulnerability reporting. See [SECURITY.md](SECURITY.md). The plugin is licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

## References

- [Silmaril documentation](https://www.silmaril.dev/docs)
- [Cursor plugins](https://cursor.com/docs/plugins)
- [Cursor hooks](https://cursor.com/docs/hooks)
