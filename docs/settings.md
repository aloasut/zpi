# Configuration Reference (`settings.json`)

Zpi loads user preferences from `~/.zpi/agent/settings.json` (or `$PI_CODING_AGENT_DIR/settings.json` when `PI_CODING_AGENT_DIR` is set).

- **Format**: Bounded JSONC subset (supports `//` line comments and trailing commas; block comments are unsupported), max size **4 MiB**.
- **Fail-closed validation**: Invalid JSON, wrong field types, or out-of-range values fail startup with `InvalidSettings` rather than silently falling back.
- **CLI precedence**: Explicit CLI flags always override values from `settings.json`.
- **Project-local settings**: `<project>/.zpi/agent/settings.json` is never trusted automatically. Only `loadProjectContext: true` is read from it, and only when `--trust-project` is passed (or saved interactively via `/context trust --save`).

---

## Quick Example

```jsonc
{
  // Model & reasoning defaults
  "defaultProvider": "anthropic",
  "defaultModel": "claude-sonnet-4-5",
  "defaultThinkingLevel": "medium",
  "modelThinkingLevels": {
    "openai/gpt-5": "high"
  },

  // Sandbox & subagents
  // By default, compatibility mode enables workspace-write + /tmp writes when supported.
  // Uncomment to disable the default sandbox or add extra readable/writable directories:
  // "sandboxMode": "off",
  "sandboxExtraReadPaths": ["~/docs-reference"],
  "sandboxExtraWritePaths": ["~/shared-cache"],
  "subagentIsolation": "auto",

  // Tiered model routing & provider fallbacks
  "routing": {
    "compaction": "deepseek/deepseek-flash",
    "subagent": "anthropic/claude-haiku-4-5",
    "subagentReadOnly": "ollama/qwen3-coder:low",
    "fallbacks": ["openrouter/anthropic/claude-sonnet-4-5"]
  },

  // Plugins & extra skill directories
  "plugins": [
    "~/.zpi/agent/plugins/lsp",
    "~/.zpi/agent/plugins/memory"
  ],
  "skillPaths": [
    "~/shared-skills"
  ],

  // Context management
  "contextMode": {
    "mode": "auto",
    "thresholdBytes": 16384
  },
  "compaction": {
    "enabled": true,
    "reserveTokens": 16384,
    "keepRecentTokens": 20000
  },
  "observationMasking": {
    "enabled": true,
    "keepRecentToolResults": 6,
    "keepRecentImages": 3
  },

  // Terminal UI
  "theme": "amber",
  "hideThinkingBlock": false,
  "quietStartup": false
}
```

---

## Reference

### Models & Thinking

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `defaultProvider` | `string` | `null` | Default provider ID (e.g. `"anthropic"`, `"openai"`, `"gemini"`, or a custom provider from `models.json`). Overridden by `--provider` or `--model PROVIDER/ID`. |
| `defaultModel` | `string` | `null` | Default model ID. Overridden by `--model`. |
| `defaultThinkingLevel` | `string` | `null` | Default reasoning level: `"off"`, `"minimal"`, `"low"`, `"medium"`, `"high"`, `"xhigh"`, `"max"`. Overridden by `--thinking` or `:<level>` model suffix. |
| `modelThinkingLevels` | `Record<string, string>` | `{}` | Per-model thinking level overrides keyed by `"<provider>/<modelId>"`. Takes precedence over `defaultThinkingLevel`. |

### Custom Models & Routing (`models.json`)

Custom provider entries in `~/.zpi/agent/models.json` accept the following optional fields at provider, `models[]`, and `modelOverrides` level. Later layers override earlier ones (provider → model → override); object-valued `extra_body` (max nesting depth 32) and `reasoningEffortAliases` merge recursively, while arrays and scalars replace.

**`ZPI_MODELS_JSON` (environment provider injection).** Set `ZPI_MODELS_JSON` to a JSON string with the same `{"providers": {...}}` schema as `models.json` (max **4 MiB**; `apiKey` and header values may use `$NAME` / `${NAME}` environment interpolation, so secrets need not be written to disk). When a models file is also present (`--models-file` > `ZPI_MODELS_FILE` > `PI_CODING_AGENT_DIR/models.json` > `~/.zpi/agent/models.json`), providers from either source coexist by name: a same-name provider in `ZPI_MODELS_JSON` **replaces** the file provider as a whole (its `api`, `baseUrl`, `apiKey`, `headers`, `models`, and `modelOverrides` all come from the env entry; nothing is merged by field or model id), and differently named providers are kept unchanged. `ZPI_MODELS_JSON` alone (no models file) works normally. Provider names and model ids in both `models.json` and `ZPI_MODELS_JSON` are validated against control, newline, C1, and Unicode format (`Cf`) characters — including LRM/RLM/ALM, BiDi overrides/isolates, and other invisible format controls — and are rejected with `InvalidModelsConfig` or `InvalidModelsEnvJson` on failure, including in `zpi auth status`, `zpi models list`, and `zpi models sync`, without echoing the value. Zpi never writes `ZPI_MODELS_JSON` back to disk. Invalid JSON, a wrong top-level/provider/`models` shape, or a value over 4 MiB fails startup with `InvalidModelsEnvJson` or `ModelsEnvJsonTooLarge`; diagnostics name the variable and never print its value or resolved credentials. `zpi auth status`, `zpi models sync`, `zpi models list`, `zpi doctor`, and ACP `session/new` model choices all use the same resolved providers. Provider and model `baseUrl` values (and built-in `*_BASE_URL` overrides) must be `http(s)` URLs without query (`?`) or fragment (`#`) suffixes (`InvalidBaseUrl` otherwise); scheme and host are normalized to lowercase, default ports are dropped, and trailing path slashes are trimmed before endpoint matching and request URL construction, so equivalent spellings compare equal while fragments or queries can never alter the request path. Provider credentials and headers are bound to the endpoint they were configured with: built-in env keys (`OPENAI_API_KEY`, etc.) to the built-in or companion `*_BASE_URL` endpoint, provider/model `apiKey` and `headers` to the provider/model `baseUrl` (or the built-in endpoint when omitted), and `auth.json` tokens to their stored `endpoint` (OAuth logins record it) or, for legacy credentials saved without an endpoint, to the built-in endpoint for built-in providers or to the same models file provider's declared `baseUrl` for custom providers (never an env `*_BASE_URL`/`--endpoint` override or a `ZPI_MODELS_JSON` replacement; once confirmed on a matching request the endpoint is persisted to `auth.json`, and an override to a different endpoint strips the key instead of rebinding it). A stored endpoint only selects the effective endpoint when no models config, env base URL, or `--endpoint` is supplied. `--endpoint` accepts either a base URL or a complete API endpoint (for example `https://api.openai.com/v1/chat/completions`): both sides are completed to the API's actual request path (Chat Completions, Responses, Anthropic `/v1/messages`, Gemini `models/<model>:streamGenerateContent?alt=sse`) before comparison, so a matching full endpoint keeps the bound credential while a different host, port, path, query, or API endpoint still strips it. A CLI `--endpoint` overrides the effective endpoint; `--api-key` is the same-source credential for it, while any other credential or header whose bound endpoint does not match the final normalized endpoint is stripped (never sent cross-endpoint), and the same resolution and binding rules drive `zpi models sync` `/models` fetches. Redirects on `models sync` fetches that carry credentials are only followed within the same origin (`CrossOriginRedirectBlocked` otherwise).

| Key | Type | Description |
| --- | --- | --- |
| `temperature` | `number` | Sampling temperature from `0` to `2`. Sent for OpenAI Chat Completions providers. |
| `topP` | `number` | Nucleus sampling `top_p` from `0` to `1`. Sent for OpenAI Chat Completions providers. |
| `defaultThinkingLevel` | `string` | Default reasoning level (`off`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`) when neither CLI/session nor `settings.json` selects one. |
| `reasoningEffortAliases` | `Record<string, string \| null>` | Maps Zpi thinking levels to wire `reasoning_effort` values for OpenAI Chat Completions. A `null` value clears an inherited alias; without an `off` alias, `off` omits `reasoning_effort`. |
| `extra_body` | `object` | Additional OpenAI Chat Completions request fields merged after Zpi-managed fields (max nesting depth 32). Managed keys (`model`, `messages`, `stream`, `stream_options`, `store`, `max_tokens`, `max_completion_tokens`, `temperature`, `top_p`, `reasoning_effort`, `tools`, `tool_choice`, `functions`, `function_call`) are ignored case-insensitively if present. |

Example with OpenRouter upstream pinning and reasoning-effort aliases:

```jsonc
{
  "providers": {
    "or-deepseek": {
      "api": "openai-completions",
      "baseUrl": "https://openrouter.ai/api/v1",
      "apiKey": "$OPENROUTER_API_KEY",
      "temperature": 0.2,
      "topP": 1,
      "defaultThinkingLevel": "max",
      "reasoningEffortAliases": {
        "off": "none", "minimal": "low", "low": "low", "medium": "high",
        "high": "high", "xhigh": "max", "max": "max"
      },
      "extra_body": { "provider": { "only": ["deepseek"], "allow_fallbacks": false } },
      "models": [{ "id": "deepseek/deepseek-chat" }]
    }
  }
}
```

### Tools, Plugins & Hooks

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `defaultTools` | `string[]` | `null` | Tool selection patterns/deltas applied before CLI `--tools` / `--exclude-tools` (e.g. `["-subagent"]` or `["read", "grep", "find"]`). |
| `shell` | `string` | `"auto"` | Windows agent shell selection. `"auto"` prefers PowerShell 7 and then Git Bash. `"pwsh"` and `"git-bash"` require that shell. Overridden by `--shell`. Windows PowerShell 5.1 and CMD are excluded as agent shells. |
| `plugins` | `string[]` | `[]` | Up to 8 local plugin manifest/directory paths (`~/` and paths relative to `settings.json` are supported). Managed by `zpi plugin install\|add\|remove`; skipped per run with `--no-plugins`. |
| `skillPaths` | `string[]` | `[]` | Up to 32 additional `SKILL.md` directories or files (`~/` and paths relative to `settings.json` are supported), loaded alongside `~/.agents/skills`, `~/.zpi/agent/skills`, `~/.claude/skills`, `~/.codex/skills`, and `~/.opencode/skills`. Skipped with `--no-skills`. |
| `hooks` | `object` | `{}` | Local shell lifecycle hooks with optional arrays `preToolUse`, `postToolUse`, and `stop` (max 16 rules per event). Each rule accepts `{ "command": "...", "matcher": "*", "timeoutMs": 10000, "validate": false }` (`timeoutMs`: `100`–`60000`). `hooks.maxStopRetries` (`0`–`3`, default `1`) bounds opt-in `stop` validation retries. |

### Tiered Model Routing & Fallbacks (`routing`)

Never read from untrusted project `.zpi/agent/settings.json`. Each model spec uses `"<provider>/<modelId>"` (with optional `:<thinking>` suffix):

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `routing.compaction` | `string \| null` | `null` | Model used for `/compact`, automatic context compaction, and `/tree --summary` (falls back gracefully to the primary model on error). |
| `routing.subagent` | `string \| null` | `null` | Default model for `subagent` tasks when a task does not specify `model`. |
| `routing.subagentReadOnly` | `string \| null` | `null` | Optional lighter/cheaper model tier specifically for `readOnly: true` subagent tasks (takes precedence over `routing.subagent`; overridden by explicit `task.model`). |
| `routing.fallbacks` | `string[]` | `[]` | Up to 8 ordered fallback model specs tried automatically when the primary model exhausts retries on transient rate-limit / 5xx / network errors before emitting any output. |

### Security, Sandbox & Agent Limits

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `securityMode` | `string` | `"compatibility"` | Policy mode: `"compatibility"` or `"secure"`. Overridden by `--security`. |
| `securityPolicy` | `string` | `null` | Path to persistent capability policy JSON used in `secure` mode (`~/` or relative to `settings.json`). Ignored by `--unattended --security secure`, which requires an explicit `--security-policy`; not used by compatibility or `--full-access` unattended. |
| `auditLog` | `string` | `null` | Path to redacted JSONL audit log (`~/` or relative to `settings.json`). Required in `secure` mode; optional (recommended) for `--unattended --security compatibility` and `--unattended --full-access`. Overridden by `--audit-log`. |
| `sandboxMode` | `string` | `null` (implicit `workspace-write`) | OS confinement mode: `"off"`, `"read-only"`, or `"workspace-write"`. When omitted in `compatibility` mode, Zpi enables `workspace-write` + `/tmp` writes whenever Seatbelt/Landlock/`bwrap` is available and falls back gracefully if unavailable. Setting an explicit value fails closed if no backend is available. Switch live in the TUI with `/sandbox off\|on\|mode <mode> [--save]`, or override with `--sandbox`. |
| `sandboxNetwork` | `string` | `null` | Child process network policy under sandbox: `"on"` or `"off"`. Defaults to `"on"` in implicit `compatibility` mode and `"off"` in `secure` mode or when `sandboxMode` / `--sandbox` is set explicitly. Overridden by `--sandbox-network`. |
| `sandboxRequired` | `boolean` | `false` | When `true`, fail closed (`SandboxUnavailable` / `SandboxRequired`) if no OS sandbox backend is available or if `--sandbox off` is passed, while keeping `compatibility` ergonomics (reads, `/tmp`, network, inherited env). Overridden by `--require-sandbox`. |
| `sandboxExtraReadPaths` | `string[]` | `[]` | Up to 32 additional readable directories under confinement (`~/` and paths relative to `settings.json` are supported). Can also be granted interactively on demand or via `/sandbox allow read <path> --save`. |
| `sandboxExtraWritePaths` | `string[]` | `[]` | Up to 32 additional writable (and readable) directories under `workspace-write` confinement (`~/` and paths relative to `settings.json` are supported). Can also be granted interactively on demand or via `/sandbox allow write <path> --save`. |
| `subagentIsolation` | `string` | `null` (`"auto"`) | Subagent workspace isolation: `"auto"` (isolates parallel batches in git worktrees), `"shared"`, or `"worktree"`. Overridden by `--subagent-isolation`. |
| `maxTurns` | `integer \| null` | `null` (unlimited) | Maximum agent turns per prompt (`1`–`10000`, or `null` for unlimited). Overridden by `--max-turns`. |
| `sessionDir` | `string` | `~/.zpi/agent/sessions` | Directory for persisted JSONL sessions. Overridden by `PI_CODING_AGENT_SESSION_DIR` or `--session-dir`. |
| `loadProjectContext` | `boolean` | `false` | Opt in to loading `AGENTS.md` / `CLAUDE.md` as inert data. Overridden by `--enable-project-context` / `--no-context-files`. |

### Context Compaction, Observation Masking & Retries

#### `compaction`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `compaction.enabled` | `boolean` | `true` | Enable automatic context compaction before hitting context limits. |
| `compaction.reserveTokens` | `integer` | `16384` | Token headroom reserved for model output and tool schemas. |
| `compaction.keepRecentTokens` | `integer` | `20000` | Approximate recent token budget preserved verbatim when compacting. |
| `compaction.modelOverrides` | `Record<string, { reserveTokens?, keepRecentTokens? }>` | `{}` | Per-model overrides keyed by `"<provider>/<modelId>"`. |

#### `contextMode`

Controls Zpi's off-context indexing for large tool outputs (see [docs/context-mode.md](context-mode.md)). Accepts a shorthand string (`"auto"`, `"on"`, `"off"`), boolean (`true` → `"on"`, `false` → `"off"`), or an object:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `contextMode.mode` | `string` | `"auto"` | `"auto"` indexes bulky outputs above `thresholdBytes`; `"on"` indexes aggressively above `onThresholdBytes`; `"off"` disables indexing. Switch live with `/context mode <auto\|on\|off>`. |
| `contextMode.thresholdBytes` | `integer` | `16384` | Minimum tool output size (bytes) indexed in `"auto"` mode (`1024`–`4194304`). |
| `contextMode.onThresholdBytes` | `integer` | `4096` | Minimum tool output size (bytes) indexed in `"on"` mode (`1024`–`4194304`). |
| `contextMode.previewHeadBytes` | `integer` | `1200` | UTF-8-safe leading bytes retained in the compact digest (`0`–`32768`). |
| `contextMode.previewTailBytes` | `integer` | `600` | UTF-8-safe trailing bytes retained in the compact digest (`0`–`32768`). |
| `contextMode.maxEntries` | `integer` | `128` | Maximum stored `ctx_N` entries per session before FIFO eviction (`1`–`1024`). |

#### `observationMasking`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `observationMasking.enabled` | `boolean` | `true` | Fold bulky older `tool_result` outputs and prune older multimodal images in outbound provider requests while keeping persisted transcripts intact. |
| `observationMasking.keepRecentToolResults` | `integer` | `6` | Number of most recent tool results kept unmasked (`0`–`256`). |
| `observationMasking.keepRecentImages` | `integer` | `3` | Number of most recent multimodal image attachments kept intact across `user` and `tool_result` messages (`0`–`64`); older images are replaced with compact text placeholders to protect context and prompt cache. |
| `observationMasking.minTotalToolBytes` | `integer` | `24576` | Minimum total tool result bytes before masking activates (`0`–`67108864`). |
| `observationMasking.minEntryBytes` | `integer` | `1536` | Minimum individual tool result size eligible for masking (`0`–`4194304`). |

#### `retry`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `retry.enabled` | `boolean` | `true` | Retry transient HTTP/provider errors (429, 5xx, network resets). |
| `retry.maxRetries` | `integer` | `3` | Maximum retry attempts (`0`–`20`). |
| `retry.baseDelayMs` | `integer` | `1000` | Initial exponential backoff delay in milliseconds. |
| `retry.maxAgentDelayMs` | `integer` | `60000` | Upper bound for backoff / `Retry-After` waits in milliseconds. |

### Terminal UI

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `theme` | `string` | `"amber"` | Color palette preset for the TUI: `"amber"` (Obsidian × Zig Amber), `"default"` (Classic Dark), `"nord"`, or `"catppuccin"`. Switch live in the TUI with `/theme <preset> [--save]`. |
| `hideThinkingBlock` | `boolean` | `false` | Completely hide model reasoning blocks in the TUI. |
| `collapseThinking` | `boolean` | `null` | Initial collapsed state for reasoning blocks when visible. |
| `collapseToolOutput` | `boolean` | `true` | Collapse long tool outputs by default (`Ctrl+O` toggles). |
| `toolOutputsExpanded` | `boolean` | `false` | Start interactive sessions with tool details expanded. |
| `quietStartup` | `boolean \| "header"` | `false` | Suppress the startup banner/resource summary (`true`), or show the standard header (`false` / `"header"`). |
| `transcriptMaxLines` | `integer` | `32768` | Maximum retained lines in the fullscreen TUI scrollback (`1024`–`262144`). |
| `imagePasteMaxBytes` | `integer` | `2097152` | Maximum clipboard image paste size in bytes (`1`–`2097152`). |

---

## Default Sandbox vs Strict Sandbox

| Setting | Default (`compatibility`, implicit `workspace-write`) | Strict (`--security secure` or explicit `sandboxMode` / `--sandbox`) |
| --- | --- | --- |
| Workspace writes | Allowed | Allowed (`workspace-write`) / Denied (`read-only`) |
| `/tmp` & safe `$TMPDIR` writes | **Allowed** (Seatbelt, Landlock, `bwrap`, and file tools) | **Denied** (host `/tmp` protected; child `TMPDIR` isolated to workspace) |
| `$HOME` & system writes | **Denied** (`~/.ssh`, `~/.aws`, other repos protected) | **Denied** |
| `sandboxExtraReadPaths` | Allowed | Denied |
| `sandboxExtraWritePaths` | Allowed | Allowed (`workspace-write`) |
| Network | On (unless `sandboxNetwork: "off"`) | Off (unless `sandboxNetwork: "on"`) |
| Environment variables | Inherited | Strict allowlist (`PATH`, `TERM`, etc.; secrets stripped) |
| Missing OS backend | Graceful fallback to `off` with visible TUI/stderr/doctor warning (or fail closed with `--require-sandbox` / `sandboxRequired: true`) | Fails closed (`SandboxUnavailable`) |

For deeper security and capability policy details, see [docs/security.md](security.md) and [docs/spec/security-capabilities.md](spec/security-capabilities.md).
