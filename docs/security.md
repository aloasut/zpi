# Security and credentials

The opt-in capability and audit contract is defined in [security-capabilities.md](spec/security-capabilities.md). It adds a policy layer without changing the default compatibility behavior.

## Default OS confinement & secure mode

Default `compatibility` mode automatically enables OS write confinement (`workspace-write` + `/tmp` & safe `$TMPDIR`, network on, environment inherited) whenever a supported backend is available (macOS Seatbelt, Linux Landlock, or Linux `bwrap`), while keeping `$HOME` (`~/.ssh`, `~/.aws`, other repos) and system directories write-protected. If no OS backend is available on an older host, compatibility mode falls back to unconfined execution and displays a visible warning in the TUI startup banner, stderr, and `zpi doctor`.

To **require** OS sandboxing and fail closed without enabling the full `secure` policy layer, pass `--require-sandbox` or set `"sandboxRequired": true` in `~/.zpi/agent/settings.json`. To opt out of default sandboxing, pass `--sandbox off` or set `"sandboxMode": "off"`.

The Windows x64 preview has no OS sandbox backend. Compatibility mode warns and runs with the launching account's permissions. Required or explicit enabled sandbox configurations fail closed. Windows Job Objects provide child process cleanup without restricting filesystem or network access. Owner-only DACLs protect private files, and byte-range locks protect active session writers. These controls do not confine tool execution. See [Windows support limits](spec/windows-and-web.md).

Enabling `--security secure` turns on capability policy checks, requires `--audit-log`, enforces strict OS confinement (`--sandbox workspace-write`, `--sandbox-network off`, host `/tmp` blocked, `--env-isolation strict`), and enforces canonical-path checks on built-in file tools.

```sh
mkdir -p -m 700 "$HOME/.zpi/audit"
zpi --security secure \
  --audit-log "$HOME/.zpi/audit/review.jsonl" \
  --tools read \
  --allow-capability filesystem.read \
  -p "Read README.md and summarize this project"
```

Keep the audit directory private. In interactive TUI mode, `--security secure` offers one-time `[y/N]` approval prompts for missing grants (auditing both `interactive-approval` and `interactive-denial`). In headless modes (`-p`, `--mode json`, `--mode rpc`), missing grants fail closed with structured denial details and never prompt.

### Trusted Execution controls

- **Target-scoped policy rules (`--security-policy PATH`)**: private (`0600`, single-link, owner-only) version-1 JSON policies support `allow`/`deny` rules for canonical paths (`exact`, `subtree`), commands (`exact`, metacharacter-guarded `prefix`), and network URLs (`exact`, `origin`, `host`). Explicit `deny` always wins.
- **OS sandbox (`--sandbox off|read-only|workspace-write`, `--sandbox-network off|on`, `--sandbox-backend auto|seatbelt|landlock|bwrap`)**: applies a shared OS confinement boundary to `bash`, user shell, `bg_run`, `rg`/`fd`, MCP stdio servers, the TypeScript extension host, and subagent child processes, plus canonical-path symlink checks on built-in file tools (`read`, `write`, `edit`, `ls`, `find`, `grep`). Uses macOS Seatbelt, Linux Landlock + seccomp-bpf, or `bwrap` fallback on Linux; fails closed (`SandboxUnavailable`) when no backend is available.
- **Credential & environment isolation (`--env-isolation strict|inherit`, `--env-allow NAME`)**: strict mode (default with `--security secure` or active `--sandbox`) forwards only a minimal non-credential allowlist (`PATH`, `LANG`, `TERM`, etc.), isolates `HOME` and `TMPDIR` to the workspace, strips ambient provider/cloud/SSH/GPG secrets, and denies reads to host credential directories (`~/.ssh`, `~/.aws`, `~/.zpi`, `~/.pi`, `~/.gnupg`, etc.).
- **Worktree-isolated parallel subagents (`--subagent-isolation shared|worktree|auto`)**: runs concurrent subagents in detached git worktrees with read-only parent `.git` metadata so parallel edits never race on the parent working tree or tamper with repository hooks, returning bounded `changedFiles` and unified `diff` summaries before cleanup.
- **Unattended fail-stop execution (`--unattended`)**: requires a headless mode (`-p`, `--mode json`, `--mode rpc`, `--mode acp`); the interactive TUI rejects it. It never waits for interactive input, ACP `session/request_permission`, or plan approval. The first unresolved approval/denial or workspace-boundary violation halts the turn immediately after syncing any audit record (`-p` exits non-zero; RPC/ACP fail the turn and stay ready for the next request: policy denials and auto-denied escalations report `CapabilityDenied`, while workspace/sandbox boundary violations report their original error name such as `PathOutsideWorkspace` or `SandboxWriteDenied`). Batches run serially in unattended mode so later tools do not start after the first denial; shell-hook (`preToolUse`, `postToolUse`, `stop` validate/non-validate) denials, deferred session MCP authorization denials, and subagent `unsandboxed: true` escalation attempts share the same fail-stop and audit path. Unattended background subagent requests run synchronously so a child denial fail-stops the parent turn, and `code_exec` bridged tool-gate failures block the call in every mode (fail-stop under unattended). Pick one explicit policy combination:
  - `--unattended --security compatibility`: requires an active OS sandbox (`workspace-write` by default; fails closed with `SandboxUnavailable` if none is available) and keeps strict confinement, strict child env isolation, and defaults `--sandbox-network` to off (an explicit `--sandbox-network on` is still honored, while `--env-isolation inherit` is rejected). No policy file is required and `--audit-log` is optional (recommended). Sandboxed reads/writes run normally; sandbox-escape requests such as `bash` with `unsandboxed: true` and out-of-workspace file operations auto-deny and fail-stop. Audit records automatic decisions (`unattended-escalation-denied`; boundary failures record `operation` with `outcome: "denied"`).
  - `--unattended --security secure`: keeps the strict policy contract — requires an explicit private `--security-policy PATH`, `--audit-log PATH`, an active OS sandbox, and strict child env isolation. Policy allows execute; missing or denied grants auto-deny and fail-stop with the audited `missing-grant` / `explicit-deny` reason.
  - `--unattended --full-access`: both flags must be given explicitly; no policy file or sandbox is needed (compatibility security, sandbox off, inherited child env). Every tool runs without approval; `--audit-log` if given records the compatibility allows. Use only when the caller already trusts the workspace and credentials.
  - Plan approval (`exit_plan`) never blocks under `--unattended`: after the tool's normal policy authorization it auto-approves, returns to `default` mode, and records `unattended-plan-approved` in the audit log when configured. A policy denial of `exit_plan` fails stop before approval.
  - Windows x64 has no OS sandbox backend, so compatibility and secure unattended modes fail closed (`SandboxUnavailable`); only the explicit `--unattended --full-access` combination runs there.

```sh
# Compatibility + OS sandbox (audit recommended)
zpi --unattended --security compatibility \
  --audit-log "$HOME/.zpi/audit/unattended.jsonl" \
  -p "Run bounded workspace checks"

# Secure + explicit policy
zpi --unattended \
  --security secure \
  --security-policy "$HOME/.zpi/policy.json" \
  --audit-log "$HOME/.zpi/audit/unattended.jsonl" \
  --subagent-isolation worktree \
  -p "Run bounded workspace checks"

# Explicit all-allow automation
zpi --unattended --full-access --audit-log "$HOME/.zpi/audit/full.jsonl" \
  -p "Run the migration"
```

Grant lifetimes and persistent policy schemas are documented in [security-capabilities.md](spec/security-capabilities.md), and the threat model and confinement evidence are mapped in [security-boundaries.md](spec/security-boundaries.md).

In default `compatibility` mode, writes are confined to `--cwd` (the workspace), `/tmp` / safe `$TMPDIR`, and any configured `sandboxExtraWritePaths` whenever an OS sandbox backend is available; if a host lacks Seatbelt/Landlock/`bwrap`, Zpi warns prominently and runs with the launching account's permissions unless `--require-sandbox`, `--sandbox`, or `--security secure` is set.

## Select the resources and executables you trust

- Start with `--no-tools` when reviewing unfamiliar or imported conversation history. A restrictive selection such as `--tools read` allows file reads. `--tools` can enable tools even when `--no-tools` is present.
- The `subagent` tool is enabled by default with `--subagent-isolation auto`: parallel multi-task batches automatically run in detached git worktrees (`[worktree: N file(s), diff returned]`), while a single subagent task runs in the shared parent workspace (`[shared workspace]`) under the same OS sandbox boundary. Use `--subagent-isolation worktree` to isolate single tasks too, `--tools subagent,read` for read-only delegation, or `--tools -subagent` / `--exclude-tools subagent` to disable delegation.
- Project skill (including declarative `tools.json` skill tool manifests), prompt-template, and MCP configuration discovery require separate opt-ins (`--trust-project-skills`, `--trust-project-prompts`, `--trust-project-mcp`). User-level `~/.zpi/agent/mcp.json` can be disabled with `--no-mcp-config`. Review project files before enabling them because they can affect instructions, declared tools, or child commands. Inspect `--system-prompt`, `--append-system-prompt`, and `@file` inputs for the same reason.
- Declarative skill tools (`tools.json` beside `SKILL.md`) are never executed during discovery, forbid model-controlled executables in `argv[0]`, substitute parameters strictly into individual `argv` elements (never `/bin/sh -c`), and execute under `Capability.process_exec` (`Source.skill`), policy authorization, audit logging, and OS sandboxing.
- `--extension`, `--native-plugin`, `--mcp-stdio`, `--mcp-http`, `--mcp-sse`, and configured `mcp.json` entries authorize executable code or remote tool endpoints. Stdio MCP servers and TypeScript extensions run in child processes (`mcp.start` + `process.exec` + OS sandbox); remote HTTP/SSE MCP servers and MCP OAuth 2.1 discovery/DCR/authorization/token/refresh endpoints enforce SSRF protections (blocking loopback and private/link-local hosts, re-validating redirects and connected peers unless `--allow-loopback-web-fetch` is set for local testing) and require `mcp.start` + `network.connect` authorization in `--security secure`. Native libraries run inside Zpi and can affect its memory and stability. Explicitly selected modules and servers still load when tools are disabled. Use trusted executable paths, SDK installations, and `PATH` entries.
- Extension tools are additive only: a tool name colliding with a built-in or another registered tool is rejected at load (`ExtensionToolNameCollision`), and plan/read-only mode whitelists only ever match built-in tools, never extension tools. In `plan`/`read-only` the whitelisted built-ins run unwrapped (no extension `tool_call`/`tool_result` round-trip or argument/content rewrite), extension input hooks and shell hooks are skipped, and `/rewind` file mutations are refused while the active sandbox mode is `read-only` (`SandboxWriteDenied`). Narrowing `default` to `plan`/`read-only` is refused while background shell jobs or async subagents are running.
- Built-in `web_search` and `web_fetch` apply SSRF protections (blocking loopback and private/link-local addresses unless `--allow-loopback-web-fetch` is set for local testing) and obey `network.connect` target-URL policy rules in `--security secure`.

## Handle provider credentials and outputs

- Prefer OAuth logins (`zpi auth login <provider>`, `zpi mcp login <name>`), scoped provider keys with environment references (`zpi auth set <provider> --api-key-env NAME`), or stdin (`zpi auth set <provider> --stdin`), which write `~/.zpi/agent/auth.json` and `~/.zpi/agent/models.json` atomically with `0600` owner-only permissions and never echo secret values. Command-valued credentials are rejected. Gemini sends API keys via the `x-goog-api-key` header (or OAuth tokens via `Authorization: Bearer`) rather than URL query parameters. Use `--api-key` only if exposing its value in process arguments and shell history is acceptable.
- Shell commands, MCP servers and the Node extension host inherit ambient environment variables. Native libraries share the host process. Use a clean environment and treat every explicitly loaded component as having access to your account's data and credentials.
- Review the configured endpoint and custom authentication headers. Use HTTPS for a remote provider. Inherited credentials (built-in env keys, `auth.json` tokens, provider runtime headers, and inherited model headers) are cleared when an endpoint override changes the base URL without credentials from that same source. Legacy `auth.json` credentials saved without an endpoint bind only to the built-in endpoint or the same models file provider's declared `baseUrl`, are never rebound to an env/CLI override or `ZPI_MODELS_JSON` replacement, and persist that confirmed endpoint on first matching use. With `--no-proxy`, Zpi connects directly to the configured endpoint. The provider clients reject URL userinfo, do not follow HTTP redirects, and discard non-success HTTP response bodies. The connectivity smoke reports a status or error identifier.
- Tool output, model responses, extension events and prompt inputs can contain sensitive data. Review JSONL output and session files before sharing them. `--no-session` keeps conversation history in memory for that run.

## Protect session files

Zpi creates new session files with owner-only permissions. Keep session directories and backups private. Offline pi import writes a new transcript and leaves the source unchanged. On resume, a torn final record can be truncated to the last newline. A previously recorded tool call with no committed result is treated as having an unknown outcome. Inspect any affected files or processes before retrying it.
