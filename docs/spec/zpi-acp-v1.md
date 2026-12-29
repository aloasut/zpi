# Zpi ACP v1 (`--mode acp`)

Zpi's `--mode acp` speaks the Agent Client Protocol v1 over stdio NDJSON. This
note covers the session modes, Plan Mode approval, and the read-only mode added
on top of the baseline ACP surface (model selection, streaming updates, session
load, permissions, and slash commands).

## Session modes

`session/new` and `session/load` return `modes.availableModes` and a
`mode`-category `configOptions` entry. Both `session/set_mode` and
`session/set_config_option` (`configId: "mode"`) accept every id below and emit
`current_mode_update`. A new or loaded session always starts in `default`.

| Mode id | Name | Tools | Notes |
| --- | --- | --- | --- |
| `default` | Default | All selected tools | Subject to `--security` and OS sandbox policy |
| `plan` | Plan | `read`, `grep`, `find`, `ls`, `get_content`, `web_fetch`, `todo`, `ask_user`, `exit_plan` (with plan approval) | Planning only; `exit_plan` presents the plan for approval |
| `read-only` | Read-only | `read`, `grep`, `find`, `ls`, `web_fetch`, `web_search`, `get_content`, `context_search`, `context_read` (when enabled) | No writes, shell, `todo`, `ask_user`, `exit_plan`, subagents, code mode, MCP, or skill tools |

Entering `read-only` also narrows the OS sandbox to `read-only` when a sandbox
backend is available, restoring the previous sandbox mode (and full-access
state) when leaving the mode. Attempts to call a write or exec tool while in
`plan` or `read-only` fail closed through the tool gate. While `read-only` is
active, `/plan` does not change modes; `/plan status` and other `/plan` forms
report that the session must switch to `default` with `session/set_mode` before
using Plan Mode.

## Plan Mode approval (`ExitPlanMode`)

`exit_plan` is advertised only in `plan` mode, and only while a plan approval
callback is registered. ACP prompts register one; interactive TUI, print, JSON,
RPC, and `--unattended` sessions have no approval callback, so their plan mode
omits `exit_plan`. Its schema is:

```json
{"type":"object","properties":{"plan":{"type":"string","minLength":1,"maxLength":65536}},"required":["plan"],"additionalProperties":false}
```

When the model calls `exit_plan`, zpi sends `session/request_permission`:

```json
{
  "jsonrpc": "2.0",
  "id": "perm-1",
  "method": "session/request_permission",
  "params": {
    "sessionId": "/path/to/session.jsonl",
    "toolCall": {
      "toolCallId": "perm-1",
      "title": "ExitPlanMode",
      "kind": "switch_mode",
      "status": "pending",
      "content": [{"type": "content", "content": {"type": "text", "text": "<plan>"}}],
      "rawInput": {"plan": "<plan>"}
    },
    "options": [
      {"optionId": "plan_approve", "name": "Approve plan", "kind": "allow_once"},
      {"optionId": "plan_reject", "name": "Reject plan", "kind": "reject_once"}
    ]
  }
}
```

The client replies with a standard JSON-RPC result:

```json
{"jsonrpc":"2.0","id":"perm-1","result":{"outcome":{"outcome":"selected","optionId":"plan_approve"}}}
```

- `plan_approve`: the tool succeeds (`Plan approved...`), the session switches
  to `default`, and zpi emits `current_mode_update` with `currentModeId:
  "default"`. A later `session/set_mode {"modeId":"default"}` is idempotent.
- `plan_reject`, cancellation, timeout, or any other option: the tool fails and
  the session stays in `plan`.
- `--security secure` capability prompts still use
  `session/request_permission` with capability titles (for example
  `filesystem_write`); clients distinguish plan approval by
  `toolCall.title == "ExitPlanMode"`.
- Non-ACP sessions without an approval callback (interactive TUI, print, JSON,
  RPC) and `--unattended` do not advertise `exit_plan` in `plan` mode, so the
  model cannot call it; the session never blocks or sends
  `session/request_permission`.

Clients that parse Plan Mode requests the Kimi/Antumi way can read the plan text
from the first `content` text block (or `rawInput.plan`, which carries the same
text) and match options whose `optionId` starts with `plan_`.
