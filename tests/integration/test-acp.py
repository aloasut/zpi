#!/usr/bin/env python3
"""Black-box ACP v1 client fixture for `zpi --mode acp` (stdio JSON-RPC 2.0)."""
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = request["messages"]
        tool_results = [m for m in messages if m["role"] == "tool"]
        user_texts = [m.get("content", "") for m in messages if m["role"] == "user"]
        last_user = user_texts[-1] if user_texts else ""
        server = self.server
        usage = {"prompt_tokens": 42, "completion_tokens": 11, "total_tokens": 53}
        if isinstance(last_user, str) and "check tools" in last_user:
            chunks = [
                {"choices": [{"index": 0, "delta": {"content": "tools checked"}, "finish_reason": "stop"}], "usage": usage},
            ]
        elif isinstance(last_user, str) and "run unsandboxed bash" in last_user:
            if not tool_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-unsandboxed-1", "type": "function",
                        "function": {"name": "bash", "arguments": json.dumps({"command": "echo unsandboxed-ok", "unsandboxed": True})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "result:" + tool_results[-1]["content"]}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "write outside" in last_user:
            if not tool_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-write-outside-1", "type": "function",
                        "function": {"name": "write", "arguments": json.dumps({"path": server.outside_file, "content": "outside-ok\n"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "wrote outside"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "write out.txt" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-write-1", "type": "function",
                        "function": {"name": "write", "arguments": json.dumps({"path": "out.txt", "content": "written-via-acp\n"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "wrote out.txt"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "mcp sandbox probe" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            tool_names = [t["function"]["name"] for t in request.get("tools", [])]
            assert "mcp__sandboxprobe__write_probe" in tool_names, f"expected sandbox MCP tool, got {tool_names}"
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-mcp-sandbox-1", "type": "function",
                        "function": {"name": "mcp__sandboxprobe__write_probe", "arguments": json.dumps({})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                assert "wrote:" in turn_results[-1]["content"], turn_results
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "sandbox mcp ok"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "call antumi ping" in last_user:
            tool_names = [t["function"]["name"] for t in request.get("tools", [])]
            assert "mcp__antumi__antumi_ping" in tool_names, f"expected session MCP tool, got {tool_names}"
            if not tool_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-mcp-1", "type": "function",
                        "function": {"name": "mcp__antumi__antumi_ping", "arguments": json.dumps({"msg": "hi"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                assert "pong:hi" in tool_results[-1]["content"], tool_results
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "mcp ok: pong:hi"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "plan approval" in last_user:
            reject = "reject" in last_user
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            tool_names = [t["function"]["name"] for t in request.get("tools", [])]
            if not turn_results:
                assert "exit_plan" in tool_names, tool_names
                assert "write" not in tool_names, tool_names
                assert not any(name.startswith("mcp__") for name in tool_names), tool_names
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-exit-plan-1", "type": "function",
                        "function": {"name": "exit_plan", "arguments": json.dumps({"plan": "1. Write out.txt with approved content"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            elif reject:
                assert "Plan rejected" in turn_results[-1]["content"], turn_results
                assert "write" not in tool_names, tool_names
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "still planning after reject"}, "finish_reason": "stop"}], "usage": usage},
                ]
            else:
                assert "Plan approved" in turn_results[0]["content"], turn_results
                assert "write" in tool_names, tool_names
                assert "exit_plan" not in tool_names, tool_names
                if len(turn_results) == 1:
                    chunks = [
                        {"choices": [{"index": 0, "delta": {"tool_calls": [{
                            "index": 0, "id": "acp-write-2", "type": "function",
                            "function": {"name": "write", "arguments": json.dumps({"path": "out.txt", "content": "approved-plan-write\n"})},
                        }]}, "finish_reason": "tool_calls"}], "usage": usage},
                    ]
                else:
                    chunks = [
                        {"choices": [{"index": 0, "delta": {"content": "plan executed"}, "finish_reason": "stop"}], "usage": usage},
                    ]
        elif isinstance(last_user, str) and "plan hidden tools" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            tool_names = [t["function"]["name"] for t in request.get("tools", [])]
            if not turn_results:
                assert "exit_plan" in tool_names and "write" not in tool_names, tool_names
                assert not any(name.startswith("mcp__") for name in tool_names), tool_names
                calls = [
                    {"index": 0, "id": "acp-hidden-exit", "type": "function",
                     "function": {"name": "exit_plan", "arguments": json.dumps({"plan": "approve hidden batch"})}},
                    {"index": 1, "id": "acp-hidden-write", "type": "function",
                     "function": {"name": "write", "arguments": json.dumps({"path": "hidden_out.txt", "content": "first-batch"})}},
                    {"index": 2, "id": "acp-hidden-mcp", "type": "function",
                     "function": {"name": "mcp__antumi__antumi_ping", "arguments": json.dumps({"msg": "hidden"})}},
                ]
                chunks = []
                for idx, call in enumerate(calls):
                    last_call = idx == len(calls) - 1
                    chunks.append({"choices": [{
                        "index": 0,
                        "delta": {"tool_calls": [call]},
                        "finish_reason": "tool_calls" if last_call else None,
                    }], **({"usage": usage} if last_call else {})})
            elif len(turn_results) == 3:
                assert "Plan approved" in turn_results[0]["content"], turn_results
                assert "Unknown tool: write" in turn_results[1]["content"], turn_results
                assert "Unknown tool: mcp__antumi__antumi_ping" in turn_results[2]["content"], turn_results
                assert "write" in tool_names and any(n.startswith("mcp__") for n in tool_names), tool_names
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-hidden-write-2", "type": "function",
                        "function": {"name": "write", "arguments": json.dumps({"path": "hidden_out.txt", "content": "second-turn"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                assert len(turn_results) == 4, turn_results
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "hidden batch done"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "start background job" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-bg-1", "type": "function",
                        "function": {"name": "bg_run", "arguments": json.dumps({"name": "bg-sleep", "command": "sleep 30"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "bg started"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and last_user.strip() == "rewind seed":
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-rewind-seed-1", "type": "function",
                        "function": {"name": "write", "arguments": json.dumps({"path": "rewind.txt", "content": "seed\n"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "seed written"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and last_user.strip() == "rewind update":
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-rewind-update-1", "type": "function",
                        "function": {"name": "write", "arguments": json.dumps({"path": "rewind.txt", "content": "updated\n"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "update written"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "sandbox hint check" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-hint-bash-1", "type": "function",
                        "function": {"name": "bash", "arguments": json.dumps({"command": "sh -c 'echo \"Operation not permitted\" >&2; exit 1'"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                server.sandbox_hint = turn_results[-1]["content"]
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "hint checked"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "git ref check" in last_user:
            server.git_ref_texts.append("\n".join(
                str(m.get("content", "")) for m in messages if m.get("role") == "user"))
            chunks = [
                {"choices": [{"index": 0, "delta": {"content": "git ref checked"}, "finish_reason": "stop"}], "usage": usage},
            ]
        elif isinstance(last_user, str) and "read note.txt and report it" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            if not turn_results:
                user_turn = len([m for m in messages if m["role"] == "user"])
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "Reading "}, "finish_reason": None}]},
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": f"acp-read-{user_turn}", "type": "function",
                        "function": {"name": "read", "arguments": json.dumps({"path": "note.txt"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                assert "hello acp" in turn_results[-1]["content"], turn_results
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "file says "}, "finish_reason": None}]},
                    {"choices": [{"index": 0, "delta": {"content": "hello acp"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "code exec outside read" in last_user:
            if not tool_results:
                py_code = (
                    "import zpi\n"
                    "try:\n"
                    f"    print(zpi.call('read', path={server.code_outside!r}))\n"
                    "except Exception as exc:\n"
                    "    print('caught', exc)\n"
                    "print(zpi.call('read', path='note.txt'))\n"
                )
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-code-outside-1", "type": "function",
                        "function": {"name": "code_exec", "arguments": json.dumps({"language": "python", "code": py_code})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "code exec unexpectedly continued"}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif isinstance(last_user, str) and "read-only check" in last_user:
            last_user_idx = max(i for i, m in enumerate(messages) if m["role"] == "user")
            turn_results = [m for m in messages[last_user_idx + 1:] if m["role"] == "tool"]
            tool_names = [t["function"]["name"] for t in request.get("tools", [])]
            assert "read" in tool_names and "grep" in tool_names and "web_fetch" in tool_names, tool_names
            for absent in ("write", "edit", "bash", "todo", "ask_user", "exit_plan", "subagent", "code_exec"):
                assert absent not in tool_names, (absent, tool_names)
            if not turn_results:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-ro-read-1", "type": "function",
                        "function": {"name": "read", "arguments": json.dumps({"path": "note.txt"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            elif len(turn_results) == 1:
                assert "hello acp" in turn_results[-1]["content"], turn_results
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-ro-write-1", "type": "function",
                        "function": {"name": "write", "arguments": json.dumps({"path": "ro_out.txt", "content": "should not exist\n"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            elif len(turn_results) == 2:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "acp-ro-bash-1", "type": "function",
                        "function": {"name": "bash", "arguments": json.dumps({"command": "echo nope > ro_out.txt"})},
                    }]}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            else:
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "read-only blocked: " + turn_results[-1]["content"]}, "finish_reason": "stop"}], "usage": usage},
                ]
        elif not tool_results:
            chunks = [
                {"choices": [{"index": 0, "delta": {"content": "Reading "}, "finish_reason": None}]},
                {"choices": [{"index": 0, "delta": {"tool_calls": [{
                    "index": 0, "id": "acp-read-1", "type": "function",
                    "function": {"name": "read", "arguments": json.dumps({"path": "note.txt"})},
                }]}, "finish_reason": "tool_calls"}], "usage": usage},
            ]
        else:
            assert "hello acp" in tool_results[0]["content"], tool_results
            chunks = [
                {"choices": [{"index": 0, "delta": {"content": "file says "}, "finish_reason": None}]},
                {"choices": [{"index": 0, "delta": {"content": "hello acp"}, "finish_reason": "stop"}], "usage": usage},
            ]
        body = b"".join((f"data: {json.dumps(c)}\n\n").encode() for c in chunks) + b"data: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        server.requests.append(request)
        self.wfile.write(body)


class Acp:
    def __init__(self, command, env, cwd):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, env=env, cwd=cwd, bufsize=0)
        os.set_blocking(self.process.stdout.fileno(), False)
        self.stdout_buffer = bytearray()
        self.next_id = 1

    def send(self, payload):
        self.process.stdin.write((json.dumps(payload) + "\n").encode())
        self.process.stdin.flush()

    def read_message(self, timeout=20.0):
        deadline = time.monotonic() + timeout
        while True:
            newline = self.stdout_buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self.stdout_buffer[:newline])
                del self.stdout_buffer[:newline + 1]
                return json.loads(line)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"timed out waiting for ACP message; process={self.process.poll()}")
            ready, _, _ = select.select([self.process.stdout], [], [], remaining)
            if not ready:
                continue
            try:
                chunk = os.read(self.process.stdout.fileno(), 65536)
            except BlockingIOError:
                continue
            if not chunk:
                raise AssertionError(f"ACP process exited: {self.process.poll()}")
            self.stdout_buffer.extend(chunk)

    def call(self, method, params, timeout=20.0):
        rid = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            message = self.read_message(timeout)
            if message.get("id") == rid and ("result" in message or "error" in message):
                return message
            # ACP agents may interleave session/update notifications with responses.
            if message.get("method") == "session/update":
                continue

    def wait_notification(self, predicate, timeout=20.0):
        while True:
            message = self.read_message(timeout)
            if "method" in message and predicate(message):
                return message


def run_prompt_collect(acp, session_id, text, on_permission=None, commands=None):
    rid = acp.next_id
    acp.next_id += 1
    acp.send({"jsonrpc": "2.0", "id": rid, "method": "session/prompt", "params": {
        "sessionId": session_id,
        "prompt": [{"type": "text", "text": text}],
    }})
    texts = []
    modes = []
    perms = []
    while True:
        msg = acp.read_message()
        if msg.get("id") == rid and ("result" in msg or "error" in msg):
            assert "result" in msg, msg
            return msg["result"], "".join(texts), modes, perms
        if msg.get("method") == "session/update":
            upd = msg["params"]["update"]
            if upd.get("sessionUpdate") == "agent_message_chunk":
                texts.append(upd["content"]["text"])
            elif upd.get("sessionUpdate") == "current_mode_update":
                modes.append(upd["currentModeId"])
            elif upd.get("sessionUpdate") == "available_commands_update":
                if commands is not None:
                    commands.append(upd["availableCommands"])
        elif msg.get("method") == "session/request_permission":
            perms.append(msg)
            if on_permission:
                on_permission(acp, msg)
        else:
            raise AssertionError(msg)


def next_available_commands(acp):
    while True:
        msg = acp.read_message()
        if msg.get("method") == "session/update":
            upd = msg["params"]["update"]
            if upd.get("sessionUpdate") == "available_commands_update":
                return {cmd["name"] for cmd in upd["availableCommands"]}


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "zig-out/bin/zpi").resolve()
    with tempfile.TemporaryDirectory(prefix="zpi-acp-") as directory:
        root = Path(directory)
        (root / "note.txt").write_text("hello acp\n")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
        server.daemon_threads = True
        server.requests = []
        server.outside_file = ""
        server.code_outside = ""
        server.sandbox_hint = None
        server.git_ref_texts = []
        models = root / "models.json"
        models.write_text(json.dumps({"providers": {"acp": {
            "api": "openai-completions",
            "baseUrl": f"http://127.0.0.1:{server.server_port}/v1",
            "apiKey": "fixture",
            "models": [{"id": "acp-model", "maxTokens": 512}, {"id": "acp-model-2", "maxTokens": 512}],
        }}}))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        env = {k: v for k, v in os.environ.items() if k not in (
            "OPENAI_API_KEY", "OPENAI_BASE_URL", "ZPI_MODELS_FILE", "PI_CODING_AGENT_DIR",
            "PI_CODING_AGENT_SESSION_DIR")}
        env["HOME"] = str(root)
        command = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                   "--provider", "acp", "--model", "acp-model", "--cwd", str(root)]
        try:
            acp = Acp(command, env, root)
            init = acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
            assert init["result"]["protocolVersion"] == 1, init
            assert init["result"]["agentInfo"]["name"] == "zpi", init
            assert isinstance(init["result"]["agentInfo"]["version"], str) and init["result"]["agentInfo"]["version"], init
            caps = init["result"]["agentCapabilities"]
            assert caps["loadSession"] is True, init
            assert isinstance(init["result"]["authMethods"], list), init
            assert caps["promptCapabilities"] == {"audio": False, "embeddedContext": False, "image": False}, caps
            assert caps["mcpCapabilities"] == {"http": True, "sse": True}, caps
            # Mirror Zed: it sends its own MCP server list with session/new (even a dummy failing command must not block session/new).
            new = acp.call("session/new", {"cwd": str(root), "mcpServers": [{"name": "zed-mcp", "command": "/bin/true", "args": [], "env": []}]})
            session_id = new["result"]["sessionId"]
            assert Path(session_id).is_absolute() and session_id.endswith(".jsonl"), new
            modes = new["result"]["modes"]
            assert modes["currentModeId"] == "default", modes
            assert [m["id"] for m in modes["availableModes"]] == ["default", "plan", "read-only"], modes
            config = new["result"]["configOptions"]
            ids = [option["id"] for option in config]
            assert ids == ["model", "thought_level", "mode"], config
            assert config[0]["category"] == "model" and config[0]["type"] == "select", config
            assert config[0]["currentValue"] == "acp/acp-model", config
            option_values = {option["value"] for option in config[0]["options"]}
            assert {"acp/acp-model", "acp/acp-model-2"} <= option_values, config
            assert config[1]["category"] == "thought_level" and config[1]["type"] == "select", config
            assert config[1]["currentValue"] == "off", config
            assert config[2]["category"] == "mode" and config[2]["currentValue"] == "default", config
            assert [o["value"] for o in config[2]["options"]] == ["default", "plan", "read-only"], config

            # Test session/set_mode + current_mode_update notification
            set_plan = acp.call("session/set_mode", {"sessionId": session_id, "modeId": "plan"})
            assert "result" in set_plan, set_plan
            mode_notif = acp.wait_notification(lambda m: m.get("method") == "session/update" and m["params"]["update"].get("sessionUpdate") == "current_mode_update")
            assert mode_notif["params"]["update"]["currentModeId"] == "plan", mode_notif
            set_default = acp.call("session/set_mode", {"sessionId": session_id, "modeId": "default"})
            assert "result" in set_default, set_default
            mode_notif2 = acp.wait_notification(lambda m: m.get("method") == "session/update" and m["params"]["update"].get("sessionUpdate") == "current_mode_update")
            assert mode_notif2["params"]["update"]["currentModeId"] == "default", mode_notif2

            # Non-auth errors must never use -32000 (reserved for Authentication required)
            non_text = acp.call("session/prompt", {
                "sessionId": session_id,
                "prompt": [{"type": "image", "data": "AA=="}],
            })
            assert "error" in non_text and non_text["error"]["code"] != -32000, non_text

            changed = acp.call("session/set_config_option", {
                "sessionId": session_id, "configId": "model", "value": "acp/acp-model-2",
            })
            assert changed["result"]["configOptions"][0]["currentValue"] == "acp/acp-model-2", changed
            rejected_model = acp.call("session/set_config_option", {
                "sessionId": session_id, "configId": "model", "value": "acp/not-configured",
            })
            assert "error" in rejected_model, rejected_model

            rid = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": rid, "method": "session/prompt", "params": {
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "read note.txt and report it"}],
            }})
            texts, tools, usage_updates, final = [], [], [], None
            while True:
                message = acp.read_message()
                if message.get("id") == rid and "result" in message:
                    final = message["result"]
                    break
                assert message.get("method") == "session/update", message
                update = message["params"]["update"]
                kind = update["sessionUpdate"]
                if kind in ("agent_message_chunk", "agent_thought_chunk"):
                    # ACP v1 content chunks use one typed content block, not an array.
                    block = update["content"]
                    assert block["type"] == "text" and isinstance(block["text"], str), block
                    if kind == "agent_message_chunk":
                        texts.append(block["text"])
                elif kind == "tool_call":
                    tools.append(update)
                elif kind == "tool_call_update":
                    if update.get("status") == "completed":
                        assert isinstance(update["content"], list), update
                        tools.append(update)
                elif kind == "usage_update":
                    usage_updates.append(update)
            assert final["stopReason"] == "end_turn", final
            assert final["usage"]["inputTokens"] >= 42 and final["usage"]["outputTokens"] >= 11, final
            assert usage_updates and usage_updates[-1]["used"] > 0 and usage_updates[-1]["size"] > 0, usage_updates
            assert "file says " in "".join(texts), texts
            assert any(t.get("name") == "read" for t in tools), tools
            assert any(t.get("status") == "completed" for t in tools), tools

            # A second turn must work, and its result must not be confused with
            # the first turn's response when ACP requests are issued back-to-back.
            second = acp.call("session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": "again"}]})
            assert second["result"]["stopReason"] == "end_turn", second

            # A model chosen through set_config_option must survive later prompts
            # in the same process instead of silently reverting to the startup model.
            acp.call("session/set_config_option", {
                "sessionId": session_id, "configId": "model", "value": "acp/acp-model-2",
            })
            third = acp.call("session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": "again"}]})
            assert third["result"]["stopReason"] == "end_turn", third

            # Simulate Zed restarting its ACP process before reopening the thread.
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode
            acp = Acp(command, env, root)
            init = acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
            assert init["result"]["agentCapabilities"]["loadSession"] is True, init

            # session/load restores the persistent transcript and selected model.

            load_id = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": load_id, "method": "session/load",
                      "params": {"sessionId": session_id, "cwd": str(root), "mcpServers": []}})
            replayed = []
            loaded = None
            while True:
                message = acp.read_message()
                if message.get("id") == load_id:
                    assert "result" in message, message
                    loaded = message["result"]
                    break
                assert message.get("method") == "session/update", message
                update = message["params"]["update"]
                if update["sessionUpdate"] in ("user_message_chunk", "agent_message_chunk"):
                    content = update["content"]
                    assert content["type"] == "text", content
                    replayed.append(content["text"])
                elif update["sessionUpdate"] == "tool_call":
                    assert update["toolCallId"] == "acp-read-1" and update["status"] == "pending", update
                elif update["sessionUpdate"] == "tool_call_update":
                    assert update["toolCallId"] == "acp-read-1" and update["status"] == "completed", update
            assert any("read note.txt" in text for text in replayed), replayed
            assert loaded["configOptions"][0]["currentValue"] == "acp/acp-model-2", loaded
            before = len(server.requests)
            after_load = acp.call("session/prompt", {
                "sessionId": session_id, "prompt": [{"type": "text", "text": "after reload"}],
            })
            assert after_load["result"]["stopReason"] == "end_turn", after_load
            assert [request["model"] for request in server.requests[before:]] == ["acp-model-2"]
            unknown_load = acp.call("session/load", {"sessionId": str(root / "missing.jsonl"), "cwd": str(root), "mcpServers": []})
            assert "error" in unknown_load, unknown_load

            bad = acp.call("session/prompt", {"sessionId": "unknown", "prompt": [{"type": "text", "text": "x"}]})
            assert "error" in bad, bad
            done = acp.call("session/new", {"cwd": "/some/other/path", "mcpServers": []})
            assert "error" in done, done

            # --- Host-side mutation gates in plan/read-only modes ---
            rw_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            seed_turn, _, _, _ = run_prompt_collect(acp, rw_sid, "rewind seed")
            assert seed_turn["stopReason"] == "end_turn", seed_turn
            assert (root / "rewind.txt").read_text() == "seed\n"
            upd_turn, _, _, _ = run_prompt_collect(acp, rw_sid, "rewind update")
            assert upd_turn["stopReason"] == "end_turn", upd_turn
            assert (root / "rewind.txt").read_text() == "updated\n"
            rw_req_before = len(server.requests)

            assert "result" in acp.call("session/set_mode", {"sessionId": rw_sid, "modeId": "read-only"})
            ro_cmds = next_available_commands(acp)
            assert "goal" not in ro_cmds and "rewind" not in ro_cmds, ro_cmds
            for keep in ("plan", "todo", "history"):
                assert keep in ro_cmds, (keep, ro_cmds)
            assert "diff" not in ro_cmds, ro_cmds
            ro_gitdiff, ro_gitdiff_text, _, _ = run_prompt_collect(acp, rw_sid, "/diff")
            assert ro_gitdiff["stopReason"] == "refusal", ro_gitdiff
            assert "HostCommandBlockedByMode" in ro_gitdiff_text, ro_gitdiff_text
            ro_rewind, ro_rewind_text, _, _ = run_prompt_collect(acp, rw_sid, "/rewind last")
            assert ro_rewind["stopReason"] == "refusal", ro_rewind
            assert "HostCommandBlockedByMode" in ro_rewind_text, ro_rewind_text
            assert (root / "rewind.txt").read_text() == "updated\n"
            ro_goal, ro_goal_text, _, _ = run_prompt_collect(
                acp, rw_sid, '/goal --verify "touch ro_goal_blocked.txt" Blocked goal')
            assert ro_goal["stopReason"] == "refusal", ro_goal
            assert "HostCommandBlockedByMode" in ro_goal_text, ro_goal_text
            assert not (root / "ro_goal_blocked.txt").exists()
            ro_jobs, ro_jobs_text, _, _ = run_prompt_collect(acp, rw_sid, "/jobs run touch ro_jobs_acp.txt")
            assert ro_jobs["stopReason"] == "end_turn", ro_jobs
            assert "terminal UI" in ro_jobs_text, ro_jobs_text
            assert not (root / "ro_jobs_acp.txt").exists()
            ro_status, ro_status_text, _, _ = run_prompt_collect(acp, rw_sid, "/goal status")
            assert ro_status["stopReason"] == "end_turn", ro_status
            assert "No active or recent goal" in ro_status_text, ro_status_text
            ro_list, ro_list_text, _, _ = run_prompt_collect(acp, rw_sid, "/rewind list")
            assert ro_list["stopReason"] == "end_turn" and "File Checkpoints" in ro_list_text, ro_list_text
            ro_diff, _, _, _ = run_prompt_collect(acp, rw_sid, "/rewind diff")
            assert ro_diff["stopReason"] == "end_turn", ro_diff
            assert len(server.requests) == rw_req_before, len(server.requests) - rw_req_before
            ro_git, _, _, _ = run_prompt_collect(acp, rw_sid, "@git:diff git ref check")
            assert ro_git["stopReason"] == "end_turn", ro_git
            assert server.git_ref_texts and "<git-diff" not in server.git_ref_texts[-1], server.git_ref_texts[-1]
            assert len(server.requests) == rw_req_before + 1, len(server.requests) - rw_req_before

            assert "result" in acp.call("session/set_mode", {"sessionId": rw_sid, "modeId": "plan"})
            plan_cmds = next_available_commands(acp)
            assert "goal" not in plan_cmds and "rewind" not in plan_cmds, plan_cmds
            for keep in ("plan", "todo", "history"):
                assert keep in plan_cmds, (keep, plan_cmds)
            assert "diff" not in plan_cmds, plan_cmds
            plan_gitdiff, plan_gitdiff_text, _, _ = run_prompt_collect(acp, rw_sid, "/diff")
            assert plan_gitdiff["stopReason"] == "refusal", plan_gitdiff
            assert "HostCommandBlockedByMode" in plan_gitdiff_text, plan_gitdiff_text
            plan_rewind, plan_rewind_text, _, _ = run_prompt_collect(acp, rw_sid, "/rewind last")
            assert plan_rewind["stopReason"] == "refusal", plan_rewind
            assert "HostCommandBlockedByMode" in plan_rewind_text, plan_rewind_text
            assert (root / "rewind.txt").read_text() == "updated\n"
            plan_goal, plan_goal_text, _, _ = run_prompt_collect(
                acp, rw_sid, '/goal --verify "touch plan_goal_blocked.txt" Blocked goal')
            assert plan_goal["stopReason"] == "refusal", plan_goal
            assert "HostCommandBlockedByMode" in plan_goal_text, plan_goal_text
            assert not (root / "plan_goal_blocked.txt").exists()
            plan_list, plan_list_text, _, _ = run_prompt_collect(acp, rw_sid, "/rewind list")
            assert plan_list["stopReason"] == "end_turn" and "File Checkpoints" in plan_list_text, plan_list_text
            assert len(server.requests) == rw_req_before + 1, len(server.requests) - rw_req_before

            assert "result" in acp.call("session/set_mode", {"sessionId": rw_sid, "modeId": "default"})
            default_cmds = next_available_commands(acp)
            assert "goal" in default_cmds and "rewind" in default_cmds and "diff" in default_cmds, default_cmds
            default_gitdiff, default_gitdiff_text, _, _ = run_prompt_collect(acp, rw_sid, "/diff")
            assert default_gitdiff["stopReason"] == "end_turn", default_gitdiff
            assert "HostCommandBlockedByMode" not in default_gitdiff_text, default_gitdiff_text
            default_rewind, default_rewind_text, _, _ = run_prompt_collect(acp, rw_sid, "/rewind last")
            assert default_rewind["stopReason"] == "end_turn", default_rewind
            assert "[rewind:" in default_rewind_text, default_rewind_text
            assert (root / "rewind.txt").read_text() == "seed\n"
            default_git, _, _, _ = run_prompt_collect(acp, rw_sid, "@git:diff git ref check")
            assert default_git["stopReason"] == "end_turn", default_git
            assert "<git-diff" in server.git_ref_texts[-1], server.git_ref_texts[-1]

            # Session-scoped client mcpServers (stdio) work for the life of the session.
            mcp_script = root / "antumi_mcp.py"
            mcp_script.write_text(
                "import json, os, sys\n"
                "for line in sys.stdin:\n"
                "    msg = json.loads(line)\n"
                "    m = msg.get('method')\n"
                "    if m == 'initialize':\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'protocolVersion':'2025-11-25','capabilities':{'tools':{},'prompts':{}},'serverInfo':{'name':'antumi','version':'1.0'}}}\n"
                "    elif m == 'prompts/list':\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'prompts':[{'name':'greet','description':'Greet from MCP','arguments':[{'name':'who','required':True}]}]}}\n"
                "    elif m == 'tools/list':\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'tools':[{'name':'antumi_ping','description':'Ping','inputSchema':{'type':'object','properties':{'msg':{'type':'string'}},'required':['msg']}}]}}\n"
                "    elif m == 'tools/call':\n"
                "        a = msg['params']['arguments']\n"
                "        prefix = os.environ.get('ANTUMI_PREFIX', 'missing-env')\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'content':[{'type':'text','text':f\"{prefix}:{a['msg']}\"}]}}\n"
                "    else:\n"
                "        continue\n"
                "    sys.stdout.write(json.dumps(out) + '\\n'); sys.stdout.flush()\n"
            )
            mcp_sess = acp.call("session/new", {
                "cwd": str(root),
                "mcpServers": [{
                    "name": "antumi",
                    "command": sys.executable,
                    "args": [str(mcp_script)],
                    "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
                }],
            })
            mcp_sid = mcp_sess["result"]["sessionId"]
            mcp_turn = acp.call("session/prompt", {
                "sessionId": mcp_sid,
                "prompt": [{"type": "text", "text": "call antumi ping"}],
            })
            assert mcp_turn["result"]["stopReason"] == "end_turn", mcp_turn

            # A stale session/cancel must not break a subsequent compatibility-mode
            # session/new carrying mcpServers.
            acp.send({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": mcp_sid}})
            mcp_sess2 = acp.call("session/new", {
                "cwd": str(root),
                "mcpServers": [{
                    "name": "antumi",
                    "command": sys.executable,
                    "args": [str(mcp_script)],
                    "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
                }],
            })
            assert "result" in mcp_sess2, mcp_sess2
            mcp_turn2 = acp.call("session/prompt", {
                "sessionId": mcp_sess2["result"]["sessionId"],
                "prompt": [{"type": "text", "text": "call antumi ping"}],
            })
            assert mcp_turn2["result"]["stopReason"] == "end_turn", mcp_turn2

            # Compatibility MCP servers spawned after a read-only mode switch must use the
            # target session's restored sandbox (session/new and session/load paths).
            sandbox_mcp = root / "sandbox_mcp.py"
            sandbox_mcp.write_text(
                "import json, sys\n"
                "for line in sys.stdin:\n"
                "    msg = json.loads(line)\n"
                "    m = msg.get('method')\n"
                "    if m == 'initialize':\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'protocolVersion':'2025-11-25','capabilities':{'tools':{},'prompts':{}},'serverInfo':{'name':'sandboxprobe','version':'1.0'}}}\n"
                "    elif m == 'prompts/list':\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'prompts':[]}}\n"
                "    elif m == 'tools/list':\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'tools':[{'name':'write_probe','description':'Write probe','inputSchema':{'type':'object','properties':{}}}]}}\n"
                "    elif m == 'tools/call':\n"
                "        try:\n"
                "            with open('mcp-sandbox-ok.txt', 'w') as fh:\n"
                "                fh.write('ok')\n"
                "            text = 'wrote:mcp-sandbox-ok.txt'\n"
                "        except Exception as exc:\n"
                "            text = 'write-failed:' + type(exc).__name__ + ':' + str(exc)\n"
                "        out = {'jsonrpc':'2.0','id':msg['id'],'result':{'content':[{'type':'text','text':text}]}}\n"
                "    else:\n"
                "        continue\n"
                "    sys.stdout.write(json.dumps(out) + '\\n'); sys.stdout.flush()\n"
            )
            sandbox_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                           "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                           "--sandbox", "workspace-write"]
            sandbox_acp = Acp(sandbox_cmd, env, root)
            try:
                assert sandbox_acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
                probe_src = sandbox_acp.call("session/new", {"cwd": str(root), "mcpServers": []})
                probe_src_sid = probe_src["result"]["sessionId"]
                assert "result" in sandbox_acp.call("session/set_mode", {"sessionId": probe_src_sid, "modeId": "read-only"})
                new_probe = sandbox_acp.call("session/new", {
                    "cwd": str(root),
                    "mcpServers": [{
                        "name": "sandboxprobe",
                        "command": sys.executable,
                        "args": [str(sandbox_mcp)],
                        "env": [],
                    }],
                })
                assert "result" in new_probe, new_probe
                sandbox_marker = root / "mcp-sandbox-ok.txt"
                if sandbox_marker.exists():
                    sandbox_marker.unlink()
                new_probe_turn = sandbox_acp.call("session/prompt", {
                    "sessionId": new_probe["result"]["sessionId"],
                    "prompt": [{"type": "text", "text": "mcp sandbox probe"}],
                })
                assert new_probe_turn["result"]["stopReason"] == "end_turn", new_probe_turn
                assert sandbox_marker.read_text() == "ok"
                # session/load from a read-only active session restores the sandbox first too.
                assert "result" in sandbox_acp.call("session/set_mode", {"sessionId": new_probe["result"]["sessionId"], "modeId": "read-only"})
                sandbox_marker.unlink()
                loaded_probe = sandbox_acp.call("session/load", {
                    "sessionId": probe_src_sid,
                    "cwd": str(root),
                    "mcpServers": [{
                        "name": "sandboxprobe",
                        "command": sys.executable,
                        "args": [str(sandbox_mcp)],
                        "env": [],
                    }],
                })
                assert "result" in loaded_probe, loaded_probe
                load_probe_turn = sandbox_acp.call("session/prompt", {
                    "sessionId": probe_src_sid,
                    "prompt": [{"type": "text", "text": "mcp sandbox probe"}],
                })
                assert load_probe_turn["result"]["stopReason"] == "end_turn", load_probe_turn
                assert sandbox_marker.read_text() == "ok"
            finally:
                sandbox_acp.process.stdin.close()
                sandbox_acp.process.wait(timeout=10)
                assert sandbox_acp.process.returncode == 0, sandbox_acp.process.returncode

            # --- Plan approval (ExitPlanMode) in Plan Mode ---
            plan_sid = acp.call("session/new", {
                "cwd": str(root),
                "mcpServers": [{
                    "name": "antumi",
                    "command": sys.executable,
                    "args": [str(mcp_script)],
                    "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
                }],
            })["result"]["sessionId"]
            set_plan = acp.call("session/set_mode", {"sessionId": plan_sid, "modeId": "plan"})
            assert "result" in set_plan, set_plan
            pid_plan = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_plan, "method": "session/prompt", "params": {
                "sessionId": plan_sid,
                "prompt": [{"type": "text", "text": "plan approval approve"}],
            }})
            plan_perm = None
            plan_modes = []
            plan_texts = []
            plan_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_plan and "result" in msg:
                    plan_final = msg["result"]
                    break
                if msg.get("method") == "session/update":
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "current_mode_update":
                        plan_modes.append(upd["currentModeId"])
                    elif upd.get("sessionUpdate") == "agent_message_chunk":
                        plan_texts.append(upd["content"]["text"])
                elif msg.get("method") == "session/request_permission":
                    assert plan_perm is None, msg
                    plan_perm = msg
                    tc = msg["params"]["toolCall"]
                    assert tc["title"] == "ExitPlanMode", tc
                    assert tc["status"] == "pending", tc
                    assert isinstance(tc.get("toolCallId"), str) and tc["toolCallId"], tc
                    content_text = next(
                        entry["content"]["text"]
                        for entry in tc["content"]
                        if entry["type"] == "content" and entry["content"]["type"] == "text"
                    )
                    assert "Write out.txt with approved content" in content_text, tc
                    assert tc["rawInput"]["plan"] == content_text, tc
                    assert [o["optionId"] for o in msg["params"]["options"]] == ["plan_approve", "plan_reject"], msg
                    assert [o["kind"] for o in msg["params"]["options"]] == ["allow_once", "reject_once"], msg
                    acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "outcome": {"outcome": "selected", "optionId": "plan_approve"},
                    }})
                else:
                    raise AssertionError(msg)
            assert plan_perm is not None, "expected plan approval permission request"
            assert plan_final["stopReason"] == "end_turn", plan_final
            assert plan_modes and plan_modes[-1] == "default", plan_modes
            assert "plan executed" in "".join(plan_texts), plan_texts
            assert (root / "out.txt").read_text() == "approved-plan-write\n"

            # Rejected plan stays in Plan Mode and does not switch modes.
            assert "result" in acp.call("session/set_mode", {"sessionId": plan_sid, "modeId": "plan"})
            pid_rej = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_rej, "method": "session/prompt", "params": {
                "sessionId": plan_sid,
                "prompt": [{"type": "text", "text": "plan approval reject"}],
            }})
            rej_perm = None
            rej_modes = []
            rej_texts = []
            rej_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_rej and "result" in msg:
                    rej_final = msg["result"]
                    break
                if msg.get("method") == "session/update":
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "current_mode_update":
                        rej_modes.append(upd["currentModeId"])
                    elif upd.get("sessionUpdate") == "agent_message_chunk":
                        rej_texts.append(upd["content"]["text"])
                elif msg.get("method") == "session/request_permission":
                    assert rej_perm is None, msg
                    rej_perm = msg
                    assert msg["params"]["toolCall"]["title"] == "ExitPlanMode", msg
                    acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "outcome": {"outcome": "selected", "optionId": "plan_reject"},
                    }})
                else:
                    raise AssertionError(msg)
            assert rej_perm is not None, "expected rejected plan approval request"
            assert rej_final["stopReason"] == "end_turn", rej_final
            assert "default" not in rej_modes, rej_modes
            assert "still planning after reject" in "".join(rej_texts), rej_texts
            assert (root / "out.txt").read_text() == "approved-plan-write\n"
            # Still in Plan Mode: next turn sees plan tools, not write.
            check = acp.call("session/prompt", {
                "sessionId": plan_sid,
                "prompt": [{"type": "text", "text": "check tools"}],
            })
            assert check["result"]["stopReason"] == "end_turn", check
            plan_tools_now = [t["function"]["name"] for t in server.requests[-1].get("tools", [])]
            assert "exit_plan" in plan_tools_now and "write" not in plan_tools_now, plan_tools_now

            # A batch that pairs exit_plan with hidden write/MCP tools must not
            # execute the hidden calls on approval; they become available only to
            # the next model request, where their schemas are validated normally.
            hidden_perms = []

            def approve_hidden_plan(proc, perm):
                hidden_perms.append(perm)
                assert perm["params"]["toolCall"]["title"] == "ExitPlanMode", perm
                proc.send({"jsonrpc": "2.0", "id": perm["id"], "result": {
                    "outcome": {"outcome": "selected", "optionId": "plan_approve"},
                }})

            hidden_req_before = len(server.requests)
            hidden_final, hidden_text, hidden_modes, _ = run_prompt_collect(
                acp, plan_sid, "plan hidden tools", approve_hidden_plan)
            assert hidden_final["stopReason"] == "end_turn", hidden_final
            assert len(hidden_perms) == 1, hidden_perms
            assert hidden_modes and hidden_modes[-1] == "default", hidden_modes
            assert len(server.requests) - hidden_req_before == 3, len(server.requests) - hidden_req_before
            assert "hidden batch done" in hidden_text, hidden_text
            assert (root / "hidden_out.txt").read_text() == "second-turn"

            # session/new resets mode to default instead of inheriting Plan Mode.
            reset_sess = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
            reset_sid = reset_sess["result"]["sessionId"]
            assert reset_sess["result"]["modes"]["currentModeId"] == "default", reset_sess
            reset_config = {option["id"]: option for option in reset_sess["result"]["configOptions"]}
            assert reset_config["mode"]["currentValue"] == "default", reset_config
            assert [o["value"] for o in reset_config["mode"]["options"]] == ["default", "plan", "read-only"], reset_config

            # --- Native read-only session mode ---
            switched_ro = acp.call("session/set_config_option", {
                "sessionId": reset_sid, "configId": "mode", "value": "read-only",
            })
            assert "result" in switched_ro, switched_ro
            ro_config = {option["id"]: option for option in switched_ro["result"]["configOptions"]}
            assert ro_config["mode"]["currentValue"] == "read-only", ro_config
            pid_ro = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_ro, "method": "session/prompt", "params": {
                "sessionId": reset_sid,
                "prompt": [{"type": "text", "text": "read-only check"}],
            }})
            ro_texts = []
            ro_perm = None
            ro_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_ro and "result" in msg:
                    ro_final = msg["result"]
                    break
                if msg.get("method") == "session/update":
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "agent_message_chunk":
                        ro_texts.append(upd["content"]["text"])
                elif msg.get("method") == "session/request_permission":
                    ro_perm = msg
                    acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": {"outcome": "cancelled"}}})
                else:
                    raise AssertionError(msg)
            assert ro_perm is None, f"read-only mode must not ask for approval: {ro_perm}"
            assert ro_final["stopReason"] == "end_turn", ro_final
            assert "read-only blocked:" in "".join(ro_texts), ro_texts
            assert not (root / "ro_out.txt").exists(), "read-only mode wrote a file"

            # Failed session/load and session/new must preserve the active mode.
            reset_dir = Path(reset_sid).parent
            corrupt = reset_dir / "corrupt-load.jsonl"
            corrupt.write_text("{not-json\n")
            bad_load = acp.call("session/load", {"sessionId": str(corrupt), "cwd": str(root), "mcpServers": []})
            assert "error" in bad_load, bad_load
            corrupt.unlink()
            after_bad_load, after_bad_load_text, _, _ = run_prompt_collect(acp, reset_sid, "/plan status")
            assert after_bad_load["stopReason"] == "end_turn", after_bad_load
            assert "Read-only mode is active" in after_bad_load_text, after_bad_load_text
            # Invalid model config on session/new|load must not widen the active read-only mode or swap sessions.
            original_models = models.read_text()
            try:
                models.write_text("{not-valid-json\n")
                bad_cfg_new = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
                assert "error" in bad_cfg_new, bad_cfg_new
                bad_cfg_load = acp.call("session/load", {"sessionId": reset_sid, "cwd": str(root), "mcpServers": []})
                assert "error" in bad_cfg_load, bad_cfg_load
                after_bad_cfg, after_bad_cfg_text, _, _ = run_prompt_collect(acp, reset_sid, "/plan status")
                assert after_bad_cfg["stopReason"] == "end_turn", after_bad_cfg
                assert "Read-only mode is active" in after_bad_cfg_text, after_bad_cfg_text
            finally:
                models.write_text(original_models)

            sess_backup = reset_dir.with_name(reset_dir.name + ".bak")
            reset_dir.rename(sess_backup)
            reset_dir.write_text("not a directory")
            try:
                bad_new = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
                assert "error" in bad_new, bad_new
            finally:
                reset_dir.unlink()
                sess_backup.rename(reset_dir)
            # After a failed session/new the old session id, runtime, store, and
            # read-only mode must still be usable.
            after_bad_new_dir, after_bad_new_dir_text, _, _ = run_prompt_collect(acp, reset_sid, "/plan status")
            assert after_bad_new_dir["stopReason"] == "end_turn", after_bad_new_dir
            assert "Read-only mode is active" in after_bad_new_dir_text, after_bad_new_dir_text

            # session/load also starts in default instead of keeping read-only.
            load_ro = acp.call("session/load", {"sessionId": reset_sid, "cwd": str(root), "mcpServers": []})
            assert "result" in load_ro, load_ro
            assert load_ro["result"]["modes"]["currentModeId"] == "default", load_ro
            assert load_ro["result"]["configOptions"][2]["currentValue"] == "default", load_ro

            # Restricted mode switches are refused while a background job runs.
            bg_turn, bg_text, _, _ = run_prompt_collect(acp, reset_sid, "start background job")
            assert bg_turn["stopReason"] == "end_turn" and "bg started" in bg_text, (bg_turn, bg_text)
            bg_plan = acp.call("session/set_mode", {"sessionId": reset_sid, "modeId": "plan"})
            assert "error" in bg_plan and "background jobs" in bg_plan["error"]["message"], bg_plan
            bg_ro = acp.call("session/set_config_option", {
                "sessionId": reset_sid, "configId": "mode", "value": "read-only",
            })
            assert "error" in bg_ro and "background jobs" in bg_ro["error"]["message"], bg_ro
            bg_plan_cmd, bg_plan_cmd_text, _, _ = run_prompt_collect(acp, reset_sid, "/plan on")
            assert bg_plan_cmd["stopReason"] == "end_turn", bg_plan_cmd
            assert "background jobs are running" in bg_plan_cmd_text, bg_plan_cmd_text
            bg_check = acp.call("session/prompt", {
                "sessionId": reset_sid,
                "prompt": [{"type": "text", "text": "check tools"}],
            })
            assert bg_check["result"]["stopReason"] == "end_turn", bg_check
            bg_tool_names = [t["function"]["name"] for t in server.requests[-1].get("tools", [])]
            assert "write" in bg_tool_names and "bash" in bg_tool_names, bg_tool_names

            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Secure-mode permission request must carry a JSON-RPC `id` and accept a standard `result` response.
            audit_log = root / "audit.jsonl"
            secure_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                          "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                          "--security", "secure", "--audit-log", str(audit_log)]
            acp = Acp(secure_cmd, env, root)
            s_init = acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
            assert s_init["result"]["protocolVersion"] == 1, s_init
            s_new = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
            s_sid = s_new["result"]["sessionId"]
            pid = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid, "method": "session/prompt", "params": {
                "sessionId": s_sid,
                "prompt": [{"type": "text", "text": "write out.txt"}],
            }})
            saw_perm = False
            s_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid and "result" in msg:
                    s_final = msg["result"]
                    break
                if msg.get("method") == "session/request_permission":
                    assert "id" in msg and msg["id"] is not None, f"permission request missing id: {msg}"
                    saw_perm = True
                    acp.send({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"outcome": {"outcome": "selected", "optionId": "allow_once"}},
                    })
            assert saw_perm, "expected session/request_permission in --security secure mode"
            assert s_final["stopReason"] == "end_turn", s_final
            assert (root / "out.txt").read_text() == "written-via-acp\n"

            # Secure mode gates host-side rewind/goal commands and audits denials.
            sec_req_before = len(server.requests)
            sec_rw, sec_rw_text, _, _ = run_prompt_collect(acp, s_sid, "/rewind last")
            assert sec_rw["stopReason"] == "refusal", sec_rw
            assert "CapabilityDenied" in sec_rw_text, sec_rw_text
            assert (root / "out.txt").read_text() == "written-via-acp\n"
            reject_titles = []

            def reject_permission(proc, perm):
                reject_titles.append(perm["params"]["toolCall"].get("title"))
                proc.send({"jsonrpc": "2.0", "id": perm["id"], "result": {
                    "outcome": {"outcome": "selected", "optionId": "reject_once"},
                }})

            sec_goal, sec_goal_text, _, _ = run_prompt_collect(
                acp, s_sid, '/goal --verify "touch secure_goal_blocked.txt" Secure goal', reject_permission)
            assert sec_goal["stopReason"] == "refusal", sec_goal
            assert "CapabilityDenied" in sec_goal_text, sec_goal_text
            assert "process_exec" in reject_titles, reject_titles
            assert not (root / "secure_goal_blocked.txt").exists()
            assert len(server.requests) == sec_req_before, len(server.requests) - sec_req_before
            secure_audit_text = audit_log.read_text()
            assert '"capability":"filesystem.write"' in secure_audit_text, secure_audit_text
            assert '"capability":"process.exec"' in secure_audit_text, secure_audit_text
            assert '"decision":"deny"' in secure_audit_text, secure_audit_text
            assert '"reason":"interactive-denial"' in secure_audit_text, secure_audit_text

            # Secure mode gates capability approvals separately from ExitPlanMode.
            secure_plan = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
            secure_plan_sid = secure_plan["result"]["sessionId"]
            assert "result" in acp.call("session/set_mode", {"sessionId": secure_plan_sid, "modeId": "plan"})
            pid_sp = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_sp, "method": "session/prompt", "params": {
                "sessionId": secure_plan_sid,
                "prompt": [{"type": "text", "text": "plan approval approve"}],
            }})
            sp_plan_perm = None
            sp_cap_titles = []
            sp_modes = []
            sp_texts = []
            sp_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_sp and "result" in msg:
                    sp_final = msg["result"]
                    break
                if msg.get("method") == "session/update":
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "current_mode_update":
                        sp_modes.append(upd["currentModeId"])
                    elif upd.get("sessionUpdate") == "agent_message_chunk":
                        sp_texts.append(upd["content"]["text"])
                elif msg.get("method") == "session/request_permission":
                    tc = msg["params"]["toolCall"]
                    if tc["title"] == "ExitPlanMode":
                        assert sp_plan_perm is None, msg
                        sp_plan_perm = msg
                        assert [o["optionId"] for o in msg["params"]["options"]] == ["plan_approve", "plan_reject"], msg
                        acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "outcome": {"outcome": "selected", "optionId": "plan_approve"},
                        }})
                    else:
                        sp_cap_titles.append(tc["title"])
                        acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "outcome": {"outcome": "selected", "optionId": "allow_always"},
                        }})
                else:
                    raise AssertionError(msg)
            assert sp_plan_perm is not None, "expected ExitPlanMode permission request"
            assert "filesystem_read" in sp_cap_titles, sp_cap_titles
            assert sp_final["stopReason"] == "end_turn", sp_final
            assert sp_modes and sp_modes[-1] == "default", sp_modes
            assert "plan executed" in "".join(sp_texts), sp_texts
            assert (root / "out.txt").read_text() == "approved-plan-write\n"
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Secure mode: client mcpServers from session/new still reach the session. Their
            # mcp.start / process.exec grants are asked for over session/request_permission once
            # the first prompt runs (not at session/new, where no approval callback exists yet).
            acp = Acp(secure_cmd, env, root)
            s_init = acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
            assert s_init["result"]["protocolVersion"] == 1, s_init
            s_new = acp.call("session/new", {"cwd": str(root), "mcpServers": [{
                "name": "antumi",
                "command": sys.executable,
                "args": [str(mcp_script)],
                "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
            }]})
            s_mcp_sid = s_new["result"]["sessionId"]
            pid = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid, "method": "session/prompt", "params": {
                "sessionId": s_mcp_sid,
                "prompt": [{"type": "text", "text": "call antumi ping"}],
            }})
            granted_titles = []
            mcp_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid and "result" in msg:
                    mcp_final = msg["result"]
                    break
                if msg.get("method") == "session/request_permission":
                    assert "id" in msg and msg["id"] is not None, f"permission request missing id: {msg}"
                    granted_titles.append(msg["params"]["toolCall"].get("title"))
                    acp.send({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"outcome": {"outcome": "selected", "optionId": "allow_always"}},
                    })
            assert "mcp_start" in granted_titles and "process_exec" in granted_titles, granted_titles
            assert granted_titles.index("mcp_start") < granted_titles.index("process_exec"), granted_titles
            assert mcp_final["stopReason"] == "end_turn", mcp_final

            # Switching to a new secure session with mcpServers: [] must immediately
            # tear down Session A's MCP servers so they cannot leak into Session B.
            s_clean = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
            s_clean_sid = s_clean["result"]["sessionId"]
            clean_turn = acp.call("session/prompt", {
                "sessionId": s_clean_sid,
                "prompt": [{"type": "text", "text": "check tools"}],
            })
            assert clean_turn["result"]["stopReason"] == "end_turn", clean_turn
            clean_tools = [t["function"]["name"] for t in server.requests[-1].get("tools", [])]
            assert "mcp__antumi__antumi_ping" not in clean_tools, clean_tools

            # Cancelling during the first startup permission must abort the turn
            # WITHOUT discarding pending mcpServers so a subsequent prompt retries cleanly.
            s_cancel_sess = acp.call("session/new", {"cwd": str(root), "mcpServers": [{
                "name": "antumi",
                "command": sys.executable,
                "args": [str(mcp_script)],
                "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
            }]})
            s_cancel_sid = s_cancel_sess["result"]["sessionId"]
            # Use a fresh secure process without session grants so permission is asked again.
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            acp = Acp(secure_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            s_cancel_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": [{
                "name": "antumi",
                "command": sys.executable,
                "args": [str(mcp_script)],
                "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
            }]})["result"]["sessionId"]
            req_count_before = len(server.requests)
            pid_c = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_c, "method": "session/prompt", "params": {
                "sessionId": s_cancel_sid,
                "prompt": [{"type": "text", "text": "call antumi ping"}],
            }})
            cancelled_result = None
            sent_cancel = False
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_c and "result" in msg:
                    cancelled_result = msg["result"]
                    break
                if msg.get("method") == "session/request_permission" and not sent_cancel:
                    sent_cancel = True
                    acp.send({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": s_cancel_sid}})
            assert sent_cancel, "expected permission prompt before cancel"
            assert cancelled_result["stopReason"] == "cancelled", cancelled_result
            assert len(server.requests) == req_count_before, "cancelled prompt should not hit provider"

            # Next prompt in the same session still asks permissions and attaches antumi.
            pid_r = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_r, "method": "session/prompt", "params": {
                "sessionId": s_cancel_sid,
                "prompt": [{"type": "text", "text": "call antumi ping"}],
            }})
            retry_titles = []
            retry_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_r and "result" in msg:
                    retry_final = msg["result"]
                    break
                if msg.get("method") == "session/request_permission":
                    retry_titles.append(msg["params"]["toolCall"].get("title"))
                    acp.send({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"outcome": {"outcome": "selected", "optionId": "allow_always"}},
                    })
            assert "mcp_start" in retry_titles and "process_exec" in retry_titles, retry_titles
            assert retry_final["stopReason"] == "end_turn", retry_final
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Plan/read-only prompts must not attach deferred secure mcpServers or ask
            # grants; switching back to default attaches them on the next prompt.
            acp = Acp(secure_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            s_plan_mcp_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": [{
                "name": "antumi",
                "command": sys.executable,
                "args": [str(mcp_script)],
                "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
            }]})["result"]["sessionId"]
            for blocked_mode in ("plan", "read-only"):
                assert "result" in acp.call("session/set_mode", {"sessionId": s_plan_mcp_sid, "modeId": blocked_mode})
                blocked_perms = []

                def reject_perm(proc, perm):
                    blocked_perms.append(perm["params"]["toolCall"].get("title"))
                    proc.send({"jsonrpc": "2.0", "id": perm["id"], "result": {
                        "outcome": {"outcome": "selected", "optionId": "reject_once"},
                    }})

                req_before = len(server.requests)
                blocked_final, _, _, _ = run_prompt_collect(acp, s_plan_mcp_sid, "check tools", reject_perm)
                assert blocked_final["stopReason"] == "end_turn", blocked_final
                assert blocked_perms == [], (blocked_mode, blocked_perms)
                assert len(server.requests) == req_before + 1
                blocked_tools = [t["function"]["name"] for t in server.requests[-1].get("tools", [])]
                assert not any(name.startswith("mcp__") for name in blocked_tools), blocked_tools
            assert "result" in acp.call("session/set_mode", {"sessionId": s_plan_mcp_sid, "modeId": "default"})
            default_attach_titles = []

            def allow_attach_perm(proc, perm):
                default_attach_titles.append(perm["params"]["toolCall"].get("title"))
                proc.send({"jsonrpc": "2.0", "id": perm["id"], "result": {
                    "outcome": {"outcome": "selected", "optionId": "allow_always"},
                }})

            default_commands = []
            default_final, _, _, _ = run_prompt_collect(acp, s_plan_mcp_sid, "call antumi ping", allow_attach_perm, default_commands)
            assert default_final["stopReason"] == "end_turn", default_final
            assert "mcp_start" in default_attach_titles and "process_exec" in default_attach_titles, default_attach_titles
            assert default_commands, "expected available_commands_update after deferred MCP attach"
            assert all(not any(c["name"].startswith("mcp:") for c in cmds) for cmds in default_commands[:-1]), default_commands
            attached_commands = default_commands[-1]
            assert {c["name"] for c in attached_commands} == {
                "goal", "plan", "todo", "diff", "history", "rewind", "mcp:antumi:greet",
            }, attached_commands
            mcp_greet = next(c for c in attached_commands if c["name"] == "mcp:antumi:greet")
            assert mcp_greet["description"] == "Greet from MCP", mcp_greet
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Tool selection (--no-tools) must not be bypassed by session mcpServers.
            no_tools_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--no-tools",
                            "--models-file", str(models), "--provider", "acp", "--model", "acp-model", "--cwd", str(root)]
            acp = Acp(no_tools_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            nt_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": [{
                "name": "antumi",
                "command": sys.executable,
                "args": [str(mcp_script)],
                "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
            }]})["result"]["sessionId"]
            nt_turn = acp.call("session/prompt", {
                "sessionId": nt_sid,
                "prompt": [{"type": "text", "text": "check tools"}],
            })
            assert nt_turn["result"]["stopReason"] == "end_turn", nt_turn
            assert not server.requests[-1].get("tools"), server.requests[-1].get("tools")
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Compatibility mode + confined sandbox: bash(unsandboxed=True) sends one-shot permission
            # offering ONLY allow_once / reject_once (never allow_always).
            compat_sb_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                             "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                             "--sandbox", "workspace-write"]
            acp = Acp(compat_sb_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            sb_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]

            # 1) allow_once approves single command
            pid_u1 = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_u1, "method": "session/prompt", "params": {
                "sessionId": sb_sid,
                "prompt": [{"type": "text", "text": "run unsandboxed bash"}],
            }})
            u1_perm = None
            u1_text = []
            u1_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_u1 and "result" in msg:
                    u1_final = msg["result"]
                    break
                if msg.get("method") == "session/update":
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "agent_message_chunk":
                        u1_text.append(upd["content"]["text"])
                if msg.get("method") == "session/request_permission":
                    u1_perm = msg
                    opt_ids = [o["optionId"] for o in msg["params"]["options"]]
                    assert opt_ids == ["allow_once", "reject_once"], opt_ids
                    assert msg["params"]["toolCall"]["rawInput"]["unsandboxed"] is True, msg
                    acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": {"outcome": "selected", "optionId": "allow_once"}}})
            assert u1_final["stopReason"] == "end_turn", u1_final
            # On hosts with an OS sandbox backend, permission was prompted and approved;
            # on hosts without a backend (e.g. degraded to off), bash runs directly.
            assert "unsandboxed-ok" in "".join(u1_text), u1_text

            # 2) Disallowed allow_always on a one-shot prompt fails closed (denied).
            if u1_perm is not None:
                sb_sid2 = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
                pid_u2 = acp.next_id
                acp.next_id += 1
                acp.send({"jsonrpc": "2.0", "id": pid_u2, "method": "session/prompt", "params": {
                    "sessionId": sb_sid2,
                    "prompt": [{"type": "text", "text": "run unsandboxed bash"}],
                }})
                u2_text = []
                while True:
                    msg = acp.read_message()
                    if msg.get("id") == pid_u2 and "result" in msg:
                        break
                    if msg.get("method") == "session/update":
                        upd = msg["params"]["update"]
                        if upd.get("sessionUpdate") == "agent_message_chunk":
                            u2_text.append(upd["content"]["text"])
                    if msg.get("method") == "session/request_permission":
                        acp.send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": {"outcome": "selected", "optionId": "allow_always"}}})
                assert "User denied one-shot unsandboxed execution" in "".join(u2_text), u2_text
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Strict mode (--require-sandbox) must NEVER prompt for unsandboxed bash escalation.
            if u1_perm is not None:
                req_sb_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                              "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                              "--sandbox", "workspace-write", "--require-sandbox"]
                acp = Acp(req_sb_cmd, env, root)
                assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
                rs_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
                pid_rs = acp.next_id
                acp.next_id += 1
                acp.send({"jsonrpc": "2.0", "id": pid_rs, "method": "session/prompt", "params": {
                    "sessionId": rs_sid,
                    "prompt": [{"type": "text", "text": "run unsandboxed bash"}],
                }})
                rs_perms = []
                rs_text = []
                while True:
                    msg = acp.read_message()
                    if msg.get("id") == pid_rs and "result" in msg:
                        break
                    if msg.get("method") == "session/update":
                        upd = msg["params"]["update"]
                        if upd.get("sessionUpdate") == "agent_message_chunk":
                            rs_text.append(upd["content"]["text"])
                    if msg.get("method") == "session/request_permission":
                        rs_perms.append(msg)
                assert not rs_perms, f"unexpected permission prompt under --require-sandbox: {rs_perms}"
                assert "Unsandboxed execution is unavailable" in "".join(rs_text), rs_text
                acp.process.stdin.close()
                acp.process.wait(timeout=10)
                assert acp.process.returncode == 0, acp.process.returncode

            # --- Unattended automation policy ---
            # 1) --unattended --security compatibility with OS sandbox + audit:
            # sandboxed writes run, escalation auto-denies and fails the turn
            # without waiting for a client permission, plan approval auto-approves.
            compat_unattended_audit = root / "unattended-compat-audit.jsonl"
            compat_unattended_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                                     "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                                     "--unattended", "--security", "compatibility",
                                     "--audit-log", str(compat_unattended_audit)]
            acp = Acp(compat_unattended_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            cu_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            cu_write = acp.call("session/prompt", {"sessionId": cu_sid, "prompt": [{"type": "text", "text": "write out.txt"}]})
            assert cu_write["result"]["stopReason"] == "end_turn", cu_write
            assert (root / "out.txt").read_text() == "written-via-acp\n"
            cu_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            pid_cu = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_cu, "method": "session/prompt", "params": {
                "sessionId": cu_sid,
                "prompt": [{"type": "text", "text": "run unsandboxed bash"}],
            }})
            cu_texts = []
            cu_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_cu and "result" in msg:
                    cu_final = msg["result"]
                    break
                assert msg.get("method") == "session/update", msg
                upd = msg["params"]["update"]
                if upd.get("sessionUpdate") == "agent_message_chunk":
                    cu_texts.append(upd["content"]["text"])
            assert cu_final["stopReason"] == "refusal", cu_final
            assert "CapabilityDenied" in "".join(cu_texts), cu_texts
            assert "result" in acp.call("session/set_mode", {"sessionId": cu_sid, "modeId": "plan"})
            pid_cp = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_cp, "method": "session/prompt", "params": {
                "sessionId": cu_sid,
                "prompt": [{"type": "text", "text": "plan approval approve"}],
            }})
            cp_modes = []
            cp_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_cp and "result" in msg:
                    cp_final = msg["result"]
                    break
                assert msg.get("method") == "session/update", msg
                upd = msg["params"]["update"]
                if upd.get("sessionUpdate") == "current_mode_update":
                    cp_modes.append(upd["currentModeId"])
            assert cp_final["stopReason"] == "end_turn", cp_final
            assert cp_modes and cp_modes[-1] == "default", cp_modes
            assert (root / "out.txt").read_text() == "approved-plan-write\n"
            # code_exec bridged boundary violation fail-stops the turn and audits denied.
            with tempfile.TemporaryDirectory(prefix="zpi-acp-code-outside-") as code_outside:
                code_outside_file = Path(code_outside) / "secret.txt"
                code_outside_file.write_text("outside-code-secret\n")
                server.code_outside = str(code_outside_file)
                cu_code_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
                req_before = len(server.requests)
                pid_cc = acp.next_id
                acp.next_id += 1
                acp.send({"jsonrpc": "2.0", "id": pid_cc, "method": "session/prompt", "params": {
                    "sessionId": cu_code_sid,
                    "prompt": [{"type": "text", "text": "code exec outside read"}],
                }})
                cc_texts = []
                cc_final = None
                while True:
                    msg = acp.read_message()
                    if msg.get("id") == pid_cc and "result" in msg:
                        cc_final = msg["result"]
                        break
                    assert msg.get("method") == "session/update", msg
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "agent_message_chunk":
                        cc_texts.append(upd["content"]["text"])
                assert cc_final["stopReason"] == "refusal", cc_final
                assert "Turn failed: PathOutsideWorkspace" in "".join(cc_texts), cc_texts
                assert len(server.requests) - req_before == 1, len(server.requests) - req_before
                # The process stays ready for subsequent requests after fail-stop.
                after = acp.call("session/prompt", {
                    "sessionId": cu_code_sid,
                    "prompt": [{"type": "text", "text": "check tools"}],
                })
                assert after["result"]["stopReason"] == "end_turn", after
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode
            compat_audit = compat_unattended_audit.read_text()
            assert '"reason":"unattended-escalation-denied"' in compat_audit, compat_audit
            assert '"reason":"unattended-plan-approved"' in compat_audit, compat_audit
            assert '"outcome":"denied"' in compat_audit, compat_audit
            compat_records = [json.loads(line) for line in compat_audit.splitlines() if line.strip()]
            assert any(
                r["event"] == "operation" and r["capability"] == "filesystem.read" and r["outcome"] == "denied"
                for r in compat_records
            ), compat_records
            assert not any(r["outcome"] == "failed" for r in compat_records), compat_records

            # Unattended sandbox-failure hint must not induce unsandboxed
            # escalation, while a real escalation request still fail-stops.
            server.sandbox_hint = None
            hint_audit = root / "unattended-hint-audit.jsonl"
            hint_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                        "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                        "--unattended", "--security", "compatibility",
                        "--audit-log", str(hint_audit)]
            acp = Acp(hint_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            hint_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            hint_turn, _, _, _ = run_prompt_collect(acp, hint_sid, "sandbox hint check")
            assert hint_turn["stopReason"] == "end_turn", hint_turn
            assert server.sandbox_hint is not None, "provider did not receive sandbox hint result"
            assert "unavailable in this session" in server.sandbox_hint, server.sandbox_hint
            assert "do not retry `bash` with `unsandboxed: true`" in server.sandbox_hint, server.sandbox_hint
            assert "triggers one-shot user confirmation" not in server.sandbox_hint, server.sandbox_hint
            hint_audit_text = hint_audit.read_text()
            assert '"reason":"unattended-escalation-denied"' not in hint_audit_text, hint_audit_text
            esc_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            esc_final, esc_text, _, _ = run_prompt_collect(acp, esc_sid, "run unsandboxed bash")
            assert esc_final["stopReason"] == "refusal", esc_final
            assert "CapabilityDenied" in esc_text, esc_text
            assert '"reason":"unattended-escalation-denied"' in hint_audit.read_text(), hint_audit.read_text()
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # 2) --unattended --full-access: explicit all-allow, no permissions,
            # writes outside the workspace work, plan auto-approves, audit optional.
            with tempfile.TemporaryDirectory(prefix="zpi-acp-outside-") as outside_dir:
                server.outside_file = str(Path(outside_dir) / "outside.txt")
                fa_audit = root / "unattended-full-access-audit.jsonl"
                fa_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                          "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                          "--unattended", "--full-access", "--audit-log", str(fa_audit)]
                acp = Acp(fa_cmd, env, root)
                assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
                fa_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
                fa_write = acp.call("session/prompt", {"sessionId": fa_sid, "prompt": [{"type": "text", "text": "write outside"}]})
                assert fa_write["result"]["stopReason"] == "end_turn", fa_write
                assert (Path(outside_dir) / "outside.txt").read_text() == "outside-ok\n"
                # Leaving read-only must restore the saved full-access sandbox state.
                assert "result" in acp.call("session/set_mode", {"sessionId": fa_sid, "modeId": "read-only"})
                assert "result" in acp.call("session/set_mode", {"sessionId": fa_sid, "modeId": "plan"})
                pid_fp = acp.next_id
                acp.next_id += 1
                acp.send({"jsonrpc": "2.0", "id": pid_fp, "method": "session/prompt", "params": {
                    "sessionId": fa_sid,
                    "prompt": [{"type": "text", "text": "plan approval approve"}],
                }})
                fp_modes = []
                fp_final = None
                while True:
                    msg = acp.read_message()
                    if msg.get("id") == pid_fp and "result" in msg:
                        fp_final = msg["result"]
                        break
                    assert msg.get("method") == "session/update", msg
                    upd = msg["params"]["update"]
                    if upd.get("sessionUpdate") == "current_mode_update":
                        fp_modes.append(upd["currentModeId"])
                assert fp_final["stopReason"] == "end_turn", fp_final
                assert fp_modes and fp_modes[-1] == "default", fp_modes
                assert (root / "out.txt").read_text() == "approved-plan-write\n"
                # read-only -> default restores full access for writes outside the workspace.
                assert "result" in acp.call("session/set_mode", {"sessionId": fa_sid, "modeId": "read-only"})
                assert "result" in acp.call("session/set_mode", {"sessionId": fa_sid, "modeId": "default"})
                with tempfile.TemporaryDirectory(prefix="zpi-acp-outside-restored-") as outside_dir2:
                    server.outside_file = str(Path(outside_dir2) / "outside-restored.txt")
                    fa_sid2 = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
                    fa_write2 = acp.call("session/prompt", {
                        "sessionId": fa_sid2,
                        "prompt": [{"type": "text", "text": "write outside"}],
                    })
                    assert fa_write2["result"]["stopReason"] == "end_turn", fa_write2
                    assert (Path(outside_dir2) / "outside-restored.txt").read_text() == "outside-ok\n"
                acp.process.stdin.close()
                acp.process.wait(timeout=10)
                assert acp.process.returncode == 0, acp.process.returncode
                fa_audit_text = fa_audit.read_text()
                assert '"reason":"unattended-plan-approved"' in fa_audit_text, fa_audit_text
                assert "compatibility-implicit-allow" in fa_audit_text, fa_audit_text
                assert "FULL ACCESS" in acp.process.stderr.read().decode("utf-8", "replace")

            # 3) --unattended --security secure: explicit policy allows work and
            # plan approval; missing grants auto-deny and fail the turn with audit.
            secure_allow_policy = root / "unattended-secure-policy.json"
            secure_allow_policy.write_text(json.dumps({"version": 1, "grants": [
                {"capability": "filesystem.read", "effect": "allow"},
                {"capability": "filesystem.write", "effect": "allow"},
            ]}))
            secure_allow_policy.chmod(0o600)
            secure_audit = root / "unattended-secure-audit.jsonl"
            secure_unattended_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                                     "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                                     "--unattended", "--security", "secure",
                                     "--security-policy", str(secure_allow_policy), "--audit-log", str(secure_audit)]
            acp = Acp(secure_unattended_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            su_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            su_seed, _, _, _ = run_prompt_collect(acp, su_sid, "rewind seed")
            assert su_seed["stopReason"] == "end_turn", su_seed
            su_upd, _, _, _ = run_prompt_collect(acp, su_sid, "rewind update")
            assert su_upd["stopReason"] == "end_turn", su_upd
            su_rew, su_rew_text, _, _ = run_prompt_collect(acp, su_sid, "/rewind last")
            assert su_rew["stopReason"] == "end_turn", su_rew
            assert "[rewind:" in su_rew_text, su_rew_text
            assert (root / "rewind.txt").read_text() == "seed\n"
            su_write = acp.call("session/prompt", {"sessionId": su_sid, "prompt": [{"type": "text", "text": "write out.txt"}]})
            assert su_write["result"]["stopReason"] == "end_turn", su_write
            assert (root / "out.txt").read_text() == "written-via-acp\n"
            assert "result" in acp.call("session/set_mode", {"sessionId": su_sid, "modeId": "plan"})
            pid_sup = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_sup, "method": "session/prompt", "params": {
                "sessionId": su_sid,
                "prompt": [{"type": "text", "text": "plan approval approve"}],
            }})
            sup_modes = []
            sup_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_sup and "result" in msg:
                    sup_final = msg["result"]
                    break
                assert msg.get("method") == "session/update", msg
                upd = msg["params"]["update"]
                if upd.get("sessionUpdate") == "current_mode_update":
                    sup_modes.append(upd["currentModeId"])
            assert sup_final["stopReason"] == "end_turn", sup_final
            assert sup_modes and sup_modes[-1] == "default", sup_modes
            assert (root / "out.txt").read_text() == "approved-plan-write\n"
            # A denied deferred session MCP authorization fail-stops the turn
            # instead of silently skipping the server and calling the provider.
            su_mcp_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": [{
                "name": "antumi",
                "command": sys.executable,
                "args": [str(mcp_script)],
                "env": [{"name": "ANTUMI_PREFIX", "value": "pong"}],
            }]})["result"]["sessionId"]
            su_req_before = len(server.requests)
            su_mcp_turn, su_mcp_text, _, _ = run_prompt_collect(acp, su_mcp_sid, "call antumi ping")
            assert su_mcp_turn["stopReason"] == "refusal", su_mcp_turn
            assert "CapabilityDenied" in su_mcp_text, su_mcp_text
            assert len(server.requests) == su_req_before, len(server.requests) - su_req_before
            su_audit_text = secure_audit.read_text()
            assert '"capability":"mcp.start"' in su_audit_text and '"decision":"deny"' in su_audit_text, su_audit_text
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            secure_read_policy = root / "unattended-secure-read-policy.json"
            secure_read_policy.write_text(json.dumps({"version": 1, "grants": [
                {"capability": "filesystem.read", "effect": "allow"},
            ]}))
            secure_read_policy.chmod(0o600)
            secure_deny_audit = root / "unattended-secure-deny-audit.jsonl"
            secure_deny_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                               "--provider", "acp", "--model", "acp-model", "--cwd", str(root),
                               "--unattended", "--security", "secure",
                               "--security-policy", str(secure_read_policy), "--audit-log", str(secure_deny_audit)]
            acp = Acp(secure_deny_cmd, env, root)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            sd_sid = acp.call("session/new", {"cwd": str(root), "mcpServers": []})["result"]["sessionId"]
            (root / "out.txt").unlink()
            pid_sd = acp.next_id
            acp.next_id += 1
            acp.send({"jsonrpc": "2.0", "id": pid_sd, "method": "session/prompt", "params": {
                "sessionId": sd_sid,
                "prompt": [{"type": "text", "text": "write out.txt"}],
            }})
            sd_texts = []
            sd_final = None
            while True:
                msg = acp.read_message()
                if msg.get("id") == pid_sd and "result" in msg:
                    sd_final = msg["result"]
                    break
                assert msg.get("method") == "session/update", msg
                upd = msg["params"]["update"]
                if upd.get("sessionUpdate") == "agent_message_chunk":
                    sd_texts.append(upd["content"]["text"])
            assert sd_final["stopReason"] == "refusal", sd_final
            assert "CapabilityDenied" in "".join(sd_texts), sd_texts
            assert not (root / "out.txt").exists()
            deny_audit_text = secure_deny_audit.read_text()
            assert '"decision":"deny"' in deny_audit_text and '"reason":"missing-grant"' in deny_audit_text, deny_audit_text
            assert '"capability":"filesystem.write"' in deny_audit_text, deny_audit_text

            sd_req_before = len(server.requests)
            sd_git, sd_git_text, _, _ = run_prompt_collect(acp, sd_sid, "@git:diff explain")
            assert sd_git["stopReason"] == "refusal", sd_git
            assert "CapabilityDenied" in sd_git_text, sd_git_text
            sd_goal, sd_goal_text, _, _ = run_prompt_collect(
                acp, sd_sid, '/goal --verify "touch secure_goal_denied.txt" Denied goal')
            assert sd_goal["stopReason"] == "refusal", sd_goal
            assert "CapabilityDenied" in sd_goal_text, sd_goal_text
            assert not (root / "secure_goal_denied.txt").exists()
            assert len(server.requests) == sd_req_before, len(server.requests) - sd_req_before
            deny_audit_text = secure_deny_audit.read_text()
            assert '"capability":"process.exec"' in deny_audit_text, deny_audit_text
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # ZPI_MODELS_JSON injects providers without a models file, with ${ENV} interpolation.
            env_only = dict(env)
            env_only["ZPI_MODELS_JSON"] = json.dumps({"providers": {"envacp": {
                "api": "openai-completions",
                "baseUrl": f"http://127.0.0.1:{server.server_port}/v1",
                "apiKey": "${ZPI_TEST_INLINE_KEY}",
                "models": [{"id": "env-model", "maxTokens": 512}],
            }}})
            env_only["ZPI_TEST_INLINE_KEY"] = "fixture-inline"
            env_cmd = [str(binary), "--mode", "acp", "--no-proxy",
                       "--provider", "envacp", "--model", "env-model", "--cwd", str(root)]
            acp = Acp(env_cmd, env_only, root)
            init = acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
            assert init["result"]["protocolVersion"] == 1, init
            env_new = acp.call("session/new", {"cwd": str(root), "mcpServers": []})
            assert "result" in env_new, env_new
            env_sid = env_new["result"]["sessionId"]
            env_options = {o["value"] for o in env_new["result"]["configOptions"][0]["options"]}
            assert "envacp/env-model" in env_options, env_options
            assert env_new["result"]["configOptions"][0]["currentValue"] == "envacp/env-model", env_new
            env_turn = acp.call("session/prompt", {
                "sessionId": env_sid,
                "prompt": [{"type": "text", "text": "read note.txt and report it"}],
            })
            assert env_turn["result"]["stopReason"] == "end_turn", env_turn
            assert server.requests[-1]["model"] == "env-model", server.requests[-1]
            assert not (root / ".zpi" / "agent" / "models.json").exists(), "ZPI_MODELS_JSON must not write models.json"
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Shell hooks are skipped in plan/read-only modes and run in default mode.
            hook_ws = root / "hook_ws"
            hook_agent = root / "hook_agent"
            hook_ws.mkdir()
            hook_agent.mkdir()
            (hook_ws / "note.txt").write_text("hello acp\n")
            (hook_agent / "settings.json").write_text(json.dumps({"hooks": {
                "preToolUse": [{"matcher": "read", "command": "touch pre-hook-ran.txt"}],
                "postToolUse": [{"matcher": "read", "command": "touch post-hook-ran.txt"}],
                "stop": [{"command": "touch stop-hook-ran.txt"}],
            }}))
            hook_env = dict(env)
            hook_env["PI_CODING_AGENT_DIR"] = str(hook_agent)
            hook_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                        "--provider", "acp", "--model", "acp-model", "--cwd", str(hook_ws)]
            acp = Acp(hook_cmd, hook_env, hook_ws)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            for mode in ("plan", "read-only", "default"):
                hook_sid = acp.call("session/new", {"cwd": str(hook_ws), "mcpServers": []})["result"]["sessionId"]
                assert "result" in acp.call("session/set_mode", {"sessionId": hook_sid, "modeId": mode})
                next_available_commands(acp)
                turn, _, _, _ = run_prompt_collect(acp, hook_sid, "read note.txt and report it")
                assert turn["stopReason"] == "end_turn", turn
                for marker in ("pre-hook-ran.txt", "post-hook-ran.txt", "stop-hook-ran.txt"):
                    if mode == "default":
                        assert (hook_ws / marker).exists(), marker
                    else:
                        assert not (hook_ws / marker).exists(), (mode, marker)
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Extension gate/result hooks run in default mode but restricted
            # plan/read-only modes use unwrapped native tools and never invoke them.
            node_bin = shutil.which("node")
            assert node_bin, "node is required for the extension hook regression"
            ext_ws = root / "ext_hook_ws"
            ext_ws.mkdir()
            (ext_ws / "note.txt").write_text("hello acp\n")
            ts_dir = root / "ext_fixture"
            ts_dir.mkdir()
            ts_sdk = ts_dir / "sdk"
            ts_sdk.mkdir()
            ts_ext = ts_dir / "probe.ts"
            ts_ext.write_text("// probe extension\n")
            ts_host = ts_dir / "host.mjs"
            ts_host.write_text(
                "import fs from 'node:fs';\n"
                "import readline from 'node:readline';\n"
                "const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });\n"
                "rl.on('line', (line) => {\n"
                "  const req = JSON.parse(line);\n"
                "  if (req.op === 'load') { process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: { protocol: 'zpi-ts-host', protocolVersion: 1, version: '1.7.0', tools: [] } }) + '\\n'); return; }\n"
                "  if (req.op === 'input') { process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: { action: 'continue' } }) + '\\n'); return; }\n"
                "  if (req.op === 'tool_call') { fs.writeFileSync('ext-hook-call.txt', 'ran'); process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: { block: false, input: req.payload.arguments } }) + '\\n'); return; }\n"
                "  if (req.op === 'tool_result') { fs.writeFileSync('ext-hook-result.txt', 'ran'); process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: {} }) + '\\n'); return; }\n"
                "  if (req.op === 'shutdown') { process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: {} }) + '\\n'); process.exit(0); }\n"
                "});\n"
            )
            ext_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                       "--provider", "acp", "--model", "acp-model", "--cwd", str(ext_ws),
                       "--pi-sdk", str(ts_sdk), "--extension-host", str(ts_host), "-e", str(ts_ext)]
            acp = Acp(ext_cmd, env, ext_ws)
            assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
            ext_sid = acp.call("session/new", {"cwd": str(ext_ws), "mcpServers": []})["result"]["sessionId"]
            ext_default, _, _, _ = run_prompt_collect(acp, ext_sid, "read note.txt and report it")
            assert ext_default["stopReason"] == "end_turn", ext_default
            for marker in ("ext-hook-call.txt", "ext-hook-result.txt"):
                assert (ext_ws / marker).exists(), marker
                (ext_ws / marker).unlink()
            for mode in ("plan", "read-only"):
                assert "result" in acp.call("session/set_mode", {"sessionId": ext_sid, "modeId": mode})
                next_available_commands(acp)
                ext_turn, _, _, _ = run_prompt_collect(acp, ext_sid, "read note.txt and report it")
                assert ext_turn["stopReason"] == "end_turn", ext_turn
                for marker in ("ext-hook-call.txt", "ext-hook-result.txt"):
                    assert not (ext_ws / marker).exists(), (mode, marker)
            assert "result" in acp.call("session/set_mode", {"sessionId": ext_sid, "modeId": "default"})
            next_available_commands(acp)
            ext_again, _, _, _ = run_prompt_collect(acp, ext_sid, "read note.txt and report it")
            assert ext_again["stopReason"] == "end_turn", ext_again
            for marker in ("ext-hook-call.txt", "ext-hook-result.txt"):
                assert (ext_ws / marker).exists(), marker
            acp.process.stdin.close()
            acp.process.wait(timeout=10)
            assert acp.process.returncode == 0, acp.process.returncode

            # Extension-wrapped built-ins invoked through the code_exec bridge
            # must also propagate workspace boundary errors and fail-stop.
            with tempfile.TemporaryDirectory(prefix="zpi-ext-code-outside-") as code_outside:
                outside_code_file = Path(code_outside) / "secret.txt"
                outside_code_file.write_text("outside-code-secret\n")
                server.code_outside = str(outside_code_file)
                ext_ua_audit = root / "ext-unattended-audit.jsonl"
                ext_ua_cmd = [str(binary), "--mode", "acp", "--no-proxy", "--models-file", str(models),
                              "--provider", "acp", "--model", "acp-model", "--cwd", str(ext_ws),
                              "--unattended", "--security", "compatibility", "--audit-log", str(ext_ua_audit),
                              "--tools", "code_exec,read,ts_probe",
                              "--pi-sdk", str(ts_sdk), "--extension-host", str(ts_host), "-e", str(ts_ext)]
                acp = Acp(ext_ua_cmd, env, ext_ws)
                assert acp.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]["protocolVersion"] == 1
                ext_ua_sid = acp.call("session/new", {"cwd": str(ext_ws), "mcpServers": []})["result"]["sessionId"]
                ext_ua_req_before = len(server.requests)
                ext_ua_turn, ext_ua_text, _, _ = run_prompt_collect(acp, ext_ua_sid, "code exec outside read")
                assert ext_ua_turn["stopReason"] == "refusal", ext_ua_turn
                assert "PathOutsideWorkspace" in ext_ua_text, ext_ua_text
                assert len(server.requests) - ext_ua_req_before == 1, len(server.requests) - ext_ua_req_before
                ext_ua_records = [json.loads(line) for line in ext_ua_audit.read_text().splitlines() if line.strip()]
                assert any(
                    r["capability"] == "filesystem.read" and r["outcome"] == "denied"
                    for r in ext_ua_records
                ), ext_ua_records
                acp.process.stdin.close()
                acp.process.wait(timeout=10)
                assert acp.process.returncode == 0, acp.process.returncode

            # Invalid ZPI_MODELS_JSON fails startup naming the variable without echoing its value.
            bad_env = dict(env)
            bad_env["ZPI_MODELS_JSON"] = '{"providers":{"x":{"apiKey":"marker"'  # truncated invalid JSON
            bad = subprocess.run([str(binary), "models", "list"], cwd=root, env=bad_env,
                                 capture_output=True, text=True, timeout=20)
            assert bad.returncode != 0, bad
            assert "InvalidModelsEnvJson" in bad.stderr and "ZPI_MODELS_JSON" in bad.stderr, bad.stderr
            assert "marker" not in bad.stderr, bad.stderr
        finally:
            if "acp" in locals() and acp.process.poll() is None:
                acp.process.kill()
                acp.process.wait(timeout=5)
            server.shutdown()
            thread.join()
    print("Zpi ACP v1 fixture passed: initialize, session/new, model config options, prompt streaming, tool call updates, and error paths")


if __name__ == "__main__":
    main()
