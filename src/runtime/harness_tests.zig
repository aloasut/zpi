//! Integration unit tests for `Harness`.
const std = @import("std");
const zpi = @import("zpi");
const harness_mod = @import("harness.zig");
const Harness = harness_mod.Harness;
const Event = harness_mod.Event;
const Api = harness_mod.Api;
const checkpoint = harness_mod.checkpoint;
const plan_tools = harness_mod.plan_tools;
const recent_session = @import("recent_session");
const agent = zpi.agent;

test "harness runs prompt against loopback HTTP server without TTY and tracks stats/thinking/tree" {
    const FakeServer = struct {
        listener: *std.Io.net.Server,
        io: std.Io,
        fn serve(self: *@This()) void {
            const stream = self.listener.accept(self.io) catch return;
            defer stream.close(self.io);
            var read_buf: [4096]u8 = undefined;
            var reader = stream.reader(self.io, &read_buf);
            var line_buf: [4096]u8 = undefined;
            var content_len: usize = 0;
            while (true) {
                const line = reader.interface.takeDelimiter('\n') catch return orelse return;
                const trimmed = std.mem.trimEnd(u8, line, "\r");
                if (trimmed.len == 0) break;
                if (std.ascii.startsWithIgnoreCase(trimmed, "content-length:")) {
                    content_len = std.fmt.parseInt(usize, std.mem.trim(u8, trimmed["content-length:".len..], " \t"), 10) catch 0;
                }
            }
            if (content_len > 0 and content_len <= line_buf.len) {
                reader.interface.readSliceAll(line_buf[0..content_len]) catch return;
            }
            const body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"harness ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            var resp_buf: [512]u8 = undefined;
            const header = std.fmt.bufPrint(&resp_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{body.len}) catch return;
            var write_buf: [512]u8 = undefined;
            var writer = stream.writer(self.io, &write_buf);
            writer.interface.writeAll(header) catch return;
            writer.interface.writeAll(body) catch return;
            writer.interface.flush() catch {};
        }
    };

    const a = std.testing.allocator;
    const io = std.testing.io;
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var server = FakeServer{ .listener = &listener, .io = io };
    var thread = try std.Thread.spawn(.{}, FakeServer.serve, .{&server});
    defer thread.join();

    const endpoint = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/v1", .{port});
    defer a.free(endpoint);

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();

    const Capture = struct {
        deltas: usize = 0,
        settled: usize = 0,
        fn emit(ctx: *anyopaque, event: Event) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            switch (event) {
                .agent => |ev| switch (ev) {
                    .provider => |pev| if (pev == .text_delta) {
                        self.deltas += 1;
                    },
                    .settled => self.settled += 1,
                    else => {},
                },
                else => {},
            }
        }
    };
    var cap = Capture{};

    const h = try Harness.create(a, io, &env, .{
        .host_cwd = ".",
        .provider = "openai",
        .model = "gpt-4o-mini",
        .endpoint = endpoint,
        .api_key = "test-key",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, .{ .context = &cap, .emit = Capture.emit });
    defer h.deinit();

    const res = try h.submit("hello harness");
    try std.testing.expect(!res.handled);
    try std.testing.expectEqualStrings("harness ok", res.final_text);
    try std.testing.expectEqual(@as(usize, 1), cap.deltas);
    try std.testing.expectEqual(@as(usize, 1), cap.settled);

    try std.testing.expectEqual(zpi.model.ThinkingLevel.high, try h.setThinking("high"));
    try std.testing.expectEqual(zpi.model.ThinkingLevel.xhigh, try h.cycleThinking());
    try std.testing.expectEqual(zpi.model.ThinkingLevel.max, try h.cycleThinking());
    try std.testing.expectEqual(zpi.model.ThinkingLevel.off, try h.cycleThinking());
    _ = try h.setThinking("high");
    const stats = try h.sessionStats();
    try std.testing.expectEqual(@as(usize, 2), stats.total_messages);
    try std.testing.expectEqual(@as(usize, 1), stats.user_messages);
    try std.testing.expectEqual(@as(usize, 1), stats.assistant_messages);
    try std.testing.expect(stats.context_tokens_estimate > 0);

    const switched_arg = try a.dupe(u8, "anthropic/claude-sonnet-4-5:medium");
    _ = try h.switchModel(switched_arg);
    @memset(switched_arg, 'X');
    a.free(switched_arg);
    const after_switch = h.statusSummary();
    try std.testing.expectEqualStrings("anthropic", after_switch.provider);
    try std.testing.expectEqualStrings("claude-sonnet-4-5", after_switch.model);
    try std.testing.expectEqual(zpi.model.ThinkingLevel.medium, after_switch.thinking_level);
}

test "harness lists and resumes sessions in session_dir without mutating state on error" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const host = try std.process.currentPathAlloc(io, a);
    defer a.free(host);
    const dir = try std.fs.path.resolveAlloc(a, &.{ host, ".zig-cache", "tmp", &tmp.sub_path });
    defer a.free(dir);

    const audit_path = try std.fs.path.join(a, &.{ dir, "audit.jsonl" });
    defer a.free(audit_path);
    const s1_path = try std.fs.path.join(a, &.{ dir, "s1.jsonl" });
    defer a.free(s1_path);
    const s2_path = try std.fs.path.join(a, &.{ dir, "s2.jsonl" });
    defer a.free(s2_path);

    {
        var s1 = try zpi.session.Store.create(a, io, s1_path, dir);
        defer s1.deinit();
        _ = try s1.appendMessage(.{ .role = .system, .content = &.{.{ .text = "sys" }} });
        _ = try s1.appendMessage(.{ .role = .user, .content = &.{.{ .text = "session one prompt" }} });
        _ = try s1.appendMessage(.{ .role = .assistant, .content = &.{.{ .text = "session one answer" }} });
    }
    {
        var s2 = try zpi.session.Store.create(a, io, s2_path, dir);
        defer s2.deinit();
        _ = try s2.appendMessage(.{ .role = .system, .content = &.{.{ .text = "sys" }} });
        _ = try s2.appendMessage(.{ .role = .user, .content = &.{.{ .text = "session two prompt" }} });
    }

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = dir,
        .session = s1_path,
        .session_dir = dir,
        .security_mode = .secure,
        .sandbox_mode = .off,
        .audit_log = audit_path,
        .allow_capabilities = &.{.process_exec},
        .request_capabilities = &.{.filesystem_write},
        .session_capabilities = &.{.clipboard_write},
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    const listed = try h.listSessions(a);
    defer recent_session.freeList(a, listed);
    try std.testing.expectEqual(@as(usize, 2), listed.len);

    const initial_grant = try h.authorizeClipboard();
    try std.testing.expectEqual(zpi.security.PolicySource.session, initial_grant.result.policy_source);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    h.audit_sink.allocator = failing.allocator();
    const failed_authorization = h.authorize(.filesystem_write, .builtin_tool, .path, null);
    h.audit_sink.allocator = a;
    try std.testing.expectError(error.OutOfMemory, failed_authorization);
    const once = try h.authorize(.filesystem_write, .builtin_tool, .path, null);
    try std.testing.expect(once.result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.request, once.result.policy_source);
    try std.testing.expectEqual(@as(?u64, 2), once.event_id);
    try std.testing.expect(!(try h.authorize(.filesystem_write, .builtin_tool, .path, null)).result.allowed());
    try std.testing.expect(initial_grant.result.allowed());
    // Resuming an already-active session succeeds without hitting self-lock.
    _ = try h.resumeSession(s1_path);
    try std.testing.expectEqual(@as(usize, 2), (try h.sessionStats()).total_messages);

    // Resuming a missing session fails closed and preserves active s1 state.
    try std.testing.expectError(error.FileNotFound, h.resumeSession("missing.jsonl"));
    try std.testing.expectEqualStrings(s1_path, (try h.sessionStats()).file_path.?);

    try std.testing.expect((try h.authorizeClipboard()).result.allowed());

    // Resuming s2 switches store and runtime cleanly and expires session grants.
    _ = try h.resumeSession(s2_path);
    const stats2 = try h.sessionStats();
    try std.testing.expectEqualStrings(s2_path, stats2.file_path.?);
    try std.testing.expectEqual(@as(usize, 1), stats2.total_messages);
    const expired_grant = try h.authorizeClipboard();
    try std.testing.expect(!expired_grant.result.allowed());
    // Record a terminal result after the scope that authorized it has expired.
    try h.auditOutcome(.allowed, initial_grant);
    const invocation_grant = try h.authorize(.process_exec, .system, .command, null);
    try std.testing.expect(invocation_grant.result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.invocation, invocation_grant.result.policy_source);

    const canceled_path = try std.fs.path.join(a, &.{ dir, "canceled-shell-effect" });
    defer a.free(canceled_path);
    const canceled_command = try std.fmt.allocPrint(a, "touch '{s}'", .{canceled_path});
    defer a.free(canceled_command);
    var interrupt = try zpi.model.Interrupt.init();
    defer interrupt.deinit(io);
    interrupt.trigger();
    try std.testing.expectError(error.Canceled, h.executeUserShell(a, canceled_command, interrupt.cancel()));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, canceled_path, .{}));

    h.grants[0].effect = .deny;
    const denied_path = try std.fs.path.join(a, &.{ dir, "denied-shell-effect" });
    defer a.free(denied_path);
    const denied_command = try std.fmt.allocPrint(a, "touch '{s}'", .{denied_path});
    defer a.free(denied_command);
    try std.testing.expectError(error.CapabilityDenied, h.executeUserShell(a, denied_command, null));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, denied_path, .{}));
    h.grants[0].effect = .allow;

    const failed = try h.executeUserShell(a, "exit 7", null);
    defer a.free(failed.text);
    try std.testing.expect(failed.is_error);
    const succeeded = try h.executeUserShell(a, "true", null);
    defer a.free(succeeded.text);
    try std.testing.expect(!succeeded.is_error);

    const security_audit = try std.Io.Dir.cwd().readFileAlloc(io, audit_path, a, .limited(64 * 1024));
    defer a.free(security_audit);
    const audit_run_id = try std.fmt.allocPrint(a, "{x}", .{&h.audit_sink.run_id});
    defer a.free(audit_run_id);
    const initial_event_number: i64 = @intCast(initial_grant.event_id.?);
    const denied_event_number: i64 = @intCast(expired_grant.event_id.?);
    var audit_lines = std.mem.splitScalar(u8, security_audit, '\n');
    var session_authorization_found = false;
    var session_operation_found = false;
    while (audit_lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const value = parsed.value;
        const event_id = value.object.get("eventId").?.integer;
        const parent_id = value.object.get("parentId").?;
        const event = value.object.get("event").?.string;
        const run_id = value.object.get("runId").?.string;
        if (std.mem.eql(u8, run_id, audit_run_id) and std.mem.eql(u8, event, "authorization") and event_id == initial_event_number) {
            try std.testing.expectEqualStrings("session", value.object.get("policySource").?.string);
            session_authorization_found = true;
        } else if (std.mem.eql(u8, run_id, audit_run_id) and std.mem.eql(u8, event, "operation") and parent_id == .integer and parent_id.integer == initial_event_number) {
            try std.testing.expectEqualStrings("session", value.object.get("policySource").?.string);
            try std.testing.expectEqualStrings("allowed", value.object.get("outcome").?.string);
            try std.testing.expectEqualStrings("allow", value.object.get("decision").?.string);
            try std.testing.expectEqualStrings("clipboard.write", value.object.get("capability").?.string);
            try std.testing.expect(event_id > denied_event_number);
            session_operation_found = true;
        }
        if (parent_id == .integer) try std.testing.expect(parent_id.integer != denied_event_number);
    }
    try std.testing.expect(session_authorization_found);
    try std.testing.expect(session_operation_found);
    try std.testing.expect(std.mem.indexOf(u8, security_audit, "\"outcome\":\"cancelled\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, security_audit, "\"reason\":\"explicit-deny\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, security_audit, "\"outcome\":\"failed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, security_audit, "\"outcome\":\"allowed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, security_audit, canceled_path) == null);
    try std.testing.expect(std.mem.indexOf(u8, security_audit, denied_path) == null);

    // Exiting a fresh Harness without any non-system conversation record must
    // not leave an empty .jsonl file on disk.
    const empty_path = try std.fs.path.join(a, &.{ dir, "unused-empty.jsonl" });
    defer a.free(empty_path);
    {
        const unused = try Harness.create(a, io, &env, .{
            .host_cwd = dir,
            .session = empty_path,
            .session_dir = dir,
            .no_tools = true,
            .no_skills = true,
            .no_prompt_templates = true,
        }, null);
        defer unused.deinit();
    }
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, empty_path, .{}));

    // Steering queue push/drain/pop preserve FIFO order and trimming.
    try h.pushSteering("   ");
    try std.testing.expectEqual(@as(usize, 0), h.steeringCount());
    try h.pushSteering("  first steer  ");
    try h.pushSteering("second steer");
    try std.testing.expectEqual(@as(usize, 2), h.steeringCount());
    const popped = (try Harness.popSteeringErased(h, a)).?;
    defer a.free(popped);
    try std.testing.expectEqualStrings("first steer", popped);
    try std.testing.expectEqual(@as(usize, 1), h.steeringCount());
    const drained = try h.drainSteering(a);
    defer {
        for (drained) |item| a.free(item);
        a.free(drained);
    }
    try std.testing.expectEqual(@as(usize, 1), drained.len);
    try std.testing.expectEqualStrings("second steer", drained[0]);
    try std.testing.expectEqual(@as(usize, 0), h.steeringCount());
}

test "new session revokes its grants without restoring consumed grants" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir);
    const audit_path = try std.fs.path.join(a, &.{ dir, "audit.jsonl" });
    defer a.free(audit_path);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();

    const h = try Harness.create(a, io, &env, .{
        .host_cwd = dir,
        .session_dir = dir,
        .security_mode = .secure,
        .audit_log = audit_path,
        .request_capabilities = &.{.clipboard_write},
        .session_capabilities = &.{.process_exec},
        .allow_capabilities = &.{.filesystem_read},
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();
    try std.testing.expect((try h.authorizeClipboard()).result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.session, (try h.authorize(.process_exec, .system, .command, null)).result.policy_source);
    _ = try h.newSession();
    try std.testing.expect(!(try h.authorizeClipboard()).result.allowed());
    try std.testing.expect(!(try h.authorize(.process_exec, .system, .command, null)).result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.invocation, (try h.authorize(.filesystem_read, .builtin_tool, .path, null)).result.policy_source);
}

test "phase 1: target rules, one-time interactive approvals/denials, and headless audit records" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir);
    const ws = try std.fs.path.join(a, &.{ dir, "ws" });
    defer a.free(ws);
    try std.Io.Dir.cwd().createDirPath(io, ws);
    const audit_path = try std.fs.path.join(a, &.{ dir, "phase1-audit.jsonl" });
    defer a.free(audit_path);
    const policy_path = try std.fs.path.join(a, &.{ dir, "phase1-policy.json" });
    defer a.free(policy_path);

    const policy_json = try a.print(
        \\{{"version":1,"grants":[
        \\  {{"capability":"filesystem.write","effect":"allow","target":{{"kind":"path","value":"{s}","match":"subtree"}}}},
        \\  {{"capability":"process.exec","effect":"allow","target":{{"kind":"command","value":"git","match":"prefix"}}}},
        \\  {{"capability":"network.connect","effect":"allow","target":{{"kind":"url","value":"https://api.example.com","match":"origin"}}}}
        \\]}}
    , .{ws});
    defer a.free(policy_json);
    {
        const f = try std.Io.Dir.cwd().createFile(io, policy_path, .{ .exclusive = true, .permissions = try @import("platform").filesystem.privatePermissions() });
        defer f.close(io);
        try @import("platform").filesystem.restrictPrivate(f);
        try f.writeStreamingAll(io, policy_json);
    }

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = ws,
        .session_dir = dir,
        .security_mode = .secure,
        .security_policy_file = policy_path,
        .audit_log = audit_path,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    // Persistent target-scoped rules allow matching path, command, and URL origin.
    const ws_file = try std.fs.path.join(a, &.{ ws, "ok.txt" });
    defer a.free(ws_file);
    try std.testing.expect((try h.authorizeTarget(.filesystem_write, .builtin_tool, .path, ws_file, null)).result.allowed());
    try std.testing.expect((try h.authorizeTarget(.process_exec, .builtin_tool, .command, "git status", null)).result.allowed());
    try std.testing.expect((try h.authorizeTarget(.network_connect, .builtin_tool, .url, "https://api.example.com/v1", null)).result.allowed());

    // Headless (approval == null) fails closed on non-matching targets.
    const headless_denied = try h.authorizeTarget(.process_exec, .builtin_tool, .command, "curl https://evil.test", null);
    try std.testing.expect(!headless_denied.result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.validation, headless_denied.result.policy_source);
    try std.testing.expectEqualStrings("missing-grant", headless_denied.result.reason);

    // Interactive one-time approval: approve once, then deny next time (does not persist).
    const PromptStub = struct {
        next: zpi.security.ApprovalOutcome = .approved,
        calls: usize = 0,
        fn approve(raw: ?*anyopaque, _: zpi.security.Request) anyerror!zpi.security.ApprovalOutcome {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.calls += 1;
            return self.next;
        }
    };
    var stub: PromptStub = .{ .next = .approved };
    h.approval = PromptStub.approve;
    h.approval_context = &stub;

    const approved_once = try h.authorizeTarget(.process_exec, .builtin_tool, .command, "echo once", null);
    try std.testing.expect(approved_once.result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.approval, approved_once.result.policy_source);
    try std.testing.expectEqualStrings("interactive-approval", approved_once.result.reason);

    stub.next = .denied;
    const denied_once = try h.authorizeTarget(.process_exec, .builtin_tool, .command, "echo once", null);
    try std.testing.expect(!denied_once.result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.approval, denied_once.result.policy_source);
    try std.testing.expectEqualStrings("interactive-denial", denied_once.result.reason);
    try std.testing.expectEqual(@as(usize, 2), stub.calls);

    // Audit log records every approval and denial without leaking raw paths, commands, or URLs.
    const audit_bytes = try std.Io.Dir.cwd().readFileAlloc(io, audit_path, a, .limited(64 * 1024));
    defer a.free(audit_bytes);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "\"reason\":\"interactive-approval\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "\"reason\":\"interactive-denial\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "\"reason\":\"missing-grant\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "\"policySource\":\"approval\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "evil.test") == null);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "echo once") == null);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, ws_file) == null);

    // Dynamic session grant activates for the current session and expires on newSession().
    h.approval = null;
    try h.addSessionGrant(.clipboard_write);
    const dynamic_allowed = try h.authorizeClipboard();
    try std.testing.expect(dynamic_allowed.result.allowed());
    try std.testing.expectEqual(zpi.security.PolicySource.session, dynamic_allowed.result.policy_source);
    h.expireSessionGrants();
    const dynamic_expired = try h.authorizeClipboard();
    try std.testing.expect(!dynamic_expired.result.allowed());
    // Adding a new session grant after expiry does not resurrect previously expired grants.
    try h.addSessionGrant(.filesystem_read);
    try std.testing.expect((try h.authorize(.filesystem_read, .builtin_tool, .path, null)).result.allowed());
    try std.testing.expect(!(try h.authorizeClipboard()).result.allowed());
}

test "harness tiered routing fails over on primary 503 and routes compaction to compaction tier model" {
    const FakeRouterServer = struct {
        listener: *std.Io.net.Server,
        io: std.Io,
        stop: std.atomic.Value(bool) = .init(false),
        saw_primary: std.atomic.Value(usize) = .init(0),
        saw_fallback: std.atomic.Value(usize) = .init(0),
        saw_compactor: std.atomic.Value(usize) = .init(0),

        fn serve(self: *@This()) void {
            var handled: usize = 0;
            while (handled < 3 and !self.stop.load(.acquire)) : (handled += 1) {
                const stream = self.listener.accept(self.io) catch return;
                defer stream.close(self.io);
                if (self.stop.load(.acquire)) return;
                var read_buf: [8192]u8 = undefined;
                var reader = stream.reader(self.io, &read_buf);
                var body_buf: [16384]u8 = undefined;
                var content_len: usize = 0;
                while (true) {
                    const line = reader.interface.takeDelimiter('\n') catch return orelse return;
                    const trimmed = std.mem.trimEnd(u8, line, "\r");
                    if (trimmed.len == 0) break;
                    if (std.ascii.startsWithIgnoreCase(trimmed, "content-length:")) {
                        content_len = std.fmt.parseInt(usize, std.mem.trim(u8, trimmed["content-length:".len..], " \t"), 10) catch 0;
                    }
                }
                const read_len = @min(content_len, body_buf.len);
                if (read_len > 0) {
                    reader.interface.readSliceAll(body_buf[0..read_len]) catch return;
                }
                const req_body = body_buf[0..read_len];
                var write_buf: [1024]u8 = undefined;
                var writer = stream.writer(self.io, &write_buf);

                if (std.mem.indexOf(u8, req_body, "\"primary-model\"") != null) {
                    _ = self.saw_primary.fetchAdd(1, .monotonic);
                    const err_body = "{\"error\":{\"message\":\"upstream overloaded\"}}";
                    var hdr_buf: [256]u8 = undefined;
                    const hdr = std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{err_body.len}) catch return;
                    writer.interface.writeAll(hdr) catch return;
                    writer.interface.writeAll(err_body) catch return;
                    writer.interface.flush() catch {};
                } else if (std.mem.indexOf(u8, req_body, "\"fallback-model\"") != null) {
                    _ = self.saw_fallback.fetchAdd(1, .monotonic);
                    const ok_body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"served by fallback\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    var hdr_buf: [256]u8 = undefined;
                    const hdr = std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ok_body.len}) catch return;
                    writer.interface.writeAll(hdr) catch return;
                    writer.interface.writeAll(ok_body) catch return;
                    writer.interface.flush() catch {};
                } else if (std.mem.indexOf(u8, req_body, "\"compactor-mini\"") != null) {
                    _ = self.saw_compactor.fetchAdd(1, .monotonic);
                    const comp_body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"## Goal\\nCompacted by mini tier\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    var hdr_buf: [256]u8 = undefined;
                    const hdr = std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{comp_body.len}) catch return;
                    writer.interface.writeAll(hdr) catch return;
                    writer.interface.writeAll(comp_body) catch return;
                    writer.interface.flush() catch {};
                } else {
                    break;
                }
            }
        }
    };

    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var server = FakeRouterServer{ .listener = &listener, .io = io };
    var thread = try std.Thread.spawn(.{}, FakeRouterServer.serve, .{&server});
    defer thread.join();
    defer {
        server.stop.store(true, .release);
        if (std.Io.net.IpAddress.parse("127.0.0.1", port)) |wake_addr| {
            if (wake_addr.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
    }

    const models_path = try std.fs.path.join(a, &.{ root, "models.json" });
    defer a.free(models_path);
    const models_json = try a.print(
        \\{{
        \\  "providers": {{
        \\    "mock": {{
        \\      "api": "openai-completions",
        \\      "baseUrl": "http://127.0.0.1:{d}/v1",
        \\      "apiKey": "test-key",
        \\      "models": [
        \\        {{ "id": "primary-model", "contextWindow": 32768 }},
        \\        {{ "id": "fallback-model", "contextWindow": 32768 }},
        \\        {{ "id": "compactor-mini", "contextWindow": 32768 }}
        \\      ]
        \\    }}
        \\  }}
        \\}}
    , .{port});
    defer a.free(models_json);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = models_path, .data = models_json });

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();

    const fallbacks = [_][]const u8{"mock/fallback-model"};
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .models_file = models_path,
        .provider = "mock",
        .model = "primary-model",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
        .settings = .{
            .retry = .{ .enabled = false, .max_retries = 0 },
            .routing = .{
                .compaction = "mock/compactor-mini",
                .fallbacks = &fallbacks,
            },
        },
    }, null);
    defer h.deinit();

    // 1. Primary returns 503 -> falls back to mock/fallback-model cleanly.
    const res = try h.submit("hello routed");
    try std.testing.expectEqualStrings("served by fallback", res.final_text);
    try std.testing.expectEqual(@as(usize, 1), server.saw_primary.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), server.saw_fallback.load(.monotonic));

    // 2. Manual compaction routes summarization to mock/compactor-mini.
    const compacted = try h.compact("");
    try std.testing.expect(compacted);
    try std.testing.expectEqual(@as(usize, 1), server.saw_compactor.load(.monotonic));
    const comp_stats = h.compactionUsageSummary();
    try std.testing.expectEqual(@as(usize, 1), comp_stats.requests);
    try std.testing.expect(comp_stats.mixed_models);
}

test "harness rewind --branch rejects unknown leaf BEFORE mutating workspace files" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    const target_file = try std.fs.path.join(a, &.{ root, "keep.txt" });
    defer a.free(target_file);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "original\n" });

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "test-key",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    // Seed a checkpoint referencing a non-existent conversation leaf.
    try h.checkpoints.beginTurn(a, "Edit keep", "ffffffffffffffff");
    try h.checkpoints.recordBeforeWrite(a, io, root, "keep.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "modified\n" });
    h.checkpoints.commitTurn(a);

    try std.testing.expectError(error.UnknownSessionEntry, h.rewind(a, "1 --branch"));
    const after = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(1024));
    defer a.free(after);
    try std.testing.expectEqualStrings("modified\n", after);
}

test "R3-7 SessionUsageTracker locks per-request pricing across model switches and Harness tracks session_generation on active resume" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Per-request pricing: Model A (Anthropic, expensive) followed by switch to Model B (OpenAI, cheap)
    // must NEVER reprice Model A's tokens or recalculate Model A's Anthropic total_tokens.
    var tracker: harness_mod.SessionUsageTracker = .{};
    const expensive_anthropic: harness_mod.ModelCost = .{
        .input = 3.0,
        .output = 15.0,
        .cache_read = 0.3,
        .cache_write = 3.75,
    };
    const cheap_openai: harness_mod.ModelCost = .{
        .input = 0.1,
        .output = 0.4,
        .cache_read = 0.025,
    };

    tracker.beginRequest("anthropic", "claude-sonnet", "anthropic", "claude-sonnet", .anthropic_messages, expensive_anthropic);
    tracker.updateActiveUsage(.{ .input_tokens = 1_000_000, .output_tokens = 100_000, .cache_read_tokens = 500_000 });
    tracker.flushActive();

    // Switch primary model to openai/gpt-4.1-mini BEFORE making another request:
    // Model A cost must stay exact ($3.00 + $1.50 + $0.15 = $4.65) and Anthropic total_tokens = 1,600,000.
    const snap_switched = tracker.snapshot("openai", "gpt-4.1-mini", .openai_completions);
    try std.testing.expect(snap_switched.primary_differs_from_current);
    try std.testing.expectEqual(@as(u64, 1_600_000), snap_switched.primary.total_tokens);
    try std.testing.expectApproxEqAbs(@as(f64, 4.65), snap_switched.primary.estimated_usd, 1e-6);

    // Second request on Model B adds ONLY Model B's cost ($0.10 + $0.04 = $0.14) and OpenAI total_tokens (1,100,000).
    tracker.beginRequest("openai", "gpt-4.1-mini", "openai", "gpt-4.1-mini", .openai_completions, cheap_openai);
    tracker.updateActiveUsage(.{ .input_tokens = 1_000_000, .output_tokens = 100_000 });
    const snap_both = tracker.snapshot("openai", "gpt-4.1-mini", .openai_completions);
    try std.testing.expect(snap_both.primary.mixed_models);
    try std.testing.expectEqual(@as(u64, 2_700_000), snap_both.primary.total_tokens);
    try std.testing.expectApproxEqAbs(@as(f64, 4.79), snap_both.primary.estimated_usd, 1e-6);

    // 2. Resuming the already-active session does NOT bump session_generation (preserving adapter + harness totals),
    // whereas creating a new session or resuming a different session DOES bump session_generation.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const s1_path = try std.fs.path.join(a, &.{ root, "s1.jsonl" });
    defer a.free(s1_path);
    const s2_path = try std.fs.path.join(a, &.{ root, "s2.jsonl" });
    defer a.free(s2_path);
    {
        var st1 = try zpi.session.Store.create(a, io, s1_path, root);
        defer st1.deinit();
        _ = try st1.appendMessage(.{ .role = .user, .content = &.{.{ .text = "hi s1" }} });
        var st2 = try zpi.session.Store.create(a, io, s2_path, root);
        defer st2.deinit();
        _ = try st2.appendMessage(.{ .role = .user, .content = &.{.{ .text = "hi s2" }} });
    }

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session = s1_path,
        .session_dir = root,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "test-key",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    const gen0 = h.session_generation;
    _ = try h.resumeSession(s1_path);
    try std.testing.expectEqual(gen0, h.session_generation);

    _ = try h.resumeSession(s2_path);
    try std.testing.expect(h.session_generation != gen0);
    const gen1 = h.session_generation;
    _ = try h.newSession();
    try std.testing.expect(h.session_generation != gen1);

    // R4-6: Stale background subagent usage from an earlier session generation MUST NOT charge the new session.
    h.recordSubagentUsageForGeneration(gen0, h.selection, .{ .input_tokens = 999, .output_tokens = 111 }, 1);
    try std.testing.expectEqual(@as(usize, 0), h.subagentUsageSummary().requests);
    try std.testing.expectEqual(@as(u64, 0), h.subagentUsageSummary().usage.input_tokens);

    h.recordSubagentUsageForGeneration(h.currentSessionGeneration(), h.selection, .{ .input_tokens = 250, .output_tokens = 50 }, 1);
    try std.testing.expectEqual(@as(usize, 1), h.subagentUsageSummary().requests);
    try std.testing.expectEqual(@as(u64, 250), h.subagentUsageSummary().usage.input_tokens);

    // R4-3: If branch commit fails (canceled right before commit), rewind --branch compensates workspace
    // files back to their pre-rewind state so disk and conversation remain consistent.
    const r3_file = try std.fs.path.join(a, &.{ root, "sync.txt" });
    defer a.free(r3_file);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = r3_file, .data = "before-edit\n" });
    const leaf1 = try h.store.appendMessage(.{ .role = .user, .content = &.{.{ .text = "turn 1" }} });
    _ = try h.store.appendMessage(.{ .role = .assistant, .content = &.{.{ .text = "reply 1" }} });
    try h.checkpoints.beginTurn(a, "Edit sync", leaf1);
    try h.checkpoints.recordBeforeWrite(a, io, root, "sync.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = r3_file, .data = "after-edit\n" });
    h.checkpoints.commitTurn(a);

    var interrupt = try zpi.model.Interrupt.init();
    defer interrupt.deinit(io);
    h.runtime.cancel = interrupt.cancel();
    interrupt.trigger();
    try std.testing.expectError(error.Canceled, h.rewind(a, "1 --branch"));
    const disk_after_cancel = try std.Io.Dir.cwd().readFileAlloc(io, r3_file, a, .limited(1024));
    defer a.free(disk_after_cancel);
    try std.testing.expectEqualStrings("after-edit\n", disk_after_cancel);
}

test "newSession and switching sessions via resumeSession clear todo_store while same-session resume keeps it" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cwd = try std.process.currentPathAlloc(io, a);
    defer a.free(cwd);
    const root = try std.fs.path.resolveAlloc(a, &.{ cwd, ".zig-cache", "tmp", &tmp.sub_path });
    defer a.free(root);

    const s1_path = try std.fs.path.join(a, &.{ root, "todo-s1.jsonl" });
    defer a.free(s1_path);
    const s2_path = try std.fs.path.join(a, &.{ root, "todo-s2.jsonl" });
    defer a.free(s2_path);
    {
        var st1 = try zpi.session.Store.create(a, io, s1_path, root);
        defer st1.deinit();
        _ = try st1.appendMessage(.{ .role = .user, .content = &.{.{ .text = "session 1" }} });
        var st2 = try zpi.session.Store.create(a, io, s2_path, root);
        defer st2.deinit();
        _ = try st2.appendMessage(.{ .role = .user, .content = &.{.{ .text = "session 2" }} });
    }

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session_dir = root,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "test-key",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    var parsed = try std.json.parseFromSlice(std.json.Value, a,
        \\[{"content":"finish refactor","status":"in_progress"}]
    , .{});
    defer parsed.deinit();

    // 1. Fresh pending_create session with plugin_count > 0 hits the actual early-return
    // fast path (session_generation unchanged) and must still clear todo_store.
    try std.testing.expect(h.store.pending_create);
    const gen_before = h.currentSessionGeneration();
    h.plugin_count = 1;
    defer h.plugin_count = 0;
    try h.todo_store.replaceFromValue(io, a, parsed.value);
    var footer_buf: [96]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), h.todoCount());
    try std.testing.expect(h.formatTodoFooter(&footer_buf).len > 0);
    _ = try h.newSession();
    h.plugin_count = 0;
    try std.testing.expectEqual(gen_before, h.currentSessionGeneration());
    try std.testing.expectEqual(@as(usize, 0), h.todoCount());
    try std.testing.expectEqual(@as(usize, 0), h.formatTodoFooter(&footer_buf).len);

    // 2. Non-pending session: `/new` clears todo_store.
    _ = try h.resumeSession(s1_path);
    try h.todo_store.replaceFromValue(io, a, parsed.value);
    try std.testing.expectEqual(@as(usize, 1), h.todoCount());
    _ = try h.newSession();
    try std.testing.expectEqual(@as(usize, 0), h.todoCount());
    try std.testing.expectEqual(@as(usize, 0), h.formatTodoFooter(&footer_buf).len);

    // 3. Resuming the SAME active session keeps todo_store; switching to a DIFFERENT session clears it.
    _ = try h.resumeSession(s1_path);
    try h.todo_store.replaceFromValue(io, a, parsed.value);
    _ = try h.resumeSession(s1_path);
    try std.testing.expectEqual(@as(usize, 1), h.todoCount());
    _ = try h.resumeSession(s2_path);
    try std.testing.expectEqual(@as(usize, 0), h.todoCount());
    try std.testing.expectEqual(@as(usize, 0), h.formatTodoFooter(&footer_buf).len);
}

test "switchModel resets implicit defaultThinkingLevel on unconfigured models but preserves explicit thinking" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cwd = try std.process.currentPathAlloc(io, a);
    defer a.free(cwd);
    const root = try std.fs.path.resolveAlloc(a, &.{ cwd, ".zig-cache", "tmp", &tmp.sub_path });
    defer a.free(root);
    const models_path = try std.fs.path.join(a, &.{ root, "models.json" });
    defer a.free(models_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = models_path,
        .data =
        \\{"providers":{"fixture":{"api":"openai-completions","baseUrl":"http://127.0.0.1/v1","apiKey":"k","models":[{"id":"thinker","defaultThinkingLevel":"max"},{"id":"plain"}]}}}
        ,
    });

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session_dir = root,
        .models_file = models_path,
        .provider = "fixture",
        .model = "thinker",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try std.testing.expectEqual(zpi.model.ThinkingLevel.max, h.thinking_level);
    try std.testing.expect(!h.explicit_thinking);

    // Switching to an unconfigured model drops the previous model's implicit default.
    _ = try h.switchModel("fixture/plain");
    try std.testing.expectEqual(zpi.model.ThinkingLevel.off, h.thinking_level);

    // Switching back picks up thinker's implicit default again.
    _ = try h.switchModel("fixture/thinker");
    try std.testing.expectEqual(zpi.model.ThinkingLevel.max, h.thinking_level);

    // Once the user sets an explicit level, switching preserves it.
    _ = try h.setThinking("high");
    try std.testing.expect(h.explicit_thinking);
    _ = try h.switchModel("fixture/plain");
    try std.testing.expectEqual(zpi.model.ThinkingLevel.high, h.thinking_level);
    const snap = h.snapshotModelConfig();
    try std.testing.expectEqual(zpi.model.ThinkingLevel.high, snap.thinking_level);
    try std.testing.expect(snap.explicit_thinking);
    try std.testing.expectEqualStrings("plain", snap.selection.model);

    // Startup `--session <A> --model B` must not inherit A's implicit defaultThinkingLevel,
    // while an explicitly saved thinking level IS preserved across `--model B`.
    const implicit_sess = try std.fs.path.join(a, &.{ root, "implicit-think.jsonl" });
    defer a.free(implicit_sess);
    {
        var st = try zpi.session.Store.create(a, io, implicit_sess, root);
        defer st.deinit();
        try st.setSessionConfig(.{
            .provider = "fixture",
            .model = "thinker",
            .thinking = .max,
            .explicit_thinking = false,
        });
        _ = try st.appendMessage(.{ .role = .user, .content = &.{.{ .text = "hi" }} });
    }
    const h_override = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session = implicit_sess,
        .session_dir = root,
        .models_file = models_path,
        .provider = "fixture",
        .model = "plain",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h_override.deinit();
    try std.testing.expectEqual(zpi.model.ThinkingLevel.off, h_override.thinking_level);
    try std.testing.expect(!h_override.explicit_thinking);

    const explicit_sess = try std.fs.path.join(a, &.{ root, "explicit-think.jsonl" });
    defer a.free(explicit_sess);
    {
        var st = try zpi.session.Store.create(a, io, explicit_sess, root);
        defer st.deinit();
        try st.setSessionConfig(.{
            .provider = "fixture",
            .model = "thinker",
            .thinking = .high,
            .explicit_thinking = true,
        });
        _ = try st.appendMessage(.{ .role = .user, .content = &.{.{ .text = "hi" }} });
    }
    const h_explicit = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session = explicit_sess,
        .session_dir = root,
        .models_file = models_path,
        .provider = "fixture",
        .model = "plain",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h_explicit.deinit();
    try std.testing.expectEqual(zpi.model.ThinkingLevel.high, h_explicit.thinking_level);
    try std.testing.expect(h_explicit.explicit_thinking);
}

test "turn_error still fires after turn_started when reconcile fails with SessionCommitFailed" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cwd = try std.process.currentPathAlloc(io, a);
    defer a.free(cwd);
    const root = try std.fs.path.resolveAlloc(a, &.{ cwd, ".zig-cache", "tmp", &tmp.sub_path });
    defer a.free(root);

    const Recorder = struct {
        started: usize = 0,
        errors: usize = 0,
        last_err: ?anyerror = null,
        fn emit(ctx: *anyopaque, event: Event) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            switch (event) {
                .turn_started => self.started += 1,
                .turn_error => |err| {
                    self.errors += 1;
                    self.last_err = err;
                },
                else => {},
            }
        }
    };
    const FailingProvider = struct {
        runtime: *agent.Agent,
        fn run(ctx: *anyopaque, _: std.mem.Allocator, _: []const zpi.model.Message, _: []const zpi.model.ToolDefinition, _: zpi.model.EventSink) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.runtime.commit_failed = true;
            return error.ProviderHttpError;
        }
    };

    var rec: Recorder = .{};
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session_dir = root,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "test-key",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, .{ .context = &rec, .emit = Recorder.emit });
    defer h.deinit();

    var failing = FailingProvider{ .runtime = &h.runtime };
    h.runtime.provider = .{ .context = &failing, .run_fn = FailingProvider.run };
    h.runtime.retry.enabled = false;

    const err = h.submit("trigger commit failure");
    try std.testing.expectError(error.SessionCommitFailed, err);
    try std.testing.expectEqual(@as(usize, 1), rec.started);
    try std.testing.expectEqual(@as(usize, 1), rec.errors);
    try std.testing.expectEqual(@as(?anyerror, error.SessionCommitFailed), rec.last_err);
}

test "session modes expose distinct tool sets and keep exit_plan in plan mode only" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = ".",
        .provider = "openai",
        .model = "gpt-4o-mini",
        .endpoint = "http://127.0.0.1:1/v1",
        .api_key = "test-key",
        .no_proxy = true,
        .no_session = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    const has = struct {
        fn tool(tools: []const agent.Tool, name: []const u8) bool {
            for (tools) |t| if (std.mem.eql(u8, t.definition.name, name)) return true;
            return false;
        }
    }.tool;

    try std.testing.expectEqual(harness_mod.SessionMode.default, h.session_mode);
    try std.testing.expect(has(h.runtime.tools, "write"));
    try std.testing.expect(has(h.runtime.tools, "edit"));
    try std.testing.expect(has(h.runtime.tools, "bash"));
    try std.testing.expect(has(h.runtime.tools, "todo"));
    try std.testing.expect(!has(h.runtime.tools, "exit_plan"));

    try h.setSessionMode(.plan);
    try std.testing.expect(h.isPlanMode());
    try std.testing.expect(has(h.runtime.tools, "read"));
    try std.testing.expect(has(h.runtime.tools, "grep"));
    try std.testing.expect(has(h.runtime.tools, "web_fetch"));
    try std.testing.expect(has(h.runtime.tools, "todo"));
    try std.testing.expect(has(h.runtime.tools, "ask_user"));
    // exit_plan needs an approval callback (ACP registers one per prompt).
    try std.testing.expect(!has(h.runtime.tools, "exit_plan"));
    try std.testing.expect(!has(h.runtime.tools, "write"));
    try std.testing.expect(!has(h.runtime.tools, "bash"));
    try std.testing.expect(!has(h.runtime.tools, "subagent"));
    try std.testing.expect(!has(h.runtime.tools, "code_exec"));

    const ApproveStub = struct {
        fn approve(_: ?*anyopaque, _: []const u8, _: std.mem.Allocator, _: ?zpi.model.Cancel) anyerror!plan_tools.PlanApprovalOutcome {
            return .rejected;
        }
    };
    h.setPlanApprovalCallback(null, ApproveStub.approve);
    try std.testing.expect(has(h.runtime.tools, "exit_plan"));
    try std.testing.expect(!has(h.runtime.tools, "write"));
    h.setPlanApprovalCallback(null, null);
    try std.testing.expect(!has(h.runtime.tools, "exit_plan"));

    var unmatched_arena = std.heap.ArenaAllocator.init(a);
    defer unmatched_arena.deinit();
    const unmatched = try h.unmatchedToolPatterns(unmatched_arena.allocator(), "exit_plan");
    try std.testing.expectEqual(@as(usize, 0), unmatched.len);

    try h.setSessionMode(.read_only);
    try std.testing.expect(h.isReadOnlyMode());
    try std.testing.expect(has(h.runtime.tools, "read"));
    try std.testing.expect(has(h.runtime.tools, "grep"));
    try std.testing.expect(has(h.runtime.tools, "find"));
    try std.testing.expect(has(h.runtime.tools, "ls"));
    try std.testing.expect(has(h.runtime.tools, "web_fetch"));
    try std.testing.expect(has(h.runtime.tools, "web_search"));
    try std.testing.expect(!has(h.runtime.tools, "todo"));
    try std.testing.expect(!has(h.runtime.tools, "ask_user"));
    try std.testing.expect(!has(h.runtime.tools, "exit_plan"));
    try std.testing.expect(!has(h.runtime.tools, "write"));
    try std.testing.expect(!has(h.runtime.tools, "edit"));
    try std.testing.expect(!has(h.runtime.tools, "bash"));
    try std.testing.expect(!has(h.runtime.tools, "subagent"));
    try std.testing.expect(!has(h.runtime.tools, "code_exec"));

    try h.setPlanMode(false);
    try std.testing.expectEqual(harness_mod.SessionMode.default, h.session_mode);
    try std.testing.expect(has(h.runtime.tools, "write"));
    try std.testing.expect(has(h.runtime.tools, "bash"));
    try std.testing.expect(!has(h.runtime.tools, "exit_plan"));
}

test "unattended startup validation allows explicit full access and rejects missing sandbox or secure policy" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();

    const base: harness_mod.Options = .{
        .host_cwd = dir,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .endpoint = "http://127.0.0.1:1/v1",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    };
    var secure_no_policy = base;
    secure_no_policy.unattended = true;
    secure_no_policy.security_mode = .secure;
    secure_no_policy.audit_log = "unused-audit.jsonl";
    try std.testing.expectError(error.UnattendedRequiresSecurityPolicy, Harness.create(a, io, &env, secure_no_policy, null));

    var compat_no_sandbox = base;
    compat_no_sandbox.unattended = true;
    compat_no_sandbox.sandbox_mode = .off;
    try std.testing.expectError(error.UnattendedRequiresSandbox, Harness.create(a, io, &env, compat_no_sandbox, null));

    var conflicting_full = base;
    conflicting_full.unattended = true;
    conflicting_full.full_access = true;
    conflicting_full.security_mode = .secure;
    conflicting_full.audit_log = "unused-audit.jsonl";
    try std.testing.expectError(error.ConflictingFullAccessOptions, Harness.create(a, io, &env, conflicting_full, null));
}

test "unattended full access sets fail-stop, auto-approves plan exit, and audits auto decisions" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();

    // Compatibility unattended without audit still arms fail-stop in the
    // compatibility early-return path (no security callbacks configured).
    const silent = try Harness.create(a, io, &env, .{
        .host_cwd = dir,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .endpoint = "http://127.0.0.1:1/v1",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
        .unattended = true,
        .full_access = true,
        .sandbox_mode = .off,
        .env_isolation = .inherit,
    }, null);
    defer silent.deinit();
    try std.testing.expect(silent.unattended and silent.full_access);
    try std.testing.expect(silent.runtime.fail_stop_on_denial);
    try std.testing.expectEqual(zpi.sandbox.Mode.off, silent.sandbox.mode);
    try std.testing.expect(silent.exit_plan_ctx.approve_fn != null);
    try std.testing.expect(silent.tool_set.runtime_ctx.request_unsandboxed_bash != null);

    const audit_path = try std.fs.path.join(a, &.{ dir, "unattended-audit.jsonl" });
    defer a.free(audit_path);
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = dir,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .endpoint = "http://127.0.0.1:1/v1",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_skills = true,
        .no_prompt_templates = true,
        .unattended = true,
        .full_access = true,
        .sandbox_mode = .off,
        .env_isolation = .inherit,
        .audit_log = audit_path,
    }, null);
    defer h.deinit();
    try std.testing.expect(h.runtime.fail_stop_on_denial);

    // exit_plan in unattended mode auto-approves and leaves Plan Mode.
    try h.setSessionMode(.plan);
    var exit_plan_tool: ?agent.Tool = null;
    for (h.runtime.tools) |tool| {
        if (std.mem.eql(u8, tool.definition.name, "exit_plan")) exit_plan_tool = tool;
    }
    const plan_tool = exit_plan_tool orelse return error.MissingExitPlanTool;
    var args = try std.json.parseFromSlice(std.json.Value, a, "{\"plan\":\"ship it\"}", .{});
    defer args.deinit();
    const tool_ctx: agent.ToolContext = .{ .allocator = a, .io = io, .cwd = dir };
    const plan_result = try plan_tool.execute(plan_tool.context, tool_ctx, args.value);
    try std.testing.expect(!plan_result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, plan_result.text, "Plan approved") != null);
    try std.testing.expectEqual(harness_mod.SessionMode.default, h.session_mode);

    // Escalation attempts auto-deny and return CapabilityDenied for fail-stop.
    try std.testing.expectError(error.CapabilityDenied, h.denyUnattendedEscalation());

    const audit = try std.Io.Dir.cwd().readFileAlloc(io, audit_path, a, .limited(64 * 1024));
    defer a.free(audit);
    var lines = std.mem.splitScalar(u8, audit, '\n');
    var plan_seen = false;
    var escalation_seen = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const reason = obj.get("reason").?.string;
        if (std.mem.eql(u8, reason, "unattended-plan-approved")) {
            plan_seen = true;
            try std.testing.expectEqualStrings("authorization", obj.get("event").?.string);
            try std.testing.expectEqualStrings("allow", obj.get("decision").?.string);
            try std.testing.expectEqualStrings("system", obj.get("policySource").?.string);
            try std.testing.expectEqualStrings("filesystem.read", obj.get("capability").?.string);
        } else if (std.mem.eql(u8, reason, "unattended-escalation-denied")) {
            escalation_seen = true;
            try std.testing.expectEqualStrings("authorization", obj.get("event").?.string);
            try std.testing.expectEqualStrings("deny", obj.get("decision").?.string);
            try std.testing.expectEqualStrings("denied", obj.get("outcome").?.string);
            try std.testing.expectEqualStrings("process.exec", obj.get("capability").?.string);
        }
    }
    try std.testing.expect(plan_seen);
    try std.testing.expect(escalation_seen);
}

test "unattended full access restores sandbox after leaving read-only mode" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir);
    var outside_tmp = std.testing.tmpDir(.{});
    defer outside_tmp.cleanup();
    const outside_dir = try outside_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(outside_dir);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();

    const h = try Harness.create(a, io, &env, .{
        .host_cwd = dir,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .endpoint = "http://127.0.0.1:1/v1",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_skills = true,
        .no_prompt_templates = true,
        .unattended = true,
        .full_access = true,
        .sandbox_mode = .off,
        .env_isolation = .inherit,
    }, null);
    defer h.deinit();

    const backend_available = if (zpi.sandbox.detectBackend(io, .auto)) |_| true else |_| false;
    try h.setSessionMode(.read_only);
    try std.testing.expect(h.isReadOnlyMode());
    if (backend_available) {
        try std.testing.expectEqual(zpi.sandbox.Mode.read_only, h.sandbox.mode);
        try std.testing.expect(!h.full_access);
    }
    try h.setSessionMode(.plan);
    try std.testing.expect(h.isPlanMode());
    try std.testing.expectEqual(zpi.sandbox.Mode.off, h.sandbox.mode);
    try std.testing.expect(h.full_access);
    try h.setSessionMode(.default);
    try std.testing.expectEqual(harness_mod.SessionMode.default, h.session_mode);
    try std.testing.expectEqual(zpi.sandbox.Mode.off, h.sandbox.mode);
    try std.testing.expect(h.full_access);

    var write_tool: ?agent.Tool = null;
    var saw_bash = false;
    for (h.runtime.tools) |tool| {
        if (std.mem.eql(u8, tool.definition.name, "write")) write_tool = tool;
        if (std.mem.eql(u8, tool.definition.name, "bash")) saw_bash = true;
    }
    try std.testing.expect(saw_bash);
    const tool = write_tool orelse return error.MissingWriteTool;
    const outside_path = try std.fs.path.join(a, &.{ outside_dir, "restored.txt" });
    defer a.free(outside_path);
    var tool_arena = std.heap.ArenaAllocator.init(a);
    defer tool_arena.deinit();
    const ta = tool_arena.allocator();
    const args_json = try std.fmt.allocPrint(ta, "{{\"path\":{f},\"content\":\"restored\"}}", .{std.json.fmt(outside_path, .{})});
    var args = try std.json.parseFromSlice(std.json.Value, ta, args_json, .{});
    defer args.deinit();
    const res = try tool.execute(tool.context, .{ .allocator = ta, .io = io, .cwd = dir }, args.value);
    try std.testing.expect(!res.is_error);
    const written = try std.Io.Dir.cwd().readFileAlloc(io, outside_path, a, .limited(64));
    defer a.free(written);
    try std.testing.expectEqualStrings("restored", written);
}

test "plan and read-only modes block host-side mutations while allowing read-only commands" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const target_file = try std.fs.path.join(a, &.{ root, "rewind.txt" });
    defer a.free(target_file);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "before\n" });

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .sandbox_mode = .off,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try h.checkpoints.beginTurn(a, "Edit rewind", null);
    try h.checkpoints.recordBeforeWrite(a, io, root, "rewind.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "after\n" });
    h.checkpoints.commitTurn(a);

    var scratch_arena = std.heap.ArenaAllocator.init(a);
    defer scratch_arena.deinit();
    const scratch = scratch_arena.allocator();

    // Default mode expands @git refs, runs shell, and can rewind.
    const expanded = (try h.preparePrompt(scratch, "@git:diff check", "test")).?;
    try std.testing.expect(std.mem.indexOf(u8, expanded, "<git-diff") != null);

    try h.setSessionMode(.plan);
    try std.testing.expectError(error.HostCommandBlockedByMode, h.gitDiff(a, ""));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.rewind(a, "last"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.rewind(a, "1"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.rewind(a, "last --branch"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.executeUserShell(a, "touch plan_shell.txt", null));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.submit("/goal --verify \"touch plan_goal.txt\" Plan goal"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.exportMarkdown(a, "plan-export.md"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.runPluginCommand(a, "missing", "", null, null));
    const list = try h.rewind(a, "list");
    defer a.free(list);
    try std.testing.expect(std.mem.indexOf(u8, list, "File Checkpoints") != null);
    const diff = try h.rewind(a, "diff");
    defer a.free(diff);
    try std.testing.expect(diff.len > 0);
    const after_plan = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(after_plan);
    try std.testing.expectEqualStrings("after\n", after_plan);
    const plan_prepared = (try h.preparePrompt(scratch, "@git:diff and @git:staged check", "test")).?;
    try std.testing.expectEqualStrings("@git:diff and @git:staged check", plan_prepared);
    const goal_status = try h.submit("/goal status");
    try std.testing.expect(std.mem.indexOf(u8, goal_status.final_text, "No active or recent goal") != null);
    try std.testing.expectError(error.HostCommandBlockedByMode, h.runJobsCommand(a, "run touch plan_jobs.txt"));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "plan_shell.txt", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "plan_goal.txt", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "plan_jobs.txt", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "plan-export.md", .{}));

    try h.setSessionMode(.read_only);
    try std.testing.expectError(error.HostCommandBlockedByMode, h.gitDiff(a, ""));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.rewind(a, "last"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.runJobsCommand(a, "run touch ro_jobs.txt"));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.executeUserShell(a, "touch ro_shell.txt", null));
    try std.testing.expectError(error.HostCommandBlockedByMode, h.submit("/goal --verify \"touch ro_goal.txt\" RO goal"));
    const ro_list = try h.rewind(a, "list");
    defer a.free(ro_list);
    try std.testing.expect(std.mem.indexOf(u8, ro_list, "File Checkpoints") != null);
    const ro_diff = try h.rewind(a, "diff");
    defer a.free(ro_diff);
    const ro_prepared = (try h.preparePrompt(scratch, "@git:diff check", "test")).?;
    try std.testing.expectEqualStrings("@git:diff check", ro_prepared);
    const after_ro = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(after_ro);
    try std.testing.expectEqualStrings("after\n", after_ro);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "ro_jobs.txt", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "ro_shell.txt", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "ro_goal.txt", .{}));

    // Default still runs git diff and rewinds normally.
    try h.setSessionMode(.default);
    const default_diff = try h.gitDiff(a, "");
    defer a.free(default_diff);
    const msg = try h.rewind(a, "last");
    defer a.free(msg);
    try std.testing.expect(std.mem.indexOf(u8, msg, "[rewind:") != null);
    const restored = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(restored);
    try std.testing.expectEqualStrings("before\n", restored);
}

test "secure mode gates rewind and goal host commands with filesystem.write and process.exec and audits denials" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const target_file = try std.fs.path.join(a, &.{ root, "rewind.txt" });
    defer a.free(target_file);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "before\n" });
    const audit_path = try std.fs.path.join(a, &.{ root, "secure-audit.jsonl" });
    defer a.free(audit_path);

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .sandbox_mode = .off,
        .security_mode = .secure,
        .audit_log = audit_path,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try h.checkpoints.beginTurn(a, "Edit rewind", null);
    try h.checkpoints.recordBeforeWrite(a, io, root, "rewind.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "after\n" });
    h.checkpoints.commitTurn(a);

    try std.testing.expectError(error.CapabilityDenied, h.rewind(a, "last"));
    try std.testing.expectError(error.CapabilityDenied, h.submit("/goal --verify \"touch secure_goal.txt\" Secure goal"));
    const unchanged = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(unchanged);
    try std.testing.expectEqualStrings("after\n", unchanged);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, "secure_goal.txt", .{}));
    // Read-only checkpoint queries stay available in secure mode.
    const list = try h.rewind(a, "list");
    defer a.free(list);
    try std.testing.expect(std.mem.indexOf(u8, list, "File Checkpoints") != null);

    const audit = try std.Io.Dir.cwd().readFileAlloc(io, audit_path, a, .limited(64 * 1024));
    defer a.free(audit);
    try std.testing.expect(std.mem.indexOf(u8, audit, "\"capability\":\"filesystem.write\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit, "\"capability\":\"process.exec\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit, "\"decision\":\"deny\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit, "\"reason\":\"missing-grant\"") != null);

    // Explicit filesystem.write grant allows secure rewind.
    const allowed_audit_path = try std.fs.path.join(a, &.{ root, "secure-allowed-audit.jsonl" });
    defer a.free(allowed_audit_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "before\n" });
    const allowed = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .sandbox_mode = .off,
        .security_mode = .secure,
        .audit_log = allowed_audit_path,
        .allow_capabilities = &.{.filesystem_write},
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer allowed.deinit();
    try allowed.checkpoints.beginTurn(a, "Edit rewind allowed", null);
    try allowed.checkpoints.recordBeforeWrite(a, io, root, "rewind.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "after\n" });
    allowed.checkpoints.commitTurn(a);
    const rewind_msg = try allowed.rewind(a, "last");
    defer a.free(rewind_msg);
    try std.testing.expect(std.mem.indexOf(u8, rewind_msg, "[rewind:") != null);
    const restored = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(restored);
    try std.testing.expectEqualStrings("before\n", restored);
    const allowed_audit = try std.Io.Dir.cwd().readFileAlloc(io, allowed_audit_path, a, .limited(64 * 1024));
    defer a.free(allowed_audit);
    try std.testing.expect(std.mem.indexOf(u8, allowed_audit, "\"capability\":\"filesystem.write\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, allowed_audit, "\"decision\":\"allow\"") != null);
}

test "plan/read-only whitelists and code bridge only trust builtin tools" {
    const Stub = struct {
        fn run(_: ?*anyopaque, _: agent.ToolContext, _: std.json.Value) anyerror!agent.ToolResult {
            return .{ .text = "" };
        }
    };
    const ext_web_fetch: agent.Tool = .{
        .definition = .{ .name = "web_fetch", .description = "ext", .parameters = .null },
        .capability = .extension_load,
        .source = .typescript,
        .read_only_concurrent = true,
        .execute = Stub.run,
    };
    try std.testing.expect(!Harness.isPlanModeSafeTool(ext_web_fetch));
    try std.testing.expect(!Harness.isReadOnlyModeSafeTool(ext_web_fetch));
    const ext_todo: agent.Tool = .{
        .definition = .{ .name = "todo", .description = "ext", .parameters = .null },
        .capability = .extension_load,
        .source = .typescript,
        .execute = Stub.run,
    };
    try std.testing.expect(!Harness.isPlanModeSafeTool(ext_todo));
    const ext_exit_plan: agent.Tool = .{
        .definition = .{ .name = "exit_plan", .description = "ext", .parameters = .null },
        .capability = .extension_load,
        .source = .typescript,
        .execute = Stub.run,
    };
    try std.testing.expect(!Harness.isPlanModeSafeTool(ext_exit_plan));
    const ext_read: agent.Tool = .{
        .definition = .{ .name = "read", .description = "ext", .parameters = .null },
        .capability = .extension_load,
        .source = .typescript,
        .read_only_concurrent = true,
        .execute = Stub.run,
    };
    try std.testing.expect(!Harness.isPlanModeSafeTool(ext_read));
    try std.testing.expect(!Harness.isReadOnlyModeSafeTool(ext_read));
    try std.testing.expect(!zpi.code_mode.isBridgeAllowedTool(ext_read));

    const builtin_web_fetch: agent.Tool = .{
        .definition = .{ .name = "web_fetch", .description = "builtin", .parameters = .null },
        .capability = .network_connect,
        .source = .builtin_tool,
        .builtin = true,
        .execute = Stub.run,
    };
    try std.testing.expect(Harness.isPlanModeSafeTool(builtin_web_fetch));
    try std.testing.expect(Harness.isReadOnlyModeSafeTool(builtin_web_fetch));
    const wrapped_builtin: agent.Tool = .{
        .definition = .{ .name = "read", .description = "wrapped", .parameters = .null },
        .capability = .filesystem_read,
        .source = .builtin_tool,
        .builtin = true,
        .read_only_concurrent = true,
        .execute = zpi.extension_tools.Entry.execute,
    };
    try std.testing.expect(!Harness.isPlanModeSafeTool(wrapped_builtin));
    try std.testing.expect(!Harness.isReadOnlyModeSafeTool(wrapped_builtin));
    const builtin_read: agent.Tool = .{
        .definition = .{ .name = "read", .description = "builtin", .parameters = .null },
        .capability = .filesystem_read,
        .source = .builtin_tool,
        .builtin = true,
        .read_only_concurrent = true,
        .execute = Stub.run,
    };
    try std.testing.expect(Harness.isPlanModeSafeTool(builtin_read));
    try std.testing.expect(Harness.isReadOnlyModeSafeTool(builtin_read));
    try std.testing.expect(zpi.code_mode.isBridgeAllowedTool(builtin_read));
    const mcp_read: agent.Tool = .{
        .definition = .{ .name = "mcp__srv__read", .description = "mcp", .parameters = .null },
        .capability = .mcp_start,
        .source = .mcp,
        .execute = Stub.run,
    };
    try std.testing.expect(zpi.code_mode.isBridgeAllowedTool(mcp_read));
    try std.testing.expect(!Harness.isPlanModeSafeTool(mcp_read));
    try std.testing.expect(!Harness.isReadOnlyModeSafeTool(mcp_read));
}

test "secure rewind authorizes every canonical target path and an explicit deny blocks all writes" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const secret_dir = try std.fs.path.join(a, &.{ root, "secret" });
    defer a.free(secret_dir);
    try std.Io.Dir.cwd().createDirPath(io, secret_dir);
    const keep_path = try std.fs.path.join(a, &.{ root, "keep.txt" });
    defer a.free(keep_path);
    const secret_path = try std.fs.path.join(a, &.{ secret_dir, "data.txt" });
    defer a.free(secret_path);
    const secret_new_path = try std.fs.path.join(a, &.{ secret_dir, "new.txt" });
    defer a.free(secret_new_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = keep_path, .data = "keep-before\n" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = secret_path, .data = "secret-before\n" });

    const policy_json = try std.fmt.allocPrint(a,
        \\{{"version":1,"grants":[
        \\  {{"capability":"filesystem.write","effect":"allow","target":{{"kind":"path","value":"{s}","match":"subtree"}}}},
        \\  {{"capability":"filesystem.write","effect":"deny","target":{{"kind":"path","value":"{s}","match":"subtree"}}}}
        \\]}}
    , .{ root, secret_dir });
    defer a.free(policy_json);
    const policy_path = try std.fs.path.join(a, &.{ root, "deny-policy.json" });
    defer a.free(policy_path);
    {
        const f = try std.Io.Dir.cwd().createFile(io, policy_path, .{ .exclusive = true, .permissions = try @import("platform").filesystem.privatePermissions() });
        defer f.close(io);
        try @import("platform").filesystem.restrictPrivate(f);
        try f.writeStreamingAll(io, policy_json);
    }
    const audit_path = try std.fs.path.join(a, &.{ root, "deny-audit.jsonl" });
    defer a.free(audit_path);

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .sandbox_mode = .off,
        .security_mode = .secure,
        .security_policy_file = policy_path,
        .audit_log = audit_path,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try h.checkpoints.beginTurn(a, "Edit keep and secret", null);
    try h.checkpoints.recordBeforeWrite(a, io, root, "keep.txt");
    try h.checkpoints.recordBeforeWrite(a, io, root, "secret/data.txt");
    try h.checkpoints.recordBeforeWrite(a, io, root, "secret/new.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = keep_path, .data = "keep-after\n" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = secret_path, .data = "secret-after\n" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = secret_new_path, .data = "created\n" });
    h.checkpoints.commitTurn(a);

    try std.testing.expectError(error.CapabilityDenied, h.rewind(a, "last"));
    const keep_after = try std.Io.Dir.cwd().readFileAlloc(io, keep_path, a, .limited(64));
    defer a.free(keep_after);
    try std.testing.expectEqualStrings("keep-after\n", keep_after);
    const secret_after = try std.Io.Dir.cwd().readFileAlloc(io, secret_path, a, .limited(64));
    defer a.free(secret_after);
    try std.testing.expectEqualStrings("secret-after\n", secret_after);
    const new_after = try std.Io.Dir.cwd().readFileAlloc(io, secret_new_path, a, .limited(64));
    defer a.free(new_after);
    try std.testing.expectEqualStrings("created\n", new_after);
    const audit = try std.Io.Dir.cwd().readFileAlloc(io, audit_path, a, .limited(64 * 1024));
    defer a.free(audit);
    try std.testing.expect(std.mem.indexOf(u8, audit, "\"capability\":\"filesystem.write\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit, "\"reason\":\"explicit-deny\"") != null);
}

test "secure rewind canonicalizes a symlinked workspace root for path authorization" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(base);
    const real_ws = try std.fs.path.join(a, &.{ base, "real-ws" });
    defer a.free(real_ws);
    try std.Io.Dir.cwd().createDirPath(io, real_ws);
    const link_ws = try std.fs.path.join(a, &.{ base, "link-ws" });
    defer a.free(link_ws);
    try std.Io.Dir.cwd().symLink(io, real_ws, link_ws, .{ .is_directory = true });
    const file_path = try std.fs.path.join(a, &.{ real_ws, "note.txt" });
    defer a.free(file_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = file_path, .data = "before\n" });

    const policy_json = try std.fmt.allocPrint(a,
        \\{{"version":1,"grants":[
        \\  {{"capability":"filesystem.write","effect":"allow","target":{{"kind":"path","value":"{s}","match":"subtree"}}}}
        \\]}}
    , .{real_ws});
    defer a.free(policy_json);
    const policy_path = try std.fs.path.join(a, &.{ base, "symlink-policy.json" });
    defer a.free(policy_path);
    {
        const f = try std.Io.Dir.cwd().createFile(io, policy_path, .{ .exclusive = true, .permissions = try @import("platform").filesystem.privatePermissions() });
        defer f.close(io);
        try @import("platform").filesystem.restrictPrivate(f);
        try f.writeStreamingAll(io, policy_json);
    }
    const audit_path = try std.fs.path.join(a, &.{ base, "symlink-audit.jsonl" });
    defer a.free(audit_path);

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = link_ws,
        .sandbox_mode = .off,
        .security_mode = .secure,
        .security_policy_file = policy_path,
        .audit_log = audit_path,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try h.checkpoints.beginTurn(a, "Edit through symlink", null);
    try h.checkpoints.recordBeforeWrite(a, io, link_ws, "note.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = file_path, .data = "after\n" });
    h.checkpoints.commitTurn(a);

    const msg = try h.rewind(a, "last");
    defer a.free(msg);
    try std.testing.expect(std.mem.indexOf(u8, msg, "[rewind:") != null);
    const restored = try std.Io.Dir.cwd().readFileAlloc(io, file_path, a, .limited(64));
    defer a.free(restored);
    try std.testing.expectEqualStrings("before\n", restored);
}

test "rewind refuses workspace mutations when the OS sandbox is read-only" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const target_file = try std.fs.path.join(a, &.{ root, "note.txt" });
    defer a.free(target_file);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "before\n" });

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .sandbox_mode = .off,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try h.checkpoints.beginTurn(a, "Edit note", null);
    try h.checkpoints.recordBeforeWrite(a, io, root, "note.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_file, .data = "after\n" });
    h.checkpoints.commitTurn(a);

    h.sandbox.mode = .read_only;
    try std.testing.expectError(error.SandboxWriteDenied, h.rewind(a, "last"));
    const unchanged = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(unchanged);
    try std.testing.expectEqualStrings("after\n", unchanged);

    h.sandbox.mode = .off;
    const msg = try h.rewind(a, "last");
    defer a.free(msg);
    const restored = try std.Io.Dir.cwd().readFileAlloc(io, target_file, a, .limited(64));
    defer a.free(restored);
    try std.testing.expectEqualStrings("before\n", restored);
}

test "restricted mode switches are refused while background jobs run" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .sandbox_mode = .off,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_session = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    const started = try h.runJobsCommand(a, "run sleep 30");
    defer a.free(started);
    try std.testing.expect(std.mem.indexOf(u8, started, "Started background job") != null);
    try std.testing.expect(h.bgRunningCount() > 0);

    try std.testing.expectError(error.BackgroundTasksActive, h.setSessionMode(.plan));
    try std.testing.expectError(error.BackgroundTasksActive, h.setPlanMode(true));
    try std.testing.expectError(error.BackgroundTasksActive, h.setSessionMode(.read_only));
    try std.testing.expectEqual(harness_mod.SessionMode.default, h.session_mode);
    try std.testing.expect(h.isPlanMode() == false);

    const killed = try h.runJobsCommand(a, "kill all");
    defer a.free(killed);
    var waited: usize = 0;
    while (h.bgRunningCount() > 0 and waited < 500) : (waited += 1) {
        io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 0), h.bgRunningCount());
    try h.setSessionMode(.plan);
    try std.testing.expect(h.isPlanMode());
}

test "failed resume preparation leaves active session and mode unchanged, and successful resume reconciles history" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const s1_path = try std.fs.path.join(a, &.{ root, "active.jsonl" });
    defer a.free(s1_path);
    const bad_path = try std.fs.path.join(a, &.{ root, "orphan.jsonl" });
    defer a.free(bad_path);
    const pending_path = try std.fs.path.join(a, &.{ root, "pending.jsonl" });
    defer a.free(pending_path);

    try zpi.session.writeTranscript(a, io, s1_path, root, &.{
        .{ .role = .user, .content = &.{.{ .text = "active marker" }} },
    });
    try zpi.session.writeTranscript(a, io, bad_path, root, &.{
        .{ .role = .tool_result, .content = &.{.{ .text = "orphan result" }}, .tool_call_id = "call-orphan", .tool_name = "read" },
    });
    try zpi.session.writeTranscript(a, io, pending_path, root, &.{
        .{ .role = .user, .content = &.{.{ .text = "run tool" }} },
        .{ .role = .assistant, .content = &.{.{ .tool_call = .{ .id = "call-1", .name = "read", .arguments = .{ .object = .empty } } }} },
    });

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("HOME", root);
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session = s1_path,
        .session_dir = root,
        .provider = "openai",
        .model = "gpt-4o-mini",
        .api_key = "fixture",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    try h.setSessionMode(.plan);
    const before_selection = h.snapshotModelConfig();
    const before_stats = try h.sessionStats();
    try std.testing.expectError(error.OrphanToolResult, h.resumeSessionForWorkspace(bad_path, root));
    const after_stats = try h.sessionStats();
    try std.testing.expectEqualStrings(s1_path, after_stats.file_path.?);
    try std.testing.expectEqual(before_stats.total_messages, after_stats.total_messages);
    try std.testing.expectEqual(harness_mod.SessionMode.plan, h.session_mode);
    try std.testing.expectEqualStrings(before_selection.selection.provider, h.selection.provider);
    try std.testing.expectEqualStrings(before_selection.selection.model, h.selection.model);
    try std.testing.expectError(error.OrphanToolResult, h.prepareResumeSessionForWorkspace(bad_path, root));

    // Preparing a resume that would repair a dangling tool call must not persist
    // anything until commit; a later validation failure leaves the file intact.
    const pending_before = try std.Io.Dir.cwd().readFileAlloc(io, pending_path, a, .limited(64 * 1024));
    defer a.free(pending_before);
    {
        var staged = try h.prepareResumeSessionForWorkspace(pending_path, root);
        staged.deinit();
    }
    const pending_after = try std.Io.Dir.cwd().readFileAlloc(io, pending_path, a, .limited(64 * 1024));
    defer a.free(pending_after);
    try std.testing.expectEqualSlices(u8, pending_before, pending_after);

    // Successful resume commits the reconciled history (missing tool result appended).
    _ = try h.resumeSessionForWorkspace(pending_path, root);
    try std.testing.expectEqualStrings(pending_path, (try h.sessionStats()).file_path.?);
    const projected = try h.store.projectedActivePath(a);
    defer a.free(projected);
    var saw_tool_result = false;
    for (projected) |entry| {
        if (entry.message.tool_call_id) |call_id| {
            if (std.mem.eql(u8, call_id, "call-1") and entry.message.role == .tool_result) saw_tool_result = true;
        }
    }
    try std.testing.expect(saw_tool_result);
}

test "failed resume commit restores torn target tail byte-for-byte" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const models_path = try std.fs.path.join(a, &.{ root, "models.json" });
    defer a.free(models_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = models_path,
        .data =
        \\{"providers":{"fixture":{"api":"openai-completions","baseUrl":"http://127.0.0.1:9/v1","apiKey":"file-key","models":[{"id":"m"}]}}}
        ,
    });
    const active_path = try std.fs.path.join(a, &.{ root, "active.jsonl" });
    defer a.free(active_path);
    const target_path = try std.fs.path.join(a, &.{ root, "torn-target.jsonl" });
    defer a.free(target_path);
    try zpi.session.writeTranscript(a, io, active_path, root, &.{
        .{ .role = .user, .content = &.{.{ .text = "active marker" }} },
    });
    try zpi.session.writeTranscript(a, io, target_path, root, &.{
        .{ .role = .user, .content = &.{.{ .text = "run tool" }} },
        .{ .role = .assistant, .content = &.{.{ .tool_call = .{ .id = "call-1", .name = "read", .arguments = .{ .object = .empty } } }} },
    });
    const torn_tail = "{\"type\":\"message\",\"torn\":";
    {
        const file = try std.Io.Dir.cwd().openFile(io, target_path, .{ .mode = .read_write });
        defer file.close(io);
        const len = try file.length(io);
        try file.writePositionalAll(io, torn_tail, len);
    }
    const before = try std.Io.Dir.cwd().readFileAlloc(io, target_path, a, .limited(64 * 1024));
    defer a.free(before);
    try std.testing.expect(std.mem.endsWith(u8, before, torn_tail));

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("HOME", root);
    try env.put("ZPI_MODELS_FILE", models_path);
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session = active_path,
        .session_dir = root,
        .provider = "fixture",
        .model = "m",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    var staged = try h.prepareResumeSessionForWorkspace(target_path, root);
    defer staged.deinit();
    staged.next_store.failed = true;
    try std.testing.expectError(error.SessionWriteFailed, staged.commit());
    const after = try std.Io.Dir.cwd().readFileAlloc(io, target_path, a, .limited(64 * 1024));
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    const stats = try h.sessionStats();
    try std.testing.expectEqualStrings(active_path, stats.file_path.?);
}

test "resume replay allocation failure leaves active session and target unchanged" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const models_path = try std.fs.path.join(a, &.{ root, "models.json" });
    defer a.free(models_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = models_path,
        .data =
        \\{"providers":{"fixture":{"api":"openai-completions","baseUrl":"http://127.0.0.1:9/v1","apiKey":"file-key","models":[{"id":"m"}]}}}
        ,
    });
    const active_path = try std.fs.path.join(a, &.{ root, "active.jsonl" });
    defer a.free(active_path);
    const target_path = try std.fs.path.join(a, &.{ root, "replay-target.jsonl" });
    defer a.free(target_path);
    try zpi.session.writeTranscript(a, io, active_path, root, &.{
        .{ .role = .user, .content = &.{.{ .text = "active marker" }} },
    });
    try zpi.session.writeTranscript(a, io, target_path, root, &.{
        .{ .role = .user, .content = &.{.{ .text = "replay marker" }} },
        .{ .role = .assistant, .content = &.{.{ .tool_call = .{ .id = "call-1", .name = "read", .arguments = .{ .object = .empty } } }} },
    });
    const before = try std.Io.Dir.cwd().readFileAlloc(io, target_path, a, .limited(64 * 1024));
    defer a.free(before);

    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("HOME", root);
    try env.put("ZPI_MODELS_FILE", models_path);
    const h = try Harness.create(a, io, &env, .{
        .host_cwd = root,
        .session = active_path,
        .session_dir = root,
        .provider = "fixture",
        .model = "m",
        .no_proxy = true,
        .no_tools = true,
        .no_skills = true,
        .no_prompt_templates = true,
    }, null);
    defer h.deinit();

    {
        var staged = try h.prepareResumeSessionForWorkspace(target_path, root);
        defer staged.deinit();
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        try std.testing.expectError(error.OutOfMemory, staged.commitWithReplay(failing.allocator()));
    }
    const after_failure = try std.Io.Dir.cwd().readFileAlloc(io, target_path, a, .limited(64 * 1024));
    defer a.free(after_failure);
    try std.testing.expectEqualSlices(u8, before, after_failure);
    try std.testing.expectEqualStrings(active_path, h.store.file_path.?);

    var staged = try h.prepareResumeSessionForWorkspace(target_path, root);
    defer staged.deinit();
    const committed = try staged.commitWithReplay(a);
    defer a.free(committed.replay.?);
    try std.testing.expectEqualStrings(target_path, h.store.file_path.?);
    var saw_user = false;
    var saw_repair = false;
    for (committed.replay.?) |entry| {
        if (entry.message.role == .user) {
            for (entry.message.content) |part| switch (part) {
                .text => |text| if (std.mem.eql(u8, text, "replay marker")) {
                    saw_user = true;
                },
                else => {},
            };
        }
        if (entry.message.role == .tool_result) {
            if (entry.message.tool_call_id) |call_id| {
                if (std.mem.eql(u8, call_id, "call-1")) saw_repair = true;
            }
        }
    }
    try std.testing.expect(saw_user);
    try std.testing.expect(saw_repair);
}
