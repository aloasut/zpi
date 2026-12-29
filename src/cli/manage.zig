//! Out-of-box CLI management subcommands:
//! - `zpi auth status|login|logout|set|remove`
//! - `zpi models list|sync|set-default`
//! - `zpi mcp list|add|login|remove`
//!
//! Security invariants:
//! - Never prints credential values, access tokens, or refresh tokens to stdout or stderr.
//! - Prefers OAuth flows, `$ENV_NAME` references, or `--stdin` for credentials so secrets
//!   do not appear in shell command-line history.
//! - Writes `auth.json`, `models.json`, `models-cache.json`, `settings.json`, and `mcp.json`
//!   atomically with `0600` owner-only permissions.
const std = @import("std");
const terminal = @import("platform").terminal;
const sandbox = @import("sandbox");
const config = @import("config");
const catalog = @import("catalog");
const oauth = @import("oauth");
const settings_mod = @import("settings");
const models_json = @import("models_json");
const mcp_config = @import("mcp_config");
const plugin_manifest = @import("plugin_manifest");
const plugin_install = @import("plugin_install.zig");
const self_update = @import("self_update.zig");

const max_file_bytes: usize = 4 * 1024 * 1024;
const max_secret_bytes: usize = 16 * 1024;

fn hasHelpFlag(args: []const [:0]const u8) bool {
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "--")) return false;
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return true;
    }
    return false;
}

pub fn runAuth(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    args: []const [:0]const u8,
    stdin_override: ?[]const u8,
    writer: *std.Io.Writer,
) !void {
    if (hasHelpFlag(args)) {
        try writer.writeAll(auth_help);
        return;
    }
    if (args.len == 0 or std.mem.eql(u8, args[0], "status")) {
        var models_file: ?[]const u8 = null;
        var i: usize = if (args.len > 0) 1 else 0;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--models-file")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                models_file = args[i];
            } else if (std.mem.startsWith(u8, args[i], "--models-file=")) {
                models_file = args[i]["--models-file=".len..];
            } else return error.InvalidAuthArguments;
        }
        try authStatus(io, a, launch_cwd, env, models_file, writer);
        return;
    }
    if (std.mem.eql(u8, args[0], "login")) {
        if (args.len < 2) return error.InvalidAuthArguments;
        const provider = args[1];
        if (provider.len > 0 and provider[0] == '-') return error.InvalidAuthArguments;
        if (!validAuthProviderName(provider)) return error.InvalidProviderName;

        var opts: oauth.LoginOptions = .{
            .provider = provider,
            .stdin_override = stdin_override,
            .normalize_endpoint = if (catalog.findProvider(provider) != null) normalizeLoginEndpoint else null,
        };
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--manual")) {
                opts.manual = true;
            } else if (std.mem.eql(u8, arg, "--no-browser")) {
                opts.no_browser = true;
            } else if (std.mem.eql(u8, arg, "--stdin")) {
                opts.use_stdin = true;
            } else if (std.mem.eql(u8, arg, "--allow-loopback-web-fetch")) {
                opts.allow_loopback = true;
            } else if (std.mem.eql(u8, arg, "--code")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                opts.code_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--code=")) {
                opts.code_override = arg["--code=".len..];
            } else if (std.mem.eql(u8, arg, "--client-id")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                opts.client_id_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--client-id=")) {
                opts.client_id_override = arg["--client-id=".len..];
            } else if (std.mem.eql(u8, arg, "--client-secret")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                opts.client_secret_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--client-secret=")) {
                opts.client_secret_override = arg["--client-secret=".len..];
            } else if (std.mem.eql(u8, arg, "--scope")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                opts.scope_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--scope=")) {
                opts.scope_override = arg["--scope=".len..];
            } else if (std.mem.eql(u8, arg, "--url")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                opts.mcp_url = args[i];
            } else if (std.mem.startsWith(u8, arg, "--url=")) {
                opts.mcp_url = arg["--url=".len..];
            } else return error.InvalidAuthArguments;
        }

        const res = oauth.login(a, io, env, opts, writer) catch |err| {
            if (err == error.CredentialEndpointConflict) {
                try writer.print(
                    "Kept existing auth.json credential for '{s}': it is bound to a different endpoint than this login targets. Run `zpi auth logout {s}` before configuring a different endpoint.\n",
                    .{ provider, provider },
                );
                try writer.flush();
            }
            return err;
        };
        try writer.print("Logged in to '{s}' ({s}, mode 0600) in {s}\n", .{ res.provider, res.kind.label(), res.auth_path });
        return;
    }
    if (std.mem.eql(u8, args[0], "logout")) {
        if (args.len != 2) return error.InvalidAuthArguments;
        const provider = args[1];
        if (provider.len > 0 and provider[0] == '-') return error.InvalidAuthArguments;
        if (!validAuthProviderName(provider)) return error.InvalidProviderName;
        const removed = try oauth.remove(a, io, env, provider);
        if (!removed) return error.ProviderNotConfigured;
        const path = (try oauth.authFilePath(a, env)) orelse "auth.json";
        try writer.print("Logged out of '{s}' in {s}\n", .{ oauth.normalizeAuthKey(provider), path });
        return;
    }
    if (std.mem.eql(u8, args[0], "set")) {
        if (args.len < 2) return error.InvalidAuthArguments;
        const provider = args[1];
        if (provider.len > 0 and provider[0] == '-') return error.InvalidAuthArguments;
        if (!validProviderName(provider)) return error.InvalidProviderName;

        var api_key_env: ?[]const u8 = null;
        var use_stdin = false;
        var base_url: ?[]const u8 = null;
        var api_name: ?[]const u8 = null;
        var models_file: ?[]const u8 = null;

        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--api-key-env")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                api_key_env = args[i];
            } else if (std.mem.startsWith(u8, arg, "--api-key-env=")) {
                api_key_env = arg["--api-key-env=".len..];
            } else if (std.mem.eql(u8, arg, "--stdin")) {
                use_stdin = true;
            } else if (std.mem.eql(u8, arg, "--base-url")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                base_url = args[i];
            } else if (std.mem.startsWith(u8, arg, "--base-url=")) {
                base_url = arg["--base-url=".len..];
            } else if (std.mem.eql(u8, arg, "--api")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                api_name = args[i];
            } else if (std.mem.startsWith(u8, arg, "--api=")) {
                api_name = arg["--api=".len..];
            } else if (std.mem.eql(u8, arg, "--models-file")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                models_file = args[i];
            } else if (std.mem.startsWith(u8, arg, "--models-file=")) {
                models_file = arg["--models-file=".len..];
            } else return error.InvalidAuthArguments;
        }

        if (api_key_env != null and use_stdin) return error.InvalidAuthArguments;
        if (api_key_env == null and !use_stdin and base_url == null and api_name == null) {
            return error.InvalidAuthArguments;
        }

        var api_key_value: ?[]const u8 = null;
        if (api_key_env) |env_name| {
            if (!validEnvName(env_name)) return error.InvalidCredential;
            api_key_value = try a.print("${s}", .{env_name});
        } else if (use_stdin) {
            const raw_secret = if (stdin_override) |s| s else blk: {
                var buf: [4096]u8 = undefined;
                var reader = std.Io.File.stdin().readerStreaming(io, &buf);
                const data = reader.interface.allocRemaining(a, .limited(max_secret_bytes + 1)) catch |err| switch (err) {
                    error.StreamTooLong => return error.InvalidCredential,
                    else => return err,
                };
                break :blk data;
            };
            const trimmed = std.mem.trim(u8, raw_secret, " \t\r\n");
            if (trimmed.len == 0 or trimmed.len > max_secret_bytes or std.mem.indexOfAny(u8, trimmed, "\r\n") != null or !std.unicode.utf8ValidateSlice(trimmed)) {
                return error.InvalidCredential;
            }
            api_key_value = trimmed;
        }

        if (base_url) |u| {
            if (!std.mem.startsWith(u8, u, "https://") and !std.mem.startsWith(u8, u, "http://")) return error.InvalidEndpoint;
        }
        if (api_name) |api_str| {
            if (!validApiString(api_str)) return error.UnsupportedProviderApi;
        }

        const path = try resolveModelsFilePath(a, launch_cwd, env, models_file);
        var root = try readJsonObjectOrEmpty(a, io, path);
        const provs_gop = try root.getOrPut(a, "providers");
        if (!provs_gop.found_existing or provs_gop.value_ptr.* != .object) {
            provs_gop.value_ptr.* = .{ .object = .empty };
        }
        const entry_gop = try provs_gop.value_ptr.object.getOrPut(a, provider);
        if (!entry_gop.found_existing or entry_gop.value_ptr.* != .object) {
            entry_gop.value_ptr.* = .{ .object = .empty };
        }
        if (api_key_value) |k| try entry_gop.value_ptr.object.put(a, "apiKey", .{ .string = k });
        if (base_url) |u| try entry_gop.value_ptr.object.put(a, "baseUrl", .{ .string = u });
        if (api_name) |an| try entry_gop.value_ptr.object.put(a, "api", .{ .string = an });

        try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
        if (api_key_env) |env_name| {
            try writer.print("Updated provider '{s}' credential reference (${s}) in {s}\n", .{ provider, env_name, path });
        } else if (use_stdin) {
            try writer.print("Stored provider '{s}' credential (redacted, mode 0600) in {s}\n", .{ provider, path });
        } else {
            try writer.print("Updated provider '{s}' settings in {s}\n", .{ provider, path });
        }
        return;
    }
    if (std.mem.eql(u8, args[0], "remove")) {
        if (args.len < 2) return error.InvalidAuthArguments;
        const provider = args[1];
        if (provider.len > 0 and provider[0] == '-') return error.InvalidAuthArguments;
        if (!validProviderName(provider)) return error.InvalidProviderName;
        var models_file: ?[]const u8 = null;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--models-file")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                models_file = args[i];
            } else if (std.mem.startsWith(u8, args[i], "--models-file=")) {
                models_file = args[i]["--models-file=".len..];
            } else return error.InvalidAuthArguments;
        }
        const path = try resolveModelsFilePath(a, launch_cwd, env, models_file);
        var root = try readJsonObjectOrEmpty(a, io, path);
        const provs_ptr = root.getPtr("providers") orelse return error.ProviderNotConfigured;
        if (provs_ptr.* != .object) return error.InvalidModelsConfig;
        const entry_ptr = provs_ptr.object.getPtr(provider) orelse return error.ProviderNotConfigured;
        if (entry_ptr.* != .object) return error.InvalidModelsConfig;
        _ = entry_ptr.object.orderedRemove("apiKey");
        if (entry_ptr.object.count() == 0) _ = provs_ptr.object.orderedRemove(provider);
        try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
        try writer.print("Removed stored credential for provider '{s}' in {s}\n", .{ provider, path });
        return;
    }
    return error.InvalidAuthArguments;
}

pub fn runModels(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    if (hasHelpFlag(args)) {
        try writer.writeAll(models_help);
        return;
    }
    if (args.len == 0 or std.mem.eql(u8, args[0], "list")) {
        var models_file: ?[]const u8 = null;
        var provider_filter: ?[]const u8 = null;
        var show_all = false;
        var i: usize = if (args.len > 0) 1 else 0;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--models-file")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                models_file = args[i];
            } else if (std.mem.startsWith(u8, args[i], "--models-file=")) {
                models_file = args[i]["--models-file=".len..];
            } else if (std.mem.eql(u8, args[i], "--provider") or std.mem.eql(u8, args[i], "-p")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                provider_filter = args[i];
            } else if (std.mem.startsWith(u8, args[i], "--provider=")) {
                provider_filter = args[i]["--provider=".len..];
            } else if (std.mem.eql(u8, args[i], "--all")) {
                show_all = true;
            } else return error.InvalidModelsArguments;
        }

        const user_settings = settings_mod.load(a, io, launch_cwd, env) catch settings_mod.Settings{};
        const def_prov = user_settings.default_provider orelse "openai";
        const def_model = user_settings.default_model orelse if (catalog.findProvider(def_prov)) |bp| bp.default_model else "gpt-4o-mini";
        const canonical_filter = if (provider_filter) |f| catalog.normalizeProviderAlias(f) else null;

        const choices = try config.listModelsFiltered(a, io, env, models_file, .{
            .hide_builtin_models = user_settings.hide_builtin_models and !show_all,
            .include_all_builtin = show_all or !user_settings.hide_builtin_models,
            .active_provider = user_settings.default_provider,
            .active_model = user_settings.default_model,
        });
        try writer.writeAll("Available models (* = default):\n");
        for (choices) |choice| {
            if (canonical_filter) |f| {
                if (!std.mem.eql(u8, choice.provider, f) and !std.mem.eql(u8, choice.provider, provider_filter.?)) continue;
            }
            const is_default = std.mem.eql(u8, choice.provider, def_prov) and std.mem.eql(u8, choice.id, def_model);
            const ctx_label = try formatContextLabel(a, choice.context_window);
            const cost_label = try formatCostLabel(a, choice.provider, choice.cost);
            try writer.print("  {s} {s}/{s}  ({s}, ctx={s}, {s}, {s})\n", .{
                if (is_default) "*" else " ",
                choice.provider,
                choice.id,
                apiLabel(choice.api),
                ctx_label,
                cost_label,
                choice.source.label(),
            });
        }
        return;
    }
    if (std.mem.eql(u8, args[0], "sync")) {
        var provider_filter: ?[]const u8 = null;
        var include_models_dev = true;
        var models_dev_url: []const u8 = env.get("ZPI_MODELS_DEV_URL") orelse catalog.default_models_dev_url;
        var models_file: ?[]const u8 = null;
        var i: usize = 1;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--provider") or std.mem.eql(u8, arg, "-p")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                provider_filter = args[i];
            } else if (std.mem.startsWith(u8, arg, "--provider=")) {
                provider_filter = arg["--provider=".len..];
            } else if (std.mem.eql(u8, arg, "--no-models-dev")) {
                include_models_dev = false;
            } else if (std.mem.eql(u8, arg, "--models-dev-url")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                models_dev_url = args[i];
            } else if (std.mem.startsWith(u8, arg, "--models-dev-url=")) {
                models_dev_url = arg["--models-dev-url=".len..];
            } else if (std.mem.eql(u8, arg, "--models-file")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                models_file = args[i];
            } else if (std.mem.startsWith(u8, arg, "--models-file=")) {
                models_file = arg["--models-file=".len..];
            } else return error.InvalidModelsArguments;
        }

        const targets = try collectSyncTargets(a, io, launch_cwd, env, models_file, provider_filter);
        const report = try catalog.sync(a, io, env, .{
            .provider_filter = provider_filter,
            .include_models_dev = include_models_dev,
            .models_dev_url = models_dev_url,
            .targets = targets,
        });
        try writer.print("Synced model catalog to {s}\n", .{report.cache_path});
        try writer.print("  Native /models:  {d} model(s) across {d} provider(s)\n", .{ report.native_models, report.native_providers });
        if (include_models_dev) {
            try writer.print("  models.dev:      {d} enriched, {d} added\n", .{ report.models_dev_enriched, report.models_dev_added });
        }
        try writer.print("  Total cached:    {d} model(s)\n", .{report.total_cached});
        for (report.warnings) |w| {
            try writer.print("  warning: {s}\n", .{w});
        }
        return;
    }
    if (std.mem.eql(u8, args[0], "set-default")) {
        if (args.len != 2) return error.InvalidModelsArguments;
        const spec = args[1];
        const slash = std.mem.indexOfScalar(u8, spec, '/') orelse return error.InvalidModelsArguments;
        const provider = spec[0..slash];
        const model_id = spec[slash + 1 ..];
        if (!validProviderName(provider) or !config.isSafeIdentifier(model_id)) {
            return error.InvalidModelsArguments;
        }

        const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
        const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
        var root = try readJsonObjectOrEmpty(a, io, path);
        try root.put(a, "defaultProvider", .{ .string = provider });
        try root.put(a, "defaultModel", .{ .string = model_id });
        try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
        try writer.print("Default model set to {s}/{s} in {s}\n", .{ provider, model_id, path });
        return;
    }
    return error.InvalidModelsArguments;
}

/// Persist `"theme"` in `<agent-dir>/settings.json` atomically and return the written path.
pub fn saveTheme(
    a: std.mem.Allocator,
    io: std.Io,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    theme_name: []const u8,
) ![]u8 {
    const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
    defer a.free(dir);
    const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
    errdefer a.free(path);
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();
    var root = try readJsonObjectOrEmpty(sa, io, path);
    try root.put(sa, "theme", .{ .string = theme_name });
    try mcp_config.writeJsonPrivateAtomic(sa, io, path, .{ .object = root });
    return path;
}

/// Atomically persist an extra sandbox directory to `sandboxExtraReadPaths` or
/// `sandboxExtraWritePaths` in `<agent-dir>/settings.json` (deduplicated, <= 32 entries).
pub fn saveSandboxExtraPath(
    a: std.mem.Allocator,
    io: std.Io,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    write_access: bool,
    canonical_dir: []const u8,
) ![]u8 {
    if (canonical_dir.len == 0 or !std.fs.path.isAbsolute(canonical_dir) or std.mem.indexOfScalar(u8, canonical_dir, 0) != null or !std.unicode.utf8ValidateSlice(canonical_dir)) {
        return error.InvalidPath;
    }
    const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
    defer a.free(dir);
    const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
    errdefer a.free(path);
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();
    var root = try readJsonObjectOrEmpty(sa, io, path);
    const key = if (write_access) "sandboxExtraWritePaths" else "sandboxExtraReadPaths";
    var list = std.json.Array.init(sa);
    if (root.get(key)) |existing| {
        if (existing != .array) return error.InvalidSettings;
        for (existing.array.items) |item| {
            if (item == .string and std.mem.eql(u8, item.string, canonical_dir)) {
                return path; // Already persisted.
            }
            try list.append(item);
        }
    }
    if (list.items.len >= 32) return error.TooManySandboxPaths;
    try list.append(.{ .string = canonical_dir });
    try root.put(sa, key, .{ .array = list });
    try mcp_config.writeJsonPrivateAtomic(sa, io, path, .{ .object = root });
    return path;
}

/// Atomically remove a path from `sandboxExtraReadPaths` and/or
/// `sandboxExtraWritePaths` in `<agent-dir>/settings.json`.
pub fn removeSandboxExtraPath(
    a: std.mem.Allocator,
    io: std.Io,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    canonical_dir: []const u8,
) !struct { settings_path: []u8, removed: bool } {
    const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
    defer a.free(dir);
    const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
    errdefer a.free(path);
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();
    var root = try readJsonObjectOrEmpty(sa, io, path);
    var removed = false;
    for ([_][]const u8{ "sandboxExtraReadPaths", "sandboxExtraWritePaths" }) |key| {
        if (root.get(key)) |existing| {
            if (existing != .array) continue;
            var filtered = std.json.Array.init(sa);
            for (existing.array.items) |item| {
                if (item == .string and std.mem.eql(u8, item.string, canonical_dir)) {
                    removed = true;
                    continue;
                }
                try filtered.append(item);
            }
            if (removed) try root.put(sa, key, .{ .array = filtered });
        }
    }
    if (removed) {
        try mcp_config.writeJsonPrivateAtomic(sa, io, path, .{ .object = root });
    }
    return .{ .settings_path = path, .removed = removed };
}

/// Atomically persist `sandboxMode` (`off`, `workspace-write`, or `read-only`)
/// to `<agent-dir>/settings.json`.
pub fn saveSandboxMode(
    a: std.mem.Allocator,
    io: std.Io,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    mode: sandbox.Mode,
) ![]u8 {
    const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
    defer a.free(dir);
    const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
    errdefer a.free(path);
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();
    var root = try readJsonObjectOrEmpty(sa, io, path);
    try root.put(sa, "sandboxMode", .{ .string = mode.name() });
    try mcp_config.writeJsonPrivateAtomic(sa, io, path, .{ .object = root });
    return path;
}

pub fn runMcp(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    if (hasHelpFlag(args)) {
        try writer.writeAll(mcp_help);
        return;
    }
    if (args.len == 0 or std.mem.eql(u8, args[0], "list")) {
        var project_cwd: []const u8 = launch_cwd;
        var trust_project = false;
        var no_mcp_config = false;
        var i: usize = if (args.len > 0) 1 else 0;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--trust-project-mcp")) {
                trust_project = true;
            } else if (std.mem.eql(u8, arg, "--no-mcp-config")) {
                no_mcp_config = true;
            } else if (std.mem.eql(u8, arg, "--cwd")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                project_cwd = args[i];
            } else if (std.mem.startsWith(u8, arg, "--cwd=")) {
                project_cwd = arg["--cwd=".len..];
            } else return error.InvalidMcpArguments;
        }
        const entries = try mcp_config.load(a, io, launch_cwd, project_cwd, env, trust_project, no_mcp_config);
        if (entries.len == 0) {
            try writer.writeAll("No MCP servers configured. Add one with: zpi mcp add <name> -- <command> [args...] or zpi mcp add <name> --url <url>\n");
            return;
        }
        try writer.writeAll("Configured MCP servers:\n");
        for (entries) |entry| {
            switch (entry.transport) {
                .stdio => try writer.print("  {s}  [{s}]  stdio  command={s} ({d} arg(s))\n", .{
                    entry.name,
                    @tagName(entry.source),
                    std.fs.path.basename(entry.argv[0]),
                    entry.argv.len -| 1,
                }),
                .http, .sse => {
                    const auth_key = try std.fmt.allocPrint(a, "mcp:{s}", .{entry.name});
                    const has_oauth_tok = (oauth.load(a, io, env, auth_key) catch null) != null;
                    const oauth_note: []const u8 = if (has_oauth_tok)
                        "  oauth=logged-in"
                    else if (entry.oauth)
                        "  oauth=login-required"
                    else
                        "";
                    try writer.print("  {s}  [{s}]  {s}  url={s}{s}\n", .{
                        entry.name,
                        @tagName(entry.source),
                        entry.transport.label(),
                        try config.redactEndpoint(a, entry.url),
                        oauth_note,
                    });
                },
            }
        }
        return;
    }
    if (std.mem.eql(u8, args[0], "add")) {
        if (args.len < 3) return error.InvalidMcpArguments;
        const name = args[1];
        if (name.len > 0 and name[0] == '-') return error.InvalidMcpArguments;
        if (std.mem.eql(u8, args[2], "--")) {
            if (args.len < 4) return error.InvalidMcpArguments;
            var cmd_slices = try a.alloc([]const u8, args.len - 3);
            for (args[3..], 0..) |arg, idx| cmd_slices[idx] = arg;
            const path = try mcp_config.addServer(a, io, launch_cwd, env, name, cmd_slices);
            try writer.print("Added MCP server '{s}' (stdio) to {s}\n", .{ name, path });
            return;
        }

        // Remote HTTP / SSE server: `zpi mcp add <name> --url <url> [--transport http|sse] [--header K=V]... [--oauth] ...`
        var url: ?[]const u8 = null;
        var transport: ?mcp_config.Transport = null;
        var headers: std.ArrayList(mcp_config.Header) = .empty;
        var oauth_enabled = false;
        var oauth_client_id: ?[]const u8 = null;
        var oauth_scope: ?[]const u8 = null;

        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--url")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                url = args[i];
            } else if (std.mem.startsWith(u8, arg, "--url=")) {
                url = arg["--url=".len..];
            } else if (std.mem.eql(u8, arg, "--transport")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                transport = parseRemoteTransport(args[i]) orelse return error.InvalidMcpArguments;
            } else if (std.mem.startsWith(u8, arg, "--transport=")) {
                transport = parseRemoteTransport(arg["--transport=".len..]) orelse return error.InvalidMcpArguments;
            } else if (std.mem.eql(u8, arg, "--header") or std.mem.eql(u8, arg, "-H")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                try headers.append(a, try parseHeaderPair(args[i]));
            } else if (std.mem.startsWith(u8, arg, "--header=")) {
                try headers.append(a, try parseHeaderPair(arg["--header=".len..]));
            } else if (std.mem.eql(u8, arg, "--oauth")) {
                oauth_enabled = true;
            } else if (std.mem.eql(u8, arg, "--oauth-client-id")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                oauth_enabled = true;
                oauth_client_id = args[i];
            } else if (std.mem.startsWith(u8, arg, "--oauth-client-id=")) {
                oauth_enabled = true;
                oauth_client_id = arg["--oauth-client-id=".len..];
            } else if (std.mem.eql(u8, arg, "--oauth-scope")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                oauth_enabled = true;
                oauth_scope = args[i];
            } else if (std.mem.startsWith(u8, arg, "--oauth-scope=")) {
                oauth_enabled = true;
                oauth_scope = arg["--oauth-scope=".len..];
            } else return error.InvalidMcpArguments;
        }
        const resolved_url = url orelse return error.MissingMcpCommandSeparator;
        const resolved_transport = transport orelse if (std.mem.endsWith(u8, resolved_url, "/sse")) mcp_config.Transport.sse else mcp_config.Transport.http;
        const path = try mcp_config.addRemoteServer(a, io, launch_cwd, env, name, resolved_transport, resolved_url, headers.items, oauth_enabled, oauth_client_id, oauth_scope);
        try writer.print("Added MCP server '{s}' ({s}) to {s}\n", .{ name, resolved_transport.label(), path });
        return;
    }
    if (std.mem.eql(u8, args[0], "login")) {
        if (args.len < 2) return error.InvalidMcpArguments;
        const name = args[1];
        if (name.len > 0 and name[0] == '-') return error.InvalidMcpArguments;
        if (!mcp_config.validateServerName(name)) return error.InvalidMcpServerName;
        var project_cwd: []const u8 = launch_cwd;
        var trust_project = false;
        var manual = false;
        var no_browser = false;
        var allow_loopback = false;
        var code_override: ?[]const u8 = null;
        var client_id_override: ?[]const u8 = null;
        var scope_override: ?[]const u8 = null;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--trust-project-mcp")) {
                trust_project = true;
            } else if (std.mem.eql(u8, arg, "--cwd")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                project_cwd = args[i];
            } else if (std.mem.startsWith(u8, arg, "--cwd=")) {
                project_cwd = arg["--cwd=".len..];
            } else if (std.mem.eql(u8, arg, "--manual")) {
                manual = true;
            } else if (std.mem.eql(u8, arg, "--no-browser")) {
                no_browser = true;
            } else if (std.mem.eql(u8, arg, "--allow-loopback-web-fetch")) {
                allow_loopback = true;
            } else if (std.mem.eql(u8, arg, "--code")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                code_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--code=")) {
                code_override = arg["--code=".len..];
            } else if (std.mem.eql(u8, arg, "--client-id")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                client_id_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--client-id=")) {
                client_id_override = arg["--client-id=".len..];
            } else if (std.mem.eql(u8, arg, "--scope")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                scope_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--scope=")) {
                scope_override = arg["--scope=".len..];
            } else return error.InvalidMcpArguments;
        }
        const entries = try mcp_config.load(a, io, launch_cwd, project_cwd, env, trust_project, false);
        var found: ?mcp_config.Entry = null;
        for (entries) |e| {
            if (mcp_config.sameNamespace(e.name, name)) {
                found = e;
                break;
            }
        }
        const entry = found orelse return error.McpServerNotFound;
        if (entry.transport == .stdio) return error.InvalidMcpArguments;

        const auth_key = try std.fmt.allocPrint(a, "mcp:{s}", .{entry.name});
        const res = try oauth.loginMcpOAuth21(a, io, env, auth_key, entry.url, .{
            .provider = auth_key,
            .manual = manual,
            .no_browser = no_browser,
            .code_override = code_override,
            .client_id_override = client_id_override orelse entry.oauth_client_id,
            .scope_override = scope_override orelse entry.oauth_scope,
            .mcp_url = entry.url,
            .allow_loopback = allow_loopback,
        }, writer);
        try writer.print("Authenticated MCP server '{s}' ({s}, mode 0600) in {s}\n", .{ entry.name, res.kind.label(), res.auth_path });
        return;
    }
    if (std.mem.eql(u8, args[0], "remove")) {
        if (args.len != 2) return error.InvalidMcpArguments;
        if (args[1].len > 0 and args[1][0] == '-') return error.InvalidMcpArguments;
        const path = try mcp_config.removeServer(a, io, launch_cwd, env, args[1]);
        try writer.print("Removed MCP server '{s}' from {s}\n", .{ args[1], path });
        return;
    }
    return error.InvalidMcpArguments;
}

pub fn runUpdate(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    current_version: []const u8,
    args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    return self_update.run(io, a, launch_cwd, env, current_version, args, writer);
}

pub fn runPlugin(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    if (args.len > 0 and std.mem.eql(u8, args[0], "run")) {
        if (args.len < 2 or std.mem.eql(u8, args[1], "--help") or std.mem.eql(u8, args[1], "-h")) {
            try writer.writeAll(plugin_help);
            return;
        }
        const plugin_id = args[1];
        if (plugin_id.len == 0 or plugin_id[0] == '-') return error.InvalidPluginArguments;
        return runAppPlugin(io, a, launch_cwd, env, plugin_id, args[2..], writer);
    }
    if (hasHelpFlag(args)) {
        try writer.writeAll(plugin_help);
        return;
    }
    if (args.len == 0 or std.mem.eql(u8, args[0], "list")) {
        if (args.len > 1) return error.InvalidPluginArguments;
        const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
        const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
        const root = try readJsonObjectOrEmpty(a, io, path);
        const list_val = root.get("plugins");
        if (list_val == null or list_val.? != .array or list_val.?.array.items.len == 0) {
            try writer.writeAll("No plugins configured. Add one with: zpi plugin add <path> or scaffold with: zpi plugin init <dir>\n");
            return;
        }
        try writer.print("Configured plugins ({s}):\n", .{path});
        for (list_val.?.array.items) |item| {
            if (item != .string) continue;
            if (plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), item.string)) |m| {
                const kind_suffix = if (m.kind == .app) "  kind=app" else "";
                const rt_suffix = if (m.runtime == .executable) "  runtime=executable" else "";
                try writer.print("  {s}  v{s}  ({s})  entry={s}{s}{s}\n", .{ m.id, m.version, m.canonicalStoragePath(), std.fs.path.basename(m.entry), kind_suffix, rt_suffix });
            } else |err| {
                try writer.print("  <invalid: {s}>  {s}\n", .{ @errorName(err), item.string });
            }
        }
        return;
    }
    if (std.mem.eql(u8, args[0], "add")) {
        if (args.len != 2 or args[1].len == 0 or args[1][0] == '-') return error.InvalidPluginArguments;
        const manifest = try plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), args[1]);
        const stored_path = manifest.canonicalStoragePath();
        const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
        const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
        var root = try readJsonObjectOrEmpty(a, io, path);

        var next = std.json.Array.init(a);
        var updated = false;
        if (root.get("plugins")) |existing| {
            if (existing != .array) return error.InvalidSettings;
            for (existing.array.items) |item| {
                if (item != .string) continue;
                const same_path = std.mem.eql(u8, item.string, stored_path) or
                    std.mem.eql(u8, item.string, manifest.directory) or
                    std.mem.eql(u8, item.string, manifest.manifest_path);
                const same_id = if (plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), item.string)) |prior|
                    std.mem.eql(u8, prior.id, manifest.id)
                else |_|
                    false;
                if (same_path or same_id) {
                    if (!updated) {
                        try next.append(.{ .string = stored_path });
                        updated = true;
                    }
                } else {
                    try next.append(item);
                }
            }
        }
        if (!updated) {
            if (next.items.len >= plugin_manifest.max_plugins) return error.TooManyPlugins;
            try next.append(.{ .string = stored_path });
        }
        try root.put(a, "plugins", .{ .array = next });
        try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
        try writer.print("{s} plugin '{s}' v{s} ({s}) in {s}\n", .{
            if (updated) "Updated" else "Added",
            manifest.id,
            manifest.version,
            stored_path,
            path,
        });
        return;
    }
    if (std.mem.eql(u8, args[0], "install")) {
        if (args.len < 2 or args[1].len == 0 or args[1][0] == '-') return error.InvalidPluginArguments;
        const raw_source = args[1];
        var subdir_override: ?[]const u8 = null;
        var ref_override: ?[]const u8 = null;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--subdir")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                subdir_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--subdir=")) {
                subdir_override = arg["--subdir=".len..];
            } else if (std.mem.eql(u8, arg, "--ref")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                ref_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--ref=")) {
                ref_override = arg["--ref=".len..];
            } else return error.InvalidPluginArguments;
        }
        const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
        const installed = try plugin_install.install(a, io, launch_cwd, env, dir, raw_source, subdir_override, ref_override);
        const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
        var root = try readJsonObjectOrEmpty(a, io, path);

        var next = std.json.Array.init(a);
        var updated = false;
        if (root.get("plugins")) |existing| {
            if (existing != .array) return error.InvalidSettings;
            for (existing.array.items) |item| {
                if (item != .string) continue;
                const same_path = std.mem.eql(u8, item.string, installed.stored_path) or
                    std.mem.eql(u8, item.string, installed.installed_dir);
                const same_id = if (plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), item.string)) |prior|
                    std.mem.eql(u8, prior.id, installed.id)
                else |_|
                    false;
                if (same_path or same_id) {
                    if (!updated) {
                        try next.append(.{ .string = installed.stored_path });
                        updated = true;
                    }
                } else {
                    try next.append(item);
                }
            }
        }
        if (!updated) {
            if (next.items.len >= plugin_manifest.max_plugins) return error.TooManyPlugins;
            try next.append(.{ .string = installed.stored_path });
        }
        try root.put(a, "plugins", .{ .array = next });
        try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
        try writer.print("Installed plugin '{s}' v{s} to {s} (registered in {s})\n", .{
            installed.id,
            installed.version,
            installed.stored_path,
            path,
        });
        if (installed.kind == .app) {
            if (std.mem.eql(u8, installed.id, "web")) {
                try writer.writeAll("Launch with: zpi web --workspace .\n");
            } else {
                try writer.print("Launch with: zpi plugin run {s}\n", .{installed.id});
            }
        }
        return;
    }
    if (std.mem.eql(u8, args[0], "update")) {
        if (args.len > 2) return error.InvalidPluginArguments;
        const target_id: ?[]const u8 = if (args.len == 2) blk: {
            if (args[1].len == 0 or args[1][0] == '-') return error.InvalidPluginArguments;
            break :blk args[1];
        } else null;
        const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
        const outcome = try plugin_install.updateManagedPlugins(a, io, launch_cwd, env, dir, target_id, writer);
        if (outcome.updated + outcome.skipped + outcome.failed > 0) {
            try writer.print("Plugin update complete: {d} updated, {d} skipped, {d} failed\n", .{ outcome.updated, outcome.skipped, outcome.failed });
        }
        if (outcome.failed > 0) return error.PluginInstallFailed;
        return;
    }
    if (std.mem.eql(u8, args[0], "remove")) {
        if (args.len < 2 or args.len > 3 or args[1].len == 0 or args[1][0] == '-') return error.InvalidPluginArguments;
        const purge = if (args.len == 3) blk: {
            if (!std.mem.eql(u8, args[2], "--purge")) return error.InvalidPluginArguments;
            break :blk true;
        } else false;
        const needle = args[1];
        const expanded_needle = if (std.mem.eql(u8, needle, "~") or std.mem.startsWith(u8, needle, "~/") or std.mem.startsWith(u8, needle, "~\\")) blk: {
            if (@import("platform").env.homeDir(env)) |home| {
                break :blk if (needle.len == 1) home else try std.fs.path.join(a, &.{ home, needle[2..] });
            }
            break :blk needle;
        } else needle;
        const resolved_needle = std.Io.Dir.cwd().realPathFileAlloc(io, expanded_needle, a) catch null;
        const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
        const managed_root = try std.fs.path.join(a, &.{ dir, "plugins" });
        const managed_root_real = std.Io.Dir.cwd().realPathFileAlloc(io, managed_root, a) catch managed_root;
        const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
        var root = try readJsonObjectOrEmpty(a, io, path);
        const existing = root.get("plugins") orelse return error.PluginNotFound;
        if (existing != .array) return error.InvalidSettings;

        var next = std.json.Array.init(a);
        var removed = false;
        var purge_dirs: std.ArrayList([]const u8) = .empty;
        for (existing.array.items) |item| {
            if (item != .string) continue;
            var matches = std.mem.eql(u8, item.string, needle);
            var matched_dir: ?[]const u8 = null;
            if (!matches and resolved_needle != null) {
                matches = std.mem.eql(u8, item.string, resolved_needle.?);
            }
            if (plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), item.string)) |m| {
                if (std.mem.eql(u8, m.id, needle) or
                    (resolved_needle != null and (std.mem.eql(u8, m.directory, resolved_needle.?) or
                        std.mem.eql(u8, m.manifest_path, resolved_needle.?))))
                {
                    matches = true;
                }
                if (matches) matched_dir = m.directory;
            } else |_| {}
            if (matches) {
                removed = true;
                if (purge) {
                    const candidate = matched_dir orelse item.string;
                    if (std.mem.startsWith(u8, candidate, managed_root_real) and candidate.len > managed_root_real.len and candidate[managed_root_real.len] == '/') {
                        try purge_dirs.append(a, candidate);
                    }
                }
            } else {
                try next.append(item);
            }
        }
        if (!removed) return error.PluginNotFound;
        try root.put(a, "plugins", .{ .array = next });
        try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
        for (purge_dirs.items) |pdir| {
            std.Io.Dir.cwd().deleteTree(io, pdir) catch {};
        }
        try writer.print("Removed plugin '{s}' from {s}\n", .{ needle, path });
        return;
    }
    if (std.mem.eql(u8, args[0], "init")) {
        if (args.len < 2) return error.InvalidPluginArguments;
        const target_dir_raw = args[1];
        if (target_dir_raw.len == 0 or target_dir_raw[0] == '-') return error.InvalidPluginArguments;
        var id_override: ?[]const u8 = null;
        var use_ts = false;
        var use_zig = false;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--ts")) {
                use_ts = true;
            } else if (std.mem.eql(u8, arg, "--zig")) {
                use_zig = true;
            } else if (std.mem.eql(u8, arg, "--id")) {
                i += 1;
                if (i >= args.len) return error.MissingValue;
                id_override = args[i];
            } else if (std.mem.startsWith(u8, arg, "--id=")) {
                id_override = arg["--id=".len..];
            } else return error.InvalidPluginArguments;
        }
        if (use_ts and use_zig) return error.InvalidPluginArguments;
        const target_dir = try std.fs.path.resolveAlloc(a, &.{ launch_cwd, target_dir_raw });
        const raw_base = std.fs.path.basename(target_dir);
        const plugin_id = id_override orelse try sanitizePluginId(a, raw_base);
        if (!plugin_manifest.validName(plugin_id)) return error.InvalidPluginManifest;

        try std.Io.Dir.cwd().createDirPath(io, target_dir);
        if (use_zig) {
            const src_dir = try std.fs.path.join(a, &.{ target_dir, "src" });
            try std.Io.Dir.cwd().createDirPath(io, src_dir);
            const manifest_path = try std.fs.path.join(a, &.{ target_dir, "zpi-plugin.json" });
            const build_path = try std.fs.path.join(a, &.{ target_dir, "build.zig" });
            const main_path = try std.fs.path.join(a, &.{ src_dir, "main.zig" });
            const manifest_json = try std.fmt.allocPrint(
                a,
                "{{\n  \"manifestVersion\": 1,\n  \"apiMajor\": 1,\n  \"id\": \"{s}\",\n  \"version\": \"0.1.0\",\n  \"runtime\": \"executable\",\n  \"entry\": \"./zig-out/bin/{s}\"\n}}\n",
                .{ plugin_id, plugin_id },
            );
            const build_zig = try std.fmt.allocPrint(a, zig_plugin_build_template, .{plugin_id});
            const main_zig = try std.fmt.allocPrint(a, zig_plugin_main_template, .{ plugin_id, plugin_id, plugin_id, plugin_id });
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = manifest_path, .data = manifest_json });
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = build_path, .data = build_zig });
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = main_path, .data = main_zig });
            try writer.print("Initialized Zig executable Zpi plugin '{s}' in {s}\nNext:\n  cd {s} && zig build\n  zpi plugin add {s}\n", .{ plugin_id, target_dir, target_dir, target_dir });
            return;
        }
        const entry_name = if (use_ts) "plugin.mts" else "plugin.mjs";
        const manifest_path = try std.fs.path.join(a, &.{ target_dir, "zpi-plugin.json" });
        const entry_path = try std.fs.path.join(a, &.{ target_dir, entry_name });

        const manifest_json = try std.fmt.allocPrint(
            a,
            "{{\n  \"manifestVersion\": 1,\n  \"apiMajor\": 1,\n  \"id\": \"{s}\",\n  \"version\": \"0.1.0\",\n  \"entry\": \"./{s}\"\n}}\n",
            .{ plugin_id, entry_name },
        );
        const entry_src = if (use_ts)
            try std.fmt.allocPrint(a,
                \\import type {{ PluginApi }} from './zpi-plugin.d.ts';
                \\
                \\export default function setup(api: PluginApi): void {{
                \\  api.tool<{{ message?: string }}>({{
                \\    name: 'ping',
                \\    description: 'Example tool from {s}',
                \\    parameters: {{
                \\      type: 'object',
                \\      properties: {{ message: {{ type: 'string' }} }},
                \\      additionalProperties: false,
                \\    }},
                \\    run: ({{ message }}) => ({{
                \\      text: `${{message ?? 'pong'}} (from {s})`,
                \\    }}),
                \\  }});
                \\
                \\  api.command({{
                \\    name: 'status',
                \\    description: 'Show status for {s}',
                \\    run: (args) => ({{ text: `{s} ready${{args ? `: ${{args}}` : ''}}` }}),
                \\  }});
                \\}}
                \\
            , .{ plugin_id, plugin_id, plugin_id, plugin_id })
        else
            try std.fmt.allocPrint(a,
                \\export default function setup(api) {{
                \\  api.tool({{
                \\    name: 'ping',
                \\    description: 'Example tool from {s}',
                \\    parameters: {{
                \\      type: 'object',
                \\      properties: {{ message: {{ type: 'string' }} }},
                \\      additionalProperties: false,
                \\    }},
                \\    run: ({{ message }}) => ({{
                \\      text: `${{message ?? 'pong'}} (from {s})`,
                \\    }}),
                \\  }});
                \\
                \\  api.command({{
                \\    name: 'status',
                \\    description: 'Show status for {s}',
                \\    run: (args) => ({{ text: `{s} ready${{args ? `: ${{args}}` : ''}}` }}),
                \\  }});
                \\}}
                \\
            , .{ plugin_id, plugin_id, plugin_id, plugin_id });

        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = manifest_path, .data = manifest_json });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = entry_path, .data = entry_src });
        if (use_ts) {
            const dts_path = try std.fs.path.join(a, &.{ target_dir, "zpi-plugin.d.ts" });
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dts_path, .data = plugin_dts_template });
        }
        try writer.print("Initialized Zpi plugin '{s}' in {s} (entry: {s})\nNext: zpi plugin add {s}\n", .{ plugin_id, target_dir, entry_name, target_dir });
        return;
    }
    return error.InvalidPluginArguments;
}

fn sanitizePluginId(a: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    for (raw) |ch| {
        const lower = std.ascii.toLower(ch);
        if (out.items.len == 0) {
            if (std.ascii.isLower(lower)) try out.append(a, lower);
        } else if (std.ascii.isLower(lower) or std.ascii.isDigit(lower) or lower == '-') {
            try out.append(a, lower);
        } else if (lower == '_' or lower == ' ' or lower == '.') {
            if (out.items[out.items.len - 1] != '-') try out.append(a, '-');
        }
        if (out.items.len >= 24) break;
    }
    while (out.items.len > 0 and out.items[out.items.len - 1] == '-') {
        _ = out.pop();
    }
    if (out.items.len == 0) return a.dupe(u8, "my-plugin");
    return out.toOwnedSlice(a);
}

/// Explicit `zpi init` interactive setup wizard (can be re-run anytime).
pub fn runInit(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    input_file: std.Io.File,
    args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    if (args.len > 0) {
        if (args.len == 1 and (std.mem.eql(u8, args[0], "--help") or std.mem.eql(u8, args[0], "-h"))) {
            try writer.writeAll(
                \\Usage: zpi init
                \\
                \\Interactive setup wizard to configure a provider credential (API key or OAuth),
                \\choose a default model, and check OS sandbox availability.
                \\
                \\Credentials are stored in ~/.zpi/agent/auth.json (mode 0600) and defaults in
                \\~/.zpi/agent/settings.json.
                \\
            );
            return;
        }
        return error.InvalidManageArguments;
    }
    const ok = try runFirstRunOnboardingImpl(io, a, launch_cwd, env, input_file, writer, true);
    if (!ok) {
        try writer.writeAll("Setup canceled.\n");
    }
}

/// Interactive first-run onboarding when launched in a TTY with no configured
/// provider credentials. Saves credentials (mode 0600) and defaultProvider/Model.
/// Returns true if setup completed, false if the user chose to cancel.
pub fn runFirstRunOnboarding(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    input_file: std.Io.File,
    writer: *std.Io.Writer,
) !bool {
    return runFirstRunOnboardingImpl(io, a, launch_cwd, env, input_file, writer, false);
}

fn runFirstRunOnboardingImpl(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    input_file: std.Io.File,
    writer: *std.Io.Writer,
    explicit_init: bool,
) !bool {
    const Choice = struct {
        key: []const u8,
        provider: [:0]const u8,
        default_model: []const u8,
        label: []const u8,
        oauth_only: bool = false,
        supports_oauth: bool = false,
    };
    const choices = [_]Choice{
        .{ .key = "1", .provider = "openai", .default_model = "gpt-5", .label = "OpenAI (API key)" },
        .{ .key = "2", .provider = "anthropic", .default_model = "claude-sonnet-4-6", .label = "Anthropic (API key or OAuth)", .supports_oauth = true },
        .{ .key = "3", .provider = "gemini", .default_model = "gemini-2.5-pro", .label = "Google Gemini (API key or OAuth)", .supports_oauth = true },
        .{ .key = "4", .provider = "openai-codex", .default_model = "gpt-5.3-codex", .label = "OpenAI Codex / ChatGPT Plus (OAuth)", .oauth_only = true, .supports_oauth = true },
        .{ .key = "5", .provider = "github-copilot", .default_model = "gpt-4.1", .label = "GitHub Copilot (OAuth)", .oauth_only = true, .supports_oauth = true },
        .{ .key = "6", .provider = "openrouter", .default_model = "anthropic/claude-sonnet-4.5", .label = "OpenRouter (API key)" },
    };

    if (explicit_init) {
        try writer.writeAll("\nWelcome to Zpi setup.\n\nChoose a provider to configure:\n");
    } else {
        try writer.writeAll("\nWelcome to Zpi — no provider credentials are configured yet.\n\nChoose a provider to set up:\n");
    }
    for (choices) |c| {
        try writer.print("  {s}) {s}\n", .{ c.key, c.label });
    }
    try writer.writeAll("  7) Custom provider (OpenAI / Anthropic / Gemini compatible relay)\n");
    try writer.writeAll("  q) Cancel\n\nSelection [1-7/q]: ");
    try writer.flush();

    const sel_raw = (try readOnboardingLine(a, io, input_file)) orelse return false;
    const sel = std.mem.trim(u8, sel_raw, " \t\r\n");
    if (sel.len == 0 or std.ascii.eqlIgnoreCase(sel, "q") or std.ascii.eqlIgnoreCase(sel, "quit")) return false;

    if (std.mem.eql(u8, sel, "7") or std.ascii.eqlIgnoreCase(sel, "custom")) {
        return runCustomProviderOnboarding(io, a, launch_cwd, env, input_file, writer, explicit_init);
    }

    const chosen: Choice = for (choices) |c| {
        if (std.mem.eql(u8, sel, c.key) or std.ascii.eqlIgnoreCase(sel, c.provider)) break c;
    } else {
        try writer.writeAll("Invalid selection. Run `zpi auth login <provider>` or `zpi auth set <provider> --stdin` anytime.\n");
        try writer.flush();
        return false;
    };

    var use_oauth = chosen.oauth_only;
    if (chosen.supports_oauth and !chosen.oauth_only) {
        try writer.print("Use [1] API key or [2] OAuth login for {s}? [1]: ", .{chosen.provider});
        try writer.flush();
        const mode_raw = (try readOnboardingLine(a, io, input_file)) orelse return false;
        const mode = std.mem.trim(u8, mode_raw, " \t\r\n");
        if (std.mem.eql(u8, mode, "2") or std.ascii.eqlIgnoreCase(mode, "oauth")) use_oauth = true;
    }

    if (try setupCredentialEndpointConflict(a, io, env, chosen.provider, use_oauth)) |conflict| {
        try writer.print(
            "Kept existing auth.json credential for '{s}': it is bound to {s}, while this setup targets {s}. Run `zpi auth logout {s}` and remove any conflicting models.json baseUrl before configuring a different endpoint.\n",
            .{ chosen.provider, conflict.existing, conflict.target, chosen.provider },
        );
        try writer.flush();
        return false;
    }

    if (use_oauth) {
        const login_args = [_][:0]const u8{ "login", chosen.provider };
        runAuth(io, a, launch_cwd, env, &login_args, null, writer) catch |err| switch (err) {
            error.CredentialEndpointConflict => return false,
            else => return err,
        };
    } else {
        // Disable terminal echo BEFORE printing the prompt so fast paste /
        // automated PTY input cannot echo the secret before tcsetattr runs.
        const saved = if (try input_file.isTty(io)) try terminal.hideEcho(input_file.handle) else null;
        defer if (saved) |mode| terminal.restore(input_file.handle, mode) catch {};

        try writer.print("Paste {s} API key (input hidden): ", .{chosen.provider});
        try writer.flush();
        const secret_raw = (try readOnboardingLine(a, io, input_file)) orelse return false;
        try writer.writeByte('\n');
        const secret = std.mem.trim(u8, secret_raw, " \t\r\n");
        if (secret.len == 0) return false;
        const builtin = catalog.findProvider(chosen.provider) orelse return error.ProviderNotConfigured;
        const saved_path = try oauth.save(a, io, env, chosen.provider, .{
            .kind = .api_key,
            .access = secret,
            .endpoint = builtin.base_url,
        });
        defer a.free(saved_path);
        try writer.print("Saved {s} API key to {s} (mode 0600).\n", .{ chosen.provider, saved_path });
    }
    // A models.json apiKey would shadow the credential just saved to auth.json,
    // but only drop it when it targets the same endpoint as the new credential.
    switch (try removeProviderModelApiKey(a, io, launch_cwd, env, chosen.provider)) {
        .removed, .unchanged => {},
        .kept_endpoint_conflict => try writer.print(
            "Kept existing models.json apiKey for '{s}': it is bound to a different endpoint than the new credential. Remove the conflicting baseUrl or set apiKey explicitly in models.json to use the new credential.\n",
            .{chosen.provider},
        ),
        .skipped_invalid_models => try writer.print(
            "Warning: models.json could not be read or is invalid; left it unchanged. The {s} credential was saved to auth.json.\n",
            .{chosen.provider},
        ),
    }

    const default_spec = try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ chosen.provider, chosen.default_model }, 0);
    defer a.free(default_spec);
    const set_default_args = [_][:0]const u8{ "set-default", default_spec };
    runModels(io, a, launch_cwd, env, &set_default_args, writer) catch {};
    if (sandbox.detectBackend(io, .auto)) |backend| {
        try writer.print("OS sandbox: {s} (default: workspace-write + /tmp).\n", .{@tagName(backend)});
    } else |_| {
        try writer.writeAll("Warning: OS sandbox unavailable on this host (install bwrap on Linux or pass --require-sandbox to fail closed).\n");
    }
    if (explicit_init) {
        try writer.writeAll("Setup complete — run `zpi` to start or `zpi doctor` to verify.\n");
    } else {
        try writer.writeAll("Setup complete — starting Zpi...\n\n");
    }
    try writer.flush();
    return true;
}

fn runCustomProviderOnboarding(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    input_file: std.Io.File,
    writer: *std.Io.Writer,
    explicit_init: bool,
) !bool {
    try writer.writeAll("\nConfigure Custom Provider:\n");
    try writer.writeAll("Provider ID (e.g. my-relay) [custom]: ");
    try writer.flush();
    const raw_pid = (try readOnboardingLine(a, io, input_file)) orelse return false;
    const trimmed_pid = std.mem.trim(u8, raw_pid, " \t\r\n");
    const provider_id = if (trimmed_pid.len > 0) trimmed_pid else "custom";
    if (!validProviderName(provider_id)) {
        try writer.writeAll("Invalid provider ID (use letters, digits, '_', '-', '.').\n");
        try writer.flush();
        return false;
    }

    try writer.writeAll("Base URL (e.g. http://127.0.0.1:3425/v1): ");
    try writer.flush();
    const raw_url = (try readOnboardingLine(a, io, input_file)) orelse return false;
    const base_url = std.mem.trim(u8, raw_url, " \t\r\n");
    if (base_url.len == 0) {
        try writer.writeAll("Invalid Base URL (must start with http:// or https://).\n");
        try writer.flush();
        return false;
    }
    const normalized_base_url = config.normalizeBaseUrl(a, base_url) catch {
        try writer.writeAll("Invalid Base URL (must be an http:// or https:// URL without query or fragment).\n");
        try writer.flush();
        return false;
    };

    try writer.writeAll("API protocol:\n  1) openai-completions (default)\n  2) openai-responses\n  3) anthropic-messages\n  4) google-generative-ai\nSelection [1]: ");
    try writer.flush();
    const raw_api = (try readOnboardingLine(a, io, input_file)) orelse return false;
    const trimmed_api = std.mem.trim(u8, raw_api, " \t\r\n");
    const api_name: []const u8 = if (trimmed_api.len == 0 or std.mem.eql(u8, trimmed_api, "1") or std.mem.eql(u8, trimmed_api, "openai-completions"))
        "openai-completions"
    else if (std.mem.eql(u8, trimmed_api, "2") or std.mem.eql(u8, trimmed_api, "openai-responses"))
        "openai-responses"
    else if (std.mem.eql(u8, trimmed_api, "3") or std.mem.eql(u8, trimmed_api, "anthropic-messages"))
        "anthropic-messages"
    else if (std.mem.eql(u8, trimmed_api, "4") or std.mem.eql(u8, trimmed_api, "google-generative-ai") or std.mem.eql(u8, trimmed_api, "gemini-generate-content") or std.mem.eql(u8, trimmed_api, "gemini"))
        "google-generative-ai"
    else {
        try writer.writeAll("Invalid API protocol selection.\n");
        try writer.flush();
        return false;
    };

    try writer.writeAll("Model ID (e.g. gpt-4o / claude-sonnet-4-6): ");
    try writer.flush();
    const raw_model = (try readOnboardingLine(a, io, input_file)) orelse return false;
    const model_id = std.mem.trim(u8, raw_model, " \t\r\n");
    if (!config.isSafeIdentifier(model_id)) {
        try writer.writeAll("Model ID cannot be empty or contain control or format characters.\n");
        try writer.flush();
        return false;
    }

    const secret = blk: {
        const saved = if (try input_file.isTty(io)) try terminal.hideEcho(input_file.handle) else null;
        defer if (saved) |mode| terminal.restore(input_file.handle, mode) catch {};
        try writer.writeAll("API key (input hidden; press Enter if relay needs none): ");
        try writer.flush();
        const raw_key = (try readOnboardingLine(a, io, input_file)) orelse return false;
        try writer.writeByte('\n');
        break :blk std.mem.trim(u8, raw_key, " \t\r\n");
    };

    const models_path = try resolveModelsFilePath(a, launch_cwd, env, null);
    var root = try readJsonObjectOrEmpty(a, io, models_path);
    const provs_gop = try root.getOrPut(a, "providers");
    if (!provs_gop.found_existing or provs_gop.value_ptr.* != .object) {
        provs_gop.value_ptr.* = .{ .object = .empty };
    }
    const entry_gop = try provs_gop.value_ptr.object.getOrPut(a, provider_id);
    var endpoint_changed = false;
    if (entry_gop.found_existing and entry_gop.value_ptr.* == .object) {
        if (existingProviderEndpoint(&entry_gop.value_ptr.object, provider_id)) |old_endpoint| {
            endpoint_changed = !sameBaseEndpoint(a, old_endpoint, normalized_base_url);
        } else {
            endpoint_changed = true;
        }
    }
    if (!entry_gop.found_existing or entry_gop.value_ptr.* != .object) {
        entry_gop.value_ptr.* = .{ .object = .empty };
    }
    if (endpoint_changed) clearEndpointBoundFields(&entry_gop.value_ptr.object);
    try entry_gop.value_ptr.object.put(a, "baseUrl", .{ .string = normalized_base_url });
    try entry_gop.value_ptr.object.put(a, "api", .{ .string = api_name });
    if (secret.len > 0) {
        // The new credential is stored in auth.json; drop any older models.json
        // apiKey so it cannot keep shadowing the new credential.
        _ = entry_gop.value_ptr.object.orderedRemove("apiKey");
    } else if (entry_gop.value_ptr.object.get("apiKey") == null) {
        try entry_gop.value_ptr.object.put(a, "apiKey", .{ .string = "local" });
    }
    const models_gop = try entry_gop.value_ptr.object.getOrPut(a, "models");
    if (!models_gop.found_existing or models_gop.value_ptr.* != .array) {
        models_gop.value_ptr.* = .{ .array = std.json.Array.init(a) };
    }
    var model_exists = false;
    for (models_gop.value_ptr.array.items) |item| {
        if (item == .object) {
            if (item.object.get("id")) |id_v| {
                if (id_v == .string and std.mem.eql(u8, id_v.string, model_id)) {
                    model_exists = true;
                    break;
                }
            }
        }
    }
    if (!model_exists) {
        var model_obj: std.json.ObjectMap = .empty;
        try model_obj.put(a, "id", .{ .string = model_id });
        try models_gop.value_ptr.array.append(.{ .object = model_obj });
    }

    // Save the new auth credential before rewriting models.json, and restore
    // the previous auth file if the models write fails, so neither store can
    // leave the other half-updated or lose the previously usable credential.
    var auth_snapshot: ?FileSnapshot = null;
    var saved_auth_path: ?[]const u8 = null;
    if (secret.len > 0) {
        const auth_path = (try oauth.authFilePath(a, env)) orelse return error.MissingHome;
        auth_snapshot = try snapshotFile(a, io, auth_path);
        saved_auth_path = try oauth.save(a, io, env, provider_id, .{
            .kind = .api_key,
            .access = secret,
            .endpoint = normalized_base_url,
        });
    }
    mcp_config.writeJsonPrivateAtomic(a, io, models_path, .{ .object = root }) catch |write_err| {
        if (auth_snapshot) |snapshot| {
            restoreFileSnapshot(io, snapshot) catch |rollback_err| {
                writer.print("Failed to write models.json ({s}); failed to roll back auth.json ({s}).\n", .{ @errorName(write_err), @errorName(rollback_err) }) catch {};
                writer.flush() catch {};
                if (saved_auth_path) |p| a.free(p);
                return rollback_err;
            };
        }
        if (saved_auth_path) |p| a.free(p);
        return write_err;
    };
    try writer.print("Saved custom provider '{s}' ({s}) to {s}\n", .{ provider_id, try config.redactEndpoint(a, normalized_base_url), models_path });
    if (saved_auth_path) |saved_path| {
        defer a.free(saved_path);
        try writer.print("Saved {s} API key to {s} (mode 0600).\n", .{ provider_id, saved_path });
    }
    if (endpoint_changed) {
        if (secret.len > 0) {
            try writer.print("Endpoint changed for '{s}': cleared old models.json credentials and headers bound to the previous endpoint.\n", .{provider_id});
        } else {
            try writer.print("Endpoint changed for '{s}': cleared old models.json credentials and headers bound to the previous endpoint, but no API key was entered for the new endpoint. Re-run `zpi init` with an API key if the new endpoint requires authentication.\n", .{provider_id});
        }
    }

    const default_spec = try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ provider_id, model_id }, 0);
    defer a.free(default_spec);
    const set_default_args = [_][:0]const u8{ "set-default", default_spec };
    runModels(io, a, launch_cwd, env, &set_default_args, writer) catch {};
    if (sandbox.detectBackend(io, .auto)) |backend| {
        try writer.print("OS sandbox: {s} (default: workspace-write + /tmp).\n", .{@tagName(backend)});
    } else |_| {
        try writer.writeAll("Warning: OS sandbox unavailable on this host (install bwrap on Linux or pass --require-sandbox to fail closed).\n");
    }
    if (explicit_init) {
        try writer.writeAll("Setup complete — run `zpi` to start or `zpi doctor` to verify.\n");
    } else {
        try writer.writeAll("Setup complete — starting Zpi...\n\n");
    }
    try writer.flush();
    return true;
}

const FileSnapshot = struct {
    path: []const u8,
    bytes: ?[]const u8,
};

fn snapshotFile(a: std.mem.Allocator, io: std.Io, path: []const u8) !FileSnapshot {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(oauth.max_auth_bytes + 1)) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return .{ .path = path, .bytes = null },
        error.StreamTooLong => return error.InvalidAuthFile,
        else => return err,
    };
    if (bytes.len > oauth.max_auth_bytes) return error.InvalidAuthFile;
    return .{ .path = path, .bytes = bytes };
}

fn restoreFileSnapshot(io: std.Io, snapshot: FileSnapshot) !void {
    if (snapshot.bytes) |bytes| {
        if (std.fs.path.dirname(snapshot.path)) |parent| {
            if (parent.len > 0) try std.Io.Dir.cwd().createDirPath(io, parent);
        }
        var atomic = try std.Io.Dir.cwd().createFileAtomic(io, snapshot.path, .{
            .permissions = try @import("platform").filesystem.privatePermissions(),
            .replace = true,
        });
        defer atomic.deinit(io);
        try @import("platform").filesystem.restrictPrivate(atomic.file);
        try atomic.file.writePositionalAll(io, bytes, 0);
        try atomic.file.sync(io);
        try atomic.replace(io);
    } else {
        std.Io.Dir.cwd().deleteFile(io, snapshot.path) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => {},
            else => return err,
        };
    }
}

const ModelApiKeyCleanup = enum {
    removed,
    unchanged,
    kept_endpoint_conflict,
    skipped_invalid_models,
};

fn sameBaseEndpoint(a: std.mem.Allocator, left: []const u8, right: []const u8) bool {
    const left_n = config.normalizeBaseUrl(a, left) catch return false;
    const right_n = config.normalizeBaseUrl(a, right) catch return false;
    return std.mem.eql(u8, left_n, right_n);
}

const CredentialEndpointConflict = struct {
    existing: []const u8,
    target: []const u8,
};

fn normalizeLoginEndpoint(a: std.mem.Allocator, raw: []const u8) anyerror![]const u8 {
    return config.normalizeBaseUrl(a, raw);
}

/// Endpoint a built-in init credential will be bound to. GitHub Copilot's
/// endpoint comes from the token exchange and is checked by the login guard.
fn targetSetupEndpoint(
    a: std.mem.Allocator,
    provider: []const u8,
    env: *const std.process.Environ.Map,
    use_oauth: bool,
) ![]const u8 {
    const builtin = catalog.findProvider(provider) orelse return error.ProviderNotConfigured;
    if (!use_oauth) return config.normalizeBaseUrl(a, builtin.base_url);
    const raw = if (builtin.base_url_env) |name| env.get(name) orelse builtin.base_url else builtin.base_url;
    return config.normalizeBaseUrl(a, raw);
}

/// Endpoint stored with an auth.json credential; credentials written without
/// an explicit binding belong to the provider's built-in endpoint.
fn credentialStoredEndpoint(
    a: std.mem.Allocator,
    provider: []const u8,
    cred: oauth.StoredCredential,
) ![]const u8 {
    if (cred.endpoint) |raw| return config.normalizeBaseUrl(a, raw);
    const builtin = catalog.findProvider(provider) orelse return error.ProviderNotConfigured;
    return config.normalizeBaseUrl(a, builtin.base_url);
}

fn setupCredentialEndpointConflict(
    a: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    provider: []const u8,
    use_oauth: bool,
) !?CredentialEndpointConflict {
    const existing = try oauth.load(a, io, env, provider);
    // Login compares the exchanged endpoint with the stored one before saving.
    if (use_oauth and std.mem.eql(u8, catalog.normalizeProviderAlias(provider), "github-copilot")) {
        if (existing) |cred| _ = try credentialStoredEndpoint(a, provider, cred);
        return null;
    }
    const target_endpoint = try targetSetupEndpoint(a, provider, env, use_oauth);
    const cred = existing orelse return null;
    const existing_endpoint = try credentialStoredEndpoint(a, provider, cred);
    if (std.mem.eql(u8, existing_endpoint, target_endpoint)) return null;
    return .{
        .existing = try config.redactEndpoint(a, existing_endpoint),
        .target = try config.redactEndpoint(a, target_endpoint),
    };
}

fn existingProviderEndpoint(entry: *const std.json.ObjectMap, provider: []const u8) ?[]const u8 {
    if (entry.get("baseUrl")) |base| {
        return if (base == .string and base.string.len > 0) base.string else null;
    }
    if (catalog.findProvider(provider)) |bp| return bp.base_url;
    return null;
}

fn modelPinsBaseUrl(model: *const std.json.ObjectMap) bool {
    const base = model.get("baseUrl") orelse return false;
    return base == .string and base.string.len > 0;
}

fn modelEntryPinsBaseUrl(entry: *const std.json.ObjectMap, model_id: []const u8) bool {
    const models_val = entry.get("models") orelse return false;
    if (models_val != .array) return false;
    for (models_val.array.items) |item| {
        if (item != .object) continue;
        const id_val = item.object.get("id") orelse continue;
        if (id_val == .string and std.mem.eql(u8, id_val.string, model_id)) return modelPinsBaseUrl(&item.object);
    }
    return false;
}

/// Provider credentials/headers bind to provider.baseUrl; model and
/// modelOverrides headers bind to that model's effective base URL (its own
/// baseUrl if pinned, else the provider baseUrl).
fn clearEndpointBoundFields(entry: *std.json.ObjectMap) void {
    _ = entry.orderedRemove("apiKey");
    _ = entry.orderedRemove("headers");
    if (entry.getPtr("models")) |models_ptr| {
        if (models_ptr.* == .array) {
            for (models_ptr.array.items) |*item| {
                if (item.* != .object) continue;
                if (modelPinsBaseUrl(&item.object)) continue;
                _ = item.object.orderedRemove("headers");
            }
        }
    }
    if (entry.getPtr("modelOverrides")) |overrides_ptr| {
        if (overrides_ptr.* == .object) {
            var it = overrides_ptr.object.iterator();
            while (it.next()) |kv| {
                if (kv.value_ptr.* != .object) continue;
                if (modelEntryPinsBaseUrl(entry, kv.key_ptr.*)) continue;
                _ = kv.value_ptr.object.orderedRemove("headers");
            }
        }
    }
}

fn removeProviderModelApiKey(
    a: std.mem.Allocator,
    io: std.Io,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    provider: []const u8,
) !ModelApiKeyCleanup {
    const path = try resolveModelsFilePath(a, launch_cwd, env, null);
    var root = readJsonObjectOrEmpty(a, io, path) catch |err| switch (err) {
        error.InvalidModelsConfig, error.InvalidModelsUtf8 => return .skipped_invalid_models,
        else => return err,
    };
    const provs_ptr = root.getPtr("providers") orelse return .unchanged;
    if (provs_ptr.* != .object) return .unchanged;
    const entry_ptr = provs_ptr.object.getPtr(provider) orelse return .unchanged;
    if (entry_ptr.* != .object) return .unchanged;
    if (entry_ptr.object.get("apiKey") == null) return .unchanged;
    const builtin = catalog.findProvider(provider) orelse return .kept_endpoint_conflict;
    const key_endpoint_raw: ?[]const u8 = blk: {
        if (entry_ptr.object.get("baseUrl")) |base| {
            break :blk if (base == .string and base.string.len > 0) base.string else null;
        }
        break :blk builtin.base_url;
    };
    const key_endpoint = if (key_endpoint_raw) |raw| config.normalizeBaseUrl(a, raw) catch null else null;
    if (key_endpoint == null) return .kept_endpoint_conflict;
    // Compare against the endpoint actually stored on the credential init just
    // saved: OAuth logins can bind an env-overridden endpoint.
    const saved_cred = (try oauth.load(a, io, env, provider)) orelse return .kept_endpoint_conflict;
    const credential_endpoint = credentialStoredEndpoint(a, provider, saved_cred) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .kept_endpoint_conflict,
    };
    if (!std.mem.eql(u8, key_endpoint.?, credential_endpoint)) return .kept_endpoint_conflict;
    if (!entry_ptr.object.orderedRemove("apiKey")) return .unchanged;
    try mcp_config.writeJsonPrivateAtomic(a, io, path, .{ .object = root });
    return .removed;
}

fn readOnboardingLine(a: std.mem.Allocator, io: std.Io, file: std.Io.File) !?[]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var byte: [1]u8 = undefined;
    while (out.items.len < 4096) {
        const n = file.readStreaming(io, &.{&byte}) catch return null;
        if (n == 0) {
            if (out.items.len == 0) return null;
            break;
        }
        if (byte[0] == '\n') break;
        if (byte[0] == '\r') continue;
        if (byte[0] == 0x03 or byte[0] == 0x04) return null;
        try out.append(a, byte[0]);
    }
    return try out.toOwnedSlice(a);
}

fn collectSyncTargets(
    a: std.mem.Allocator,
    io: std.Io,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    models_file_override: ?[]const u8,
    provider_filter: ?[]const u8,
) ![]catalog.ProviderSyncTarget {
    _ = launch_cwd;
    var targets: std.ArrayList(catalog.ProviderSyncTarget) = .empty;
    const canonical_filter = if (provider_filter) |f| catalog.normalizeProviderAlias(f) else null;
    const providers_obj: ?std.json.ObjectMap = blk: {
        const providers_val = config.loadProviders(a, io, env, models_file_override) catch |err| switch (err) {
            error.InvalidModelsConfig, error.InvalidModelsEnvJson, error.ModelsEnvJsonTooLarge, error.InvalidBaseUrl, error.OutOfMemory, error.Canceled => return err,
            else => break :blk null,
        };
        break :blk if (providers_val) |pv| (if (pv == .object) pv.object else null) else null;
    };

    // Resolve each provider's endpoint and credentials through the same
    // endpoint-bound configuration path used for normal requests, so an
    // endpoint changed by environment or models config can never inherit a
    // credential from another source.
    for (catalog.builtin_providers) |bp| {
        // Skip openai-codex native /models (Codex uses ChatGPT responses backend; enriched via models.dev / builtin).
        if (std.mem.eql(u8, bp.id, "openai-codex")) continue;
        if (canonical_filter) |filter| {
            if (!std.mem.eql(u8, bp.id, filter)) continue;
        }

        const selection = config.load(a, io, env, .{
            .provider = bp.id,
            .models_file = models_file_override,
            .provider_scope = true,
        }) catch |err| switch (err) {
            error.MissingProviderEndpoint,
            error.ProviderNotConfigured,
            error.MissingCredentialEnvironment,
            error.InvalidCredential,
            error.HeadersTooLarge,
            => continue,
            else => return err,
        };

        // OpenRouter's /v1/models is public; other providers require credentials.
        if (selection.api_key.len == 0 and !std.mem.eql(u8, bp.id, "openrouter")) continue;

        const models_url = if (bp.models_url != null and std.mem.eql(u8, selection.base_endpoint, bp.base_url))
            bp.models_url.?
        else blk: {
            const trimmed = std.mem.trimEnd(u8, selection.base_endpoint, "/");
            if (std.mem.endsWith(u8, trimmed, "/models")) break :blk trimmed;
            break :blk try std.fmt.allocPrint(a, "{s}/models", .{trimmed});
        };

        try targets.append(a, .{
            .provider = bp.id,
            .api = selection.api,
            .models_url = models_url,
            .credential = selection.api_key,
            .is_oauth_bearer = selection.use_oauth_bearer,
            .extra_headers = selection.headers,
            .subscription = bp.subscription,
        });
    }

    // Also sync custom providers in models.json that resolve to a base URL and credential.
    if (providers_obj) |po| {
        var it = po.iterator();
        while (it.next()) |kv| {
            const pname = kv.key_ptr.*;
            if (catalog.findProvider(pname) != null) continue;
            if (canonical_filter) |filter| {
                if (!std.mem.eql(u8, pname, filter)) continue;
            }
            if (kv.value_ptr.* != .object) continue;
            const entry = kv.value_ptr.object;
            const bu_val = entry.get("baseUrl") orelse continue;
            if (bu_val != .string or bu_val.string.len == 0) continue;
            const selection = config.load(a, io, env, .{
                .provider = pname,
                .models_file = models_file_override,
                .provider_scope = true,
            }) catch |err| switch (err) {
                error.MissingProviderEndpoint,
                error.ProviderNotConfigured,
                error.MissingCredentialEnvironment,
                error.InvalidCredential,
                error.HeadersTooLarge,
                => continue,
                else => return err,
            };
            const trimmed = std.mem.trimEnd(u8, selection.base_endpoint, "/");
            const models_url = if (std.mem.endsWith(u8, trimmed, "/models"))
                trimmed
            else
                try std.fmt.allocPrint(a, "{s}/models", .{trimmed});
            try targets.append(a, .{
                .provider = pname,
                .api = selection.api,
                .models_url = models_url,
                .credential = selection.api_key,
                .is_oauth_bearer = selection.use_oauth_bearer,
                .extra_headers = selection.headers,
            });
        }
    }

    return targets.toOwnedSlice(a);
}

fn authStatus(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    models_file_override: ?[]const u8,
    writer: *std.Io.Writer,
) !void {
    const path = resolveModelsFilePath(a, launch_cwd, env, models_file_override) catch null;
    const auth_path = oauth.authFilePath(a, env) catch null;
    const providers_obj: ?std.json.ObjectMap = blk: {
        const providers_val = config.loadProviders(a, io, env, models_file_override) catch |err| switch (err) {
            error.InvalidModelsConfig, error.InvalidModelsEnvJson, error.ModelsEnvJsonTooLarge, error.InvalidBaseUrl, error.OutOfMemory, error.Canceled => return err,
            else => break :blk null,
        };
        break :blk if (providers_val) |pv| (if (pv == .object) pv.object else null) else null;
    };
    const stored_auth = oauth.loadAll(a, io, env) catch &[_]oauth.NamedCredential{};
    const now = oauth.nowEpochSeconds(io);

    const user_settings = settings_mod.load(a, io, launch_cwd, env) catch settings_mod.Settings{};
    const def_prov = user_settings.default_provider orelse "openai";
    if (!config.isSafeIdentifier(def_prov)) return error.InvalidSettings;
    try writer.print("Default provider: {s}\n", .{def_prov});
    if (path) |p| try writer.print("Models file:      {s}\n", .{p});
    if (auth_path) |ap| try writer.print("Auth file:        {s}\n", .{ap});
    try writer.writeAll("\nProviders (presence only; secrets are never shown):\n");

    for (catalog.builtin_providers) |bp| {
        const cfg_entry = if (providers_obj) |po| po.get(bp.id) else null;
        const oauth_entry = findNamedCred(stored_auth, bp.id);
        try writer.print("  {s:<16} ", .{bp.id});
        try writeProviderCredStatus(writer, env, cfg_entry, bp.env_keys, oauth_entry, now);
        try writer.writeByte('\n');
    }
    if (providers_obj) |po| {
        var it = po.iterator();
        while (it.next()) |kv| {
            const pname = kv.key_ptr.*;
            if (catalog.findProvider(pname) != null) continue;
            const oauth_entry = findNamedCred(stored_auth, pname);
            try writer.print("  {s:<16} ", .{pname});
            try writeProviderCredStatus(writer, env, kv.value_ptr.*, &.{}, oauth_entry, now);
            try writer.writeByte('\n');
        }
    }

    var has_mcp_auth = false;
    for (stored_auth) |sc| {
        if (!std.mem.startsWith(u8, sc.provider, "mcp:")) continue;
        if (!config.isSafeIdentifier(sc.provider)) continue;
        if (!has_mcp_auth) {
            try writer.writeAll("\nMCP OAuth tokens (redacted):\n");
            has_mcp_auth = true;
        }
        try writer.print("  {s:<16} ", .{sc.provider});
        try writeOAuthEntryStatus(writer, sc.cred, now);
        try writer.writeByte('\n');
    }
}

fn findNamedCred(list: []const oauth.NamedCredential, provider: []const u8) ?oauth.StoredCredential {
    for (list) |item| {
        if (std.mem.eql(u8, item.provider, provider)) return item.cred;
    }
    return null;
}

fn writeProviderCredStatus(
    writer: *std.Io.Writer,
    env: *const std.process.Environ.Map,
    cfg_entry: ?std.json.Value,
    env_keys: []const []const u8,
    oauth_entry: ?oauth.StoredCredential,
    now: i64,
) !void {
    if (cfg_entry) |entry| {
        if (entry == .object) {
            if (entry.object.get("apiKey")) |kval| {
                if (kval == .string and kval.string.len > 0) {
                    const raw = kval.string;
                    if (std.mem.startsWith(u8, raw, "$") and validEnvName(raw[1..])) {
                        const var_name = raw[1..];
                        const present = if (env.get(var_name)) |v| v.len > 0 else false;
                        try writer.print("configured via models.json (${s}: {s})", .{ var_name, if (present) "set" else "unset" });
                        return;
                    }
                    try writer.writeAll("configured via models.json (stored credential, redacted)");
                    return;
                }
            }
        }
    }
    for (env_keys) |env_name| {
        if (env.get(env_name)) |v| {
            if (v.len > 0) {
                try writer.print("set via env {s}", .{env_name});
                return;
            }
        }
    }
    if (oauth_entry) |cred| {
        try writeOAuthEntryStatus(writer, cred, now);
        return;
    }
    try writer.writeAll("not set");
}

fn writeOAuthEntryStatus(writer: *std.Io.Writer, cred: oauth.StoredCredential, now: i64) !void {
    if (cred.kind == .api_key) {
        try writer.writeAll("logged in via auth.json (api_key, redacted)");
        return;
    }
    if (cred.expires > 0 and now >= cred.expires) {
        if (cred.refresh != null) {
            try writer.writeAll("logged in via auth.json (oauth, expired; auto-refreshable)");
        } else {
            try writer.writeAll("logged in via auth.json (oauth, expired; re-login needed)");
        }
    } else if (cred.expires > 0) {
        const rem_mins = @divTrunc(cred.expires - now, 60);
        try writer.print("logged in via auth.json (oauth, active, ~{d}m remaining{s})", .{
            rem_mins,
            if (cred.refresh != null) ", refreshable" else "",
        });
    } else {
        try writer.writeAll("logged in via auth.json (oauth, active)");
    }
}

fn formatContextLabel(a: std.mem.Allocator, ctx: u32) ![]const u8 {
    if (ctx == 0) return "unknown";
    if (ctx >= 1_000_000) return try std.fmt.allocPrint(a, "{d}M", .{ctx / 1_000_000});
    if (ctx >= 1_000) return try std.fmt.allocPrint(a, "{d}k", .{ctx / 1_000});
    return try std.fmt.allocPrint(a, "{d}", .{ctx});
}

fn formatCostLabel(a: std.mem.Allocator, provider: []const u8, maybe_cost: ?config.ModelCost) ![]const u8 {
    if (catalog.findProvider(provider)) |bp| {
        if (bp.subscription) return "subscription";
    }
    const c = maybe_cost orelse return "cost=n/a";
    if (c.isZero()) return "free/sub";
    return try std.fmt.allocPrint(a, "${d:.2}/${d:.2}", .{ c.input, c.output });
}

fn parseRemoteTransport(raw: []const u8) ?mcp_config.Transport {
    if (std.mem.eql(u8, raw, "http") or std.mem.eql(u8, raw, "streamable-http")) return .http;
    if (std.mem.eql(u8, raw, "sse")) return .sse;
    return null;
}

fn parseHeaderPair(raw: []const u8) !mcp_config.Header {
    const sep = std.mem.indexOfScalar(u8, raw, '=') orelse std.mem.indexOfScalar(u8, raw, ':') orelse return error.InvalidMcpArguments;
    const name = std.mem.trim(u8, raw[0..sep], " \t");
    const value = std.mem.trim(u8, raw[sep + 1 ..], " \t");
    if (name.len == 0) return error.InvalidMcpArguments;
    return .{ .name = name, .value = value };
}

fn resolveModelsFilePath(
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    override_path: ?[]const u8,
) ![]const u8 {
    if (override_path) |p| return p;
    if (env.get("ZPI_MODELS_FILE")) |p| {
        if (p.len > 0) return p;
    }
    const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
    return try std.fs.path.join(a, &.{ dir, "models.json" });
}

fn readJsonObjectOrEmpty(a: std.mem.Allocator, io: std.Io, path: []const u8) !std.json.ObjectMap {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(max_file_bytes + 1)) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return .empty,
        error.StreamTooLong => return error.InvalidModelsConfig,
        else => return err,
    };
    if (text.len > max_file_bytes) return error.InvalidModelsConfig;
    const normalized = try models_json.normalize(a, text);
    const parsed = std.json.parseFromSlice(std.json.Value, a, normalized, .{ .parse_numbers = false }) catch return error.InvalidModelsConfig;
    if (parsed.value != .object) return error.InvalidModelsConfig;
    return parsed.value.object;
}

fn validProviderName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-' or c == '.')) return false;
    }
    return true;
}

fn validAuthProviderName(name: []const u8) bool {
    if (std.mem.startsWith(u8, name, "mcp:")) {
        return mcp_config.validateServerName(name[4..]);
    }
    return validProviderName(name);
}

fn validEnvName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (!(std.ascii.isAlphabetic(name[0]) or name[0] == '_')) return false;
    for (name[1..]) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    return true;
}

fn validApiString(name: []const u8) bool {
    return std.mem.eql(u8, name, "openai-completions") or
        std.mem.eql(u8, name, "openai-responses") or
        std.mem.eql(u8, name, "anthropic-messages") or
        std.mem.eql(u8, name, "gemini-generate-content") or
        std.mem.eql(u8, name, "google-generative-ai") or
        std.mem.eql(u8, name, "gemini");
}

fn apiLabel(api: config.Api) []const u8 {
    return api.label();
}

const auth_help =
    \\Usage:
    \\  zpi auth status [--models-file PATH]
    \\  zpi auth login <provider> [--manual] [--no-browser] [--stdin] [--code CODE] [--client-id ID] [--scope SCOPE] [--allow-loopback-web-fetch]
    \\  zpi auth logout <provider>
    \\  zpi auth set <provider> [--api-key-env ENV | --stdin] [--base-url URL] [--api API] [--models-file PATH]
    \\  zpi auth remove <provider> [--models-file PATH]
    \\
    \\Supported login providers:
    \\  openai-codex (codex), github-copilot (copilot), anthropic (claude),
    \\  gemini (google-gemini-cli), openrouter, opencode-go (opencode), mcp:<name>
    \\
    \\Credentials are stored with 0600 permissions and never printed to stdout/stderr.
    \\
;

const models_help =
    \\Usage:
    \\  zpi models list [--provider NAME] [--models-file PATH] [--all]
    \\  zpi models sync [--provider NAME] [--no-models-dev] [--models-dev-url URL] [--models-file PATH]
    \\  zpi models set-default <provider>/<model>
    \\
;

const mcp_help =
    \\Usage:
    \\  zpi mcp list [--cwd PATH] [--trust-project-mcp] [--no-mcp-config]
    \\  zpi mcp add <name> -- <command> [args...]
    \\  zpi mcp add <name> --url <url> [--transport http|sse] [--header K=V]... [--oauth] [--oauth-client-id ID] [--oauth-scope SCOPE]
    \\  zpi mcp login <name> [--manual] [--no-browser] [--code CODE] [--client-id ID] [--scope SCOPE] [--allow-loopback-web-fetch]
    \\  zpi mcp remove <name>
    \\  zpi mcp serve [--http] [--port PORT] [--workspace DIR] [--read-only] [--allow-playground] [--cors-origin ORIGIN]
    \\
;

pub fn resolveAppPlugin(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    plugin_id: []const u8,
) !?plugin_manifest.Manifest {
    const dir = (try mcp_config.resolveAgentDir(a, launch_cwd, env)) orelse return error.MissingHome;
    const path = try std.fs.path.join(a, &.{ dir, "settings.json" });
    const root = try readJsonObjectOrEmpty(a, io, path);
    if (root.get("plugins")) |list_val| {
        if (list_val == .array) {
            for (list_val.array.items) |item| {
                if (item != .string) continue;
                const m = plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), item.string) catch continue;
                if (std.mem.eql(u8, m.id, plugin_id)) return m;
            }
        }
    }
    const managed = try std.fs.path.join(a, &.{ dir, "plugins", plugin_id });
    if (plugin_manifest.loadWithHome(a, io, launch_cwd, @import("platform").env.homeDir(env), managed)) |m| {
        if (std.mem.eql(u8, m.id, plugin_id)) return m;
    } else |_| {}
    return null;
}

pub fn buildAppPluginArgv(
    a: std.mem.Allocator,
    manifest: plugin_manifest.Manifest,
    self_exe: ?[]const u8,
    pass_args: []const [:0]const u8,
) ![]const []const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    switch (manifest.runtime) {
        .executable => try argv.append(a, manifest.entry),
        .node => {
            try argv.append(a, "node");
            try argv.append(a, manifest.entry);
        },
    }
    if (std.mem.eql(u8, manifest.id, "web")) {
        var has_binary = false;
        var has_help = false;
        for (pass_args) |arg| {
            if (std.mem.eql(u8, arg, "--binary") or std.mem.startsWith(u8, arg, "--binary=")) has_binary = true;
            if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) has_help = true;
        }
        if (!has_binary and !has_help) {
            if (self_exe) |exe| {
                try argv.append(a, "--binary");
                try argv.append(a, exe);
            }
        }
    }
    for (pass_args) |arg| try argv.append(a, arg);
    return argv.items;
}

pub fn runAppPlugin(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    plugin_id: []const u8,
    pass_args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    const manifest = (try resolveAppPlugin(io, a, launch_cwd, env, plugin_id)) orelse {
        if (std.mem.eql(u8, plugin_id, "web")) {
            if (hasHelpFlag(pass_args)) {
                try writer.writeAll(web_help);
                return;
            }
            return error.WebPluginNotInstalled;
        }
        return error.PluginNotFound;
    };
    if (manifest.kind != .app) return error.PluginNotApp;
    const self_exe = std.process.executablePathAlloc(io, a) catch null;
    const argv = try buildAppPluginArgv(a, manifest, self_exe, pass_args);
    try writer.flush();
    if (@import("builtin").os.tag != .windows) {
        return std.process.replace(io, .{
            .argv = argv,
            .environ_map = env,
        });
    }
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .environ_map = env,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) std.process.exit(code),
        else => std.process.exit(1),
    }
}

pub fn runWeb(
    io: std.Io,
    a: std.mem.Allocator,
    launch_cwd: []const u8,
    env: *const std.process.Environ.Map,
    args: []const [:0]const u8,
    writer: *std.Io.Writer,
) !void {
    return runAppPlugin(io, a, launch_cwd, env, "web", args, writer);
}

const plugin_help =
    \\Usage:
    \\  zpi plugin list
    \\  zpi plugin add <path-or-manifest>
    \\  zpi plugin install <github-url-or-local> [--subdir PATH] [--ref REF]
    \\  zpi plugin update [id]
    \\  zpi plugin remove <id-or-path> [--purge]
    \\  zpi plugin run <id> [args...]
    \\  zpi plugin init <dir> [--id NAME] [--ts | --zig]
    \\
    \\Examples:
    \\  zpi plugin install syuchua/zpi-plugins/plugins/memory
    \\  zpi plugin install syuchua/zpi-plugins/plugins/web
    \\  zpi plugin install https://github.com/syuchua/zpi-plugins/tree/main/plugins/lsp
    \\  zpi plugin update
    \\  zpi plugin init ./my-zig-plugin --zig
    \\
    \\Plugins are installed under ~/.zpi/agent/plugins/<id>, stored in ~/.zpi/agent/settings.json ("plugins"),
    \\and run as isolated worker processes (default) or standalone app plugins (`kind: "app"`, e.g. `zpi web`).
    \\
;

const web_help =
    \\Usage:
    \\  zpi web [--workspace DIR] [--edit] [--provider ID] [--model ID] [--endpoint URL]
    \\  zpi web --export-extension DIR [--wasm PATH]
    \\
    \\The Zpi Web UI is an optional pure-Zig plugin (zero Node.js required).
    \\Install it with:
    \\  zpi plugin install syuchua/zpi-plugins/plugins/web
    \\
;

const zig_plugin_build_template =
    \\const std = @import("std");
    \\
    \\pub fn build(b: *std.Build) void {{
    \\    const target = b.standardTargetOptions(.{{}});
    \\    const optimize = b.standardOptimizeOption(.{{}});
    \\    const exe = b.addExecutable(.{{
    \\        .name = "{s}",
    \\        .root_module = b.createModule(.{{
    \\            .root_source_file = b.path("src/main.zig"),
    \\            .target = target,
    \\            .optimize = optimize,
    \\        }}),
    \\    }});
    \\    b.installArtifact(exe);
    \\}}
    \\
;

const zig_plugin_main_template =
    \\const std = @import("std");
    \\
    \\const caps = [_][]const u8{{ "tools", "commands", "session_hooks", "cancel", "progress" }};
    \\
    \\fn writeLine(io: std.Io, a: std.mem.Allocator, value: anytype) !void {{
    \\    const json = try std.json.Stringify.valueAlloc(a, value, .{{}});
    \\    defer a.free(json);
    \\    const line = try std.fmt.allocPrint(a, "{{s}}\n", .{{json}});
    \\    defer a.free(line);
    \\    try std.Io.File.stdout().writeStreamingAll(io, line);
    \\}}
    \\
    \\pub fn main(init: std.process.Init) !void {{
    \\    const a = init.gpa;
    \\    const io = init.io;
    \\    const args = try init.minimal.args.toSlice(init.arena.allocator());
    \\    if (args.len != 3 or !std.mem.eql(u8, args[1], "--worker")) return error.InvalidArguments;
    \\    const plugin_id = args[2];
    \\
    \\    try writeLine(io, a, .{{
    \\        .type = "hello",
    \\        .protocolMajor = 1,
    \\        .protocolMinor = 0,
    \\        .pluginId = plugin_id,
    \\        .pluginApiMajor = 1,
    \\        .capabilities = caps,
    \\        .requires = caps,
    \\    }});
    \\
    \\    var in_buf: [16 * 1024]u8 = undefined;
    \\    var reader = std.Io.File.stdin().readerStreaming(io, &in_buf);
    \\
    \\    // Expect hello_ok
    \\    const ack_line = (try reader.interface.takeDelimiter('\n')) orelse return;
    \\    const ack = try std.json.parseFromSlice(std.json.Value, a, ack_line, .{{}});
    \\    defer ack.deinit();
    \\
    \\    while (try reader.interface.takeDelimiter('\n')) |raw_line| {{
    \\        if (raw_line.len == 0) continue;
    \\        var arena = std.heap.ArenaAllocator.init(a);
    \\        defer arena.deinit();
    \\        const aa = arena.allocator();
    \\        const parsed = std.json.parseFromSliceLeaky(std.json.Value, aa, raw_line, .{{}}) catch continue;
    \\        if (parsed != .object) continue;
    \\        const msg_type = parsed.object.get("type") orelse continue;
    \\        if (msg_type != .string or !std.mem.eql(u8, msg_type.string, "request")) continue;
    \\        const id_val = parsed.object.get("id") orelse continue;
    \\        if (id_val != .integer) continue;
    \\        const op_val = parsed.object.get("op") orelse continue;
    \\        if (op_val != .string) continue;
    \\        const op = op_val.string;
    \\
    \\        if (std.mem.eql(u8, op, "setup")) {{
    \\            try writeLine(io, aa, .{{
    \\                .type = "response",
    \\                .id = id_val.integer,
    \\                .ok = true,
    \\                .result = .{{
    \\                    .tools = .{{
    \\                        .{{
    \\                            .name = "ping",
    \\                            .description = "Example Zig worker tool from {s}",
    \\                            .parameters = .{{
    \\                                .type = "object",
    \\                                .properties = .{{
    \\                                    .message = .{{ .type = "string" }},
    \\                                }},
    \\                                .additionalProperties = false,
    \\                            }},
    \\                        }},
    \\                    }},
    \\                    .commands = .{{
    \\                        .{{
    \\                            .name = "status",
    \\                            .description = "Show status for {s}",
    \\                        }},
    \\                    }},
    \\                    .hooks = [_][]const u8{{}},
    \\                }},
    \\            }});
    \\        }} else if (std.mem.eql(u8, op, "tool_execute")) {{
    \\            var msg: []const u8 = "pong";
    \\            if (parsed.object.get("payload")) |pl| {{
    \\                if (pl == .object) {{
    \\                    if (pl.object.get("arguments")) |tool_args| {{
    \\                        if (tool_args == .object) {{
    \\                            if (tool_args.object.get("message")) |m| {{
    \\                                if (m == .string and m.string.len > 0) msg = m.string;
    \\                            }}
    \\                        }}
    \\                    }}
    \\                }}
    \\            }}
    \\            const text = try std.fmt.allocPrint(aa, "{{s}} (from {s})", .{{msg}});
    \\            try writeLine(io, aa, .{{ .type = "response", .id = id_val.integer, .ok = true, .result = .{{ .text = text }} }});
    \\        }} else if (std.mem.eql(u8, op, "command_execute")) {{
    \\            try writeLine(io, aa, .{{ .type = "response", .id = id_val.integer, .ok = true, .result = .{{ .text = "{s} ready" }} }});
    \\        }} else if (std.mem.eql(u8, op, "dispose")) {{
    \\            try writeLine(io, aa, .{{ .type = "response", .id = id_val.integer, .ok = true, .result = null }});
    \\            return;
    \\        }} else {{
    \\            try writeLine(io, aa, .{{ .type = "response", .id = id_val.integer, .ok = true, .result = null }});
    \\        }}
    \\    }}
    \\}}
    \\
;

const plugin_dts_template =
    \\export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
    \\export type JsonSchema = { [key: string]: JsonValue };
    \\export type SessionReason = 'startup' | 'new' | 'resume' | 'exit';
    \\export interface SessionView { readonly id: string; readonly cwd: string; }
    \\export interface SessionContext { readonly session: SessionView; }
    \\export interface OperationContext extends SessionContext { readonly signal: AbortSignal; progress(text: string): void; }
    \\export interface ToolResult { text: string; details?: JsonValue; }
    \\export interface CommandResult { text: string; }
    \\export interface ToolDefinition<Args extends Record<string, JsonValue> = Record<string, JsonValue>> {
    \\  name: string;
    \\  description: string;
    \\  parameters: JsonSchema & { type: 'object' };
    \\  run(args: Args, context: OperationContext): ToolResult | Promise<ToolResult>;
    \\}
    \\export interface CommandDefinition {
    \\  name: string;
    \\  description: string;
    \\  run(argumentsText: string, context: OperationContext): CommandResult | Promise<CommandResult>;
    \\}
    \\export interface TurnEndEvent { readonly reason: string; readonly hasToolCalls: boolean; }
    \\export interface ToolResultEvent { readonly tool: string; readonly isError: boolean; readonly summary: string; readonly path?: string; }
    \\export interface ToolResultHookReturn { appendNote: string; }
    \\export interface ContextSnippetEvent { readonly reason: 'startup' | 'compaction' | 'new' | 'resume'; }
    \\export interface ContextSnippetHookReturn { text: string; }
    \\export interface RenderBlockEvent {
    \\  readonly kind: 'mermaid' | 'latex' | 'code';
    \\  readonly lang: string;
    \\  readonly content: string;
    \\  readonly width: number;
    \\  readonly colorMode: 'truecolor' | 'ansi256' | 'ansi16' | 'none';
    \\  readonly theme?: string;
    \\}
    \\export interface RenderBlockHookReturn { text: string; }
    \\export interface PluginApi {
    \\  tool<Args extends Record<string, JsonValue> = Record<string, JsonValue>>(definition: ToolDefinition<Args>): void;
    \\  command(definition: CommandDefinition): void;
    \\  on(event: 'session_open', handler: (event: { readonly reason: 'startup' | 'new' | 'resume' }, context: SessionContext) => void | Promise<void>): void;
    \\  on(event: 'session_close', handler: (event: { readonly reason: 'new' | 'resume' | 'exit' }, context: SessionContext) => void | Promise<void>): void;
    \\  on(event: 'turn_end', handler: (event: TurnEndEvent, context: SessionContext) => void | Promise<void>): void;
    \\  on(event: 'tool_result', handler: (event: ToolResultEvent, context: SessionContext) => void | null | ToolResultHookReturn | Promise<void | null | ToolResultHookReturn>): void;
    \\  on(event: 'context_snippet', handler: (event: ContextSnippetEvent, context: SessionContext) => void | null | ContextSnippetHookReturn | Promise<void | null | ContextSnippetHookReturn>): void;
    \\  on(event: 'render_block', handler: (event: RenderBlockEvent, context: SessionContext) => void | null | RenderBlockHookReturn | Promise<void | null | RenderBlockHookReturn>): void;
    \\  onDispose(handler: () => void | Promise<void>): void;
    \\}
    \\
;

// -----------------------------------------------------------------------------
// Unit tests
// -----------------------------------------------------------------------------

fn syncHeaderValue(headers: []const std.http.Header, name: []const u8) ?[]const u8 {
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, name)) return header.value;
    }
    return null;
}

test "auth, models, and mcp subcommands manage private JSON configs without leaking secrets" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);
    try env.put("GEMINI_API_KEY", "super-secret-env-key");

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();

    // 1. auth set --stdin stores secret privately without echoing it.
    try runAuth(std.testing.io, a, ".", &env, &.{ "set", "openai", "--stdin" }, "sk-never-echo-me\n", &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "sk-never-echo-me") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Stored provider 'openai'") != null);

    // 2. auth login opencode-go via --stdin stores in auth.json without echoing.
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{ "login", "opencode-go", "--stdin", "--no-browser" }, "ocg-secret-token\n", &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "ocg-secret-token") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Logged in to 'opencode-go'") != null);

    // 3. auth set custom provider via --api-key-env + --base-url + --api.
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{ "set", "mygem", "--api-key-env", "GEMINI_API_KEY", "--base-url", "https://example.invalid/v1beta", "--api", "gemini-generate-content" }, null, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "$GEMINI_API_KEY") != null);

    // 4. auth status reports presence only, never secret values.
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "sk-never-echo-me") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "super-secret-env-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "ocg-secret-token") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "set via env GEMINI_API_KEY") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "$GEMINI_API_KEY: set") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "logged in via auth.json") != null);

    // 5. models set-default + list shows rich built-in catalog metadata.
    out.clearRetainingCapacity();
    try runModels(std.testing.io, a, ".", &env, &.{ "set-default", "gemini/gemini-2.5-flash" }, &out.writer);
    out.clearRetainingCapacity();
    try runModels(std.testing.io, a, ".", &env, &.{"list"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "* gemini/gemini-2.5-flash") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "openai-codex/gpt-5.3-codex") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "github-copilot/gpt-4.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "openrouter/anthropic/claude-sonnet-4.5") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "opencode-go/kimi-k2.7-code") != null);

    // 6. mcp add (stdio + remote HTTP) / list / remove round-trip.
    out.clearRetainingCapacity();
    try runMcp(std.testing.io, a, ".", &env, &.{ "add", "docs", "--", "npx", "-y", "docs-mcp" }, &out.writer);
    out.clearRetainingCapacity();
    try runMcp(std.testing.io, a, ".", &env, &.{ "add", "remote", "--url", "https://mcp-user:mcp-pass-123@mcp.example.com/mcp", "--oauth" }, &out.writer);
    out.clearRetainingCapacity();
    try runMcp(std.testing.io, a, ".", &env, &.{"list"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "docs  [user]  stdio") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "remote  [user]  http  url=https://mcp.example.com/mcp  oauth=login-required") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "mcp-user") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "mcp-pass-123") == null);
    out.clearRetainingCapacity();
    try runMcp(std.testing.io, a, ".", &env, &.{ "remove", "docs" }, &out.writer);
    try runMcp(std.testing.io, a, ".", &env, &.{ "remove", "remote" }, &out.writer);
    out.clearRetainingCapacity();
    try runMcp(std.testing.io, a, ".", &env, &.{"list"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "No MCP servers configured") != null);

    // 7. auth logout + remove clean up cleanly.
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{ "logout", "opencode-go" }, null, &out.writer);
    try runAuth(std.testing.io, a, ".", &env, &.{ "remove", "openai" }, null, &out.writer);
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "openai           not set") != null);

    // 8. --help / -h work on every subcommand (and do not hijack child args after `--`).
    for ([_][]const [:0]const u8{
        &.{ "login", "--help" },
        &.{ "login", "remote", "-h" },
        &.{ "add", "--help" },
        &.{ "remove", "--help" },
    }) |mcp_args| {
        out.clearRetainingCapacity();
        try runMcp(std.testing.io, a, ".", &env, mcp_args, &out.writer);
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "zpi mcp login") != null);
    }
    try std.testing.expectError(error.InvalidMcpArguments, runMcp(std.testing.io, a, ".", &env, &.{ "login", "--unknown" }, &out.writer));

    out.clearRetainingCapacity();
    try runMcp(std.testing.io, a, ".", &env, &.{ "add", "with_help", "--", "echo", "--help" }, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Added MCP server 'with_help'") != null);

    for ([_][]const [:0]const u8{
        &.{ "login", "--help" },
        &.{ "login", "codex", "--help" },
        &.{ "logout", "--help" },
        &.{ "set", "--help" },
        &.{ "remove", "--help" },
    }) |auth_args| {
        out.clearRetainingCapacity();
        try runAuth(std.testing.io, a, ".", &env, auth_args, null, &out.writer);
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "zpi auth login") != null);
    }
    try std.testing.expectError(error.InvalidAuthArguments, runAuth(std.testing.io, a, ".", &env, &.{ "logout", "--unknown" }, null, &out.writer));

    out.clearRetainingCapacity();
    try runModels(std.testing.io, a, ".", &env, &.{ "set-default", "--help" }, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "zpi models set-default") != null);

    // 9. plugin init / add / list / remove round-trip.
    const plugin_dir = try std.fs.path.join(a, &.{ ".zig-cache", "tmp", &tmp.sub_path, "demo-plugin" });
    const plugin_dir_z = try a.dupeSentinel(u8, plugin_dir, 0);
    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{ "init", plugin_dir_z, "--id", "demo-plug" }, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Initialized Zpi plugin 'demo-plug'") != null);

    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{ "add", plugin_dir_z }, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Added plugin 'demo-plug'") != null);

    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{"list"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "demo-plug  v0.1.0") != null);

    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{ "remove", "demo-plug" }, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Removed plugin 'demo-plug'") != null);

    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{"list"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "No plugins configured") != null);

    // 9b. `zpi web` when not installed returns WebPluginNotInstalled (or prints help with --help),
    // and `kind: "app"` manifests resolve + build argv with `--binary <self_exe>`.
    out.clearRetainingCapacity();
    try runWeb(std.testing.io, a, ".", &env, &.{"--help"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "zpi plugin install syuchua/zpi-plugins/plugins/web") != null);
    try std.testing.expectError(error.WebPluginNotInstalled, runWeb(std.testing.io, a, ".", &env, &.{}, &out.writer));

    const web_plugin_dir = try std.fs.path.join(a, &.{ ".zig-cache", "tmp", &tmp.sub_path, "app-web" });
    try std.Io.Dir.cwd().createDirPath(std.testing.io, web_plugin_dir);
    const fake_bin = try std.fs.path.join(a, &.{ web_plugin_dir, "zpi-web" });
    {
        const f = try std.Io.Dir.cwd().createFile(std.testing.io, fake_bin, .{
            .permissions = @import("platform").filesystem.installedPermissions(true),
        });
        defer f.close(std.testing.io);
        try f.writeStreamingAll(std.testing.io, "#!/bin/sh\nexit 0\n");
    }
    const web_manifest_path = try std.fs.path.join(a, &.{ web_plugin_dir, "zpi-plugin.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = web_manifest_path,
        .data = "{\"manifestVersion\":1,\"apiMajor\":1,\"id\":\"web\",\"version\":\"0.1.0\",\"kind\":\"app\",\"runtime\":\"executable\",\"entry\":\"./zpi-web\"}",
    });
    const web_plugin_dir_z = try a.dupeSentinel(u8, web_plugin_dir, 0);
    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{ "add", web_plugin_dir_z }, &out.writer);
    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{"list"}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "kind=app") != null);

    const resolved_web = (try resolveAppPlugin(std.testing.io, a, ".", &env, "web")).?;
    try std.testing.expectEqual(plugin_manifest.Kind.app, resolved_web.kind);
    const web_argv = try buildAppPluginArgv(a, resolved_web, "/usr/local/bin/zpi", &.{ "--workspace", "/repo", "--edit" });
    try std.testing.expectEqual(@as(usize, 6), web_argv.len);
    try std.testing.expectEqualStrings("--binary", web_argv[1]);
    try std.testing.expectEqualStrings("/usr/local/bin/zpi", web_argv[2]);
    try std.testing.expectEqualStrings("--workspace", web_argv[3]);
    try std.testing.expectEqualStrings("--edit", web_argv[5]);
    out.clearRetainingCapacity();
    try runPlugin(std.testing.io, a, ".", &env, &.{ "remove", "web" }, &out.writer);

    // 10. saveSandboxExtraPath / removeSandboxExtraPath round-trip in settings.json.
    const saved_r = try saveSandboxExtraPath(a, std.testing.io, ".", &env, false, "/Users/demo/docs");
    defer a.free(saved_r);
    const saved_w = try saveSandboxExtraPath(a, std.testing.io, ".", &env, true, "/Users/demo/out");
    defer a.free(saved_w);
    const loaded_s = try settings_mod.load(a, std.testing.io, ".", &env);
    try std.testing.expectEqual(@as(usize, 1), loaded_s.sandbox_extra_read_paths.len);
    try std.testing.expectEqualStrings("/Users/demo/docs", loaded_s.sandbox_extra_read_paths[0]);
    try std.testing.expectEqual(@as(usize, 1), loaded_s.sandbox_extra_write_paths.len);
    try std.testing.expectEqualStrings("/Users/demo/out", loaded_s.sandbox_extra_write_paths[0]);

    const rem = try removeSandboxExtraPath(a, std.testing.io, ".", &env, "/Users/demo/docs");
    defer a.free(rem.settings_path);
    try std.testing.expect(rem.removed);
    const loaded_after = try settings_mod.load(a, std.testing.io, ".", &env);
    try std.testing.expectEqual(@as(usize, 0), loaded_after.sandbox_extra_read_paths.len);
    try std.testing.expectEqual(@as(usize, 1), loaded_after.sandbox_extra_write_paths.len);
}

test "auth status and model sync reject unsafe provider identifiers without echoing them" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);
    const models_path = try std.fs.path.join(std.testing.allocator, &.{ agent_dir, "models.json" });
    defer std.testing.allocator.free(models_path);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();

    // Valid identifiers are accepted and listed.
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data = "{\"providers\":{\"my-relay_1.2\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:1/v1\",\"models\":[{\"id\":\"models/gpt-4o-mini\"}]}}}",
    });
    try runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "my-relay_1.2") != null);
    const targets = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    var found_custom = false;
    for (targets) |target| {
        if (std.mem.eql(u8, target.provider, "my-relay_1.2")) found_custom = true;
    }
    try std.testing.expect(found_custom);

    // Provider names with control/BiDi/format characters fail with InvalidModelsConfig.
    const bad_names = [_][]const u8{ "bad\\u202ename", "bad\\u200ename", "bad\\u200fname", "bad\\u061cname", "bad\\u206aname", "bad\\u009bname" };
    for (bad_names) |escaped| {
        const raw = try std.fmt.allocPrint(a, "{{\"providers\":{{\"{s}\":{{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:1/v1\",\"models\":[{{\"id\":\"m\"}}]}}}}}}", .{escaped});
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = models_path, .data = raw });

        out.clearRetainingCapacity();
        try std.testing.expectError(error.InvalidModelsConfig, runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer));
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "bad") == null);
        try std.testing.expectEqual(@as(usize, 0), out.written().len);

        out.clearRetainingCapacity();
        try std.testing.expectError(error.InvalidModelsConfig, runModels(std.testing.io, a, ".", &env, &.{ "sync", "--no-models-dev" }, &out.writer));
        try std.testing.expectEqual(@as(usize, 0), out.written().len);

        out.clearRetainingCapacity();
        try std.testing.expectError(error.InvalidModelsConfig, runModels(std.testing.io, a, ".", &env, &.{"list"}, &out.writer));
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "bad") == null);
        try std.testing.expectError(error.InvalidModelsConfig, collectSyncTargets(a, std.testing.io, ".", &env, null, null));
    }

    // A safe models.json with an unsafe settings default provider is rejected before printing it.
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data = "{\"providers\":{\"p\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:1/v1\",\"models\":[{\"id\":\"m\"}]}}}",
    });
    const settings_path = try std.fs.path.join(a, &.{ agent_dir, "settings.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = settings_path, .data = "{\"defaultProvider\":\"evil\\u202eprovider\"}" });
    out.clearRetainingCapacity();
    try std.testing.expectError(error.InvalidSettings, runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "evil") == null);
    try std.testing.expectEqual(@as(usize, 0), out.written().len);

    // An unsafe auth.json MCP key is not echoed.
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = settings_path, .data = "{}" });
    const auth_path = try std.fs.path.join(a, &.{ agent_dir, "auth.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = auth_path, .data = "{\"mcp:evil\\u200ename\":{\"type\":\"api_key\",\"key\":\"sk-redacted\"}}" });
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "evil") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "sk-redacted") == null);

    // set-default rejects control/format characters in model ids.
    out.clearRetainingCapacity();
    try std.testing.expectError(error.InvalidModelsArguments, runModels(std.testing.io, a, ".", &env, &.{ "set-default", "p/bad\u{202e}id" }, &out.writer));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
    out.clearRetainingCapacity();
    try runModels(std.testing.io, a, ".", &env, &.{ "set-default", "p/models/gpt-4o-mini" }, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "p/models/gpt-4o-mini") != null);
}

test {
    _ = plugin_install;
    _ = self_update;
}

test "auth status and model sync apply and validate ZPI_MODELS_JSON" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);
    try env.put("ENVONLY_KEY", "env-only-secret-value");
    try env.put("ZPI_MODELS_JSON", "{\"providers\":{\"envonly\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:1/v1\",\"apiKey\":\"$ENVONLY_KEY\",\"models\":[{\"id\":\"m\"}]},\"openai\":{\"baseUrl\":\"http://127.0.0.1:2/v1\",\"apiKey\":\"$ENVONLY_KEY\",\"models\":[{\"id\":\"gpt-4o-mini\"}]}}}");

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();

    try runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer);
    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "envonly") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "$ENVONLY_KEY: set") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "env-only-secret-value") == null);

    const targets = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    var saw_envonly = false;
    var saw_openai = false;
    for (targets) |target| {
        if (std.mem.eql(u8, target.provider, "envonly")) {
            saw_envonly = true;
            try std.testing.expectEqualStrings("env-only-secret-value", target.credential);
            try std.testing.expectEqualStrings("http://127.0.0.1:1/v1/models", target.models_url);
        }
        if (std.mem.eql(u8, target.provider, "openai")) {
            saw_openai = true;
            try std.testing.expectEqualStrings("http://127.0.0.1:2/v1/models", target.models_url);
            try std.testing.expectEqualStrings("env-only-secret-value", target.credential);
        }
    }
    try std.testing.expect(saw_envonly and saw_openai);

    try env.put("ZPI_MODELS_JSON", "{\"providers\":{\"bad\\u202ename\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:1/v1\",\"apiKey\":\"marker-secret\",\"models\":[{\"id\":\"m\"}]}}}");
    out.clearRetainingCapacity();
    try std.testing.expectError(error.InvalidModelsEnvJson, runAuth(std.testing.io, a, ".", &env, &.{"status"}, null, &out.writer));
    try std.testing.expectEqual(@as(usize, 0), out.written().len);
    try std.testing.expectError(error.InvalidModelsEnvJson, runModels(std.testing.io, a, ".", &env, &.{ "sync", "--no-models-dev" }, &out.writer));
    try std.testing.expectError(error.InvalidModelsEnvJson, collectSyncTargets(a, std.testing.io, ".", &env, null, null));
}

test "model sync credentials follow the effective endpoint and source binding" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const home = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("HOME", home);
    try env.put("OPENAI_API_KEY", "env-key");

    // Env key bound to the built-in endpoint is dropped when inline config retargets the provider.
    try env.put("ZPI_MODELS_JSON", "{\"providers\":{\"openai\":{\"baseUrl\":\"http://127.0.0.1:7/v1\",\"models\":[{\"id\":\"gpt-4o-mini\"}]}}}");
    const no_cred = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    for (no_cred) |target| try std.testing.expect(!std.mem.eql(u8, target.provider, "openai"));

    // Inline config supplying its own key for the new endpoint syncs with that key.
    try env.put("ZPI_MODELS_JSON", "{\"providers\":{\"openai\":{\"baseUrl\":\"http://127.0.0.1:7/v1\",\"apiKey\":\"inline-key\",\"models\":[{\"id\":\"gpt-4o-mini\"}]}}}");
    const inline_targets = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    var saw_inline = false;
    for (inline_targets) |target| {
        if (std.mem.eql(u8, target.provider, "openai")) {
            saw_inline = true;
            try std.testing.expectEqualStrings("http://127.0.0.1:7/v1/models", target.models_url);
            try std.testing.expectEqualStrings("inline-key", target.credential);
        }
    }
    try std.testing.expect(saw_inline);

    // Env base URL and env key are one source and sync together.
    _ = env.swapRemove("ZPI_MODELS_JSON");
    try env.put("OPENAI_BASE_URL", "http://127.0.0.1:8/v1");
    const env_pair = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    var saw_env = false;
    for (env_pair) |target| {
        if (std.mem.eql(u8, target.provider, "openai")) {
            saw_env = true;
            try std.testing.expectEqualStrings("http://127.0.0.1:8/v1/models", target.models_url);
            try std.testing.expectEqualStrings("env-key", target.credential);
        }
    }
    try std.testing.expect(saw_env);

    // auth.json credentials follow their stored endpoint binding.
    _ = env.swapRemove("OPENAI_BASE_URL");
    _ = env.swapRemove("OPENAI_API_KEY");
    const auth_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/auth.json", .{tmp.sub_path});
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "auth.json", .data =
        \\{"openai":{"type":"api_key","key":"bound-key","endpoint":"http://127.0.0.1:9/v1"}}
    });
    try env.put("ZPI_AUTH_FILE", auth_path);
    try env.put("ZPI_MODELS_JSON", "{\"providers\":{\"openai\":{\"baseUrl\":\"http://127.0.0.1:9/v1\",\"models\":[{\"id\":\"gpt-4o-mini\"}]}}}");
    const bound = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    var saw_bound = false;
    for (bound) |target| {
        if (std.mem.eql(u8, target.provider, "openai")) {
            saw_bound = true;
            try std.testing.expectEqualStrings("http://127.0.0.1:9/v1/models", target.models_url);
            try std.testing.expectEqualStrings("bound-key", target.credential);
        }
    }
    try std.testing.expect(saw_bound);

    try env.put("ZPI_MODELS_JSON", "{\"providers\":{\"openai\":{\"baseUrl\":\"http://127.0.0.1:10/v1\",\"models\":[{\"id\":\"gpt-4o-mini\"}]}}}");
    const mismatched = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    for (mismatched) |target| try std.testing.expect(!std.mem.eql(u8, target.provider, "openai"));
}

test "custom provider onboarding stores normalized base URL and binds auth endpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers.txt",
        .data = "7\ncustomrelay\nHTTP://127.0.0.1:9/v1/\n1\ninit-model\ninit-secret-key\n",
    });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();

    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "init-secret-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved custom provider 'customrelay' (http://127.0.0.1:9/v1)") != null);

    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });
    const models_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    const models_parsed = try std.json.parseFromSlice(std.json.Value, a, models_text, .{});
    const provider_obj = models_parsed.value.object.get("providers").?.object.get("customrelay").?.object;
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", provider_obj.get("baseUrl").?.string);

    const auth_path = try std.fs.path.join(a, &.{ agent_dir, "auth.json" });
    const auth_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, auth_path, a, .limited(64 * 1024));
    const auth_parsed = try std.json.parseFromSlice(std.json.Value, a, auth_text, .{});
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", auth_parsed.value.object.get("customrelay").?.object.get("endpoint").?.string);

    // The stored credential resolves for actual requests to the saved endpoint.
    const selection = try config.load(a, std.testing.io, &env, .{
        .provider = "customrelay",
        .model = "init-model",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1/chat/completions", selection.endpoint);
    try std.testing.expectEqualStrings("init-secret-key", selection.api_key);
}

test "repeated init replaces stale models.json apiKey with saved auth credential" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    const models_path = try std.fs.path.join(std.testing.allocator, &.{ agent_dir, "models.json" });
    defer std.testing.allocator.free(models_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data =
        \\{"providers":{
        \\  "customrelay":{"api":"openai-completions","baseUrl":"http://127.0.0.1:9/v1","apiKey":"fixture-old","models":[{"id":"init-model"}]},
        \\  "openai":{"apiKey":"fixture-openai"}
        \\}}
        ,
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers.txt",
        .data = "7\ncustomrelay\nhttp://127.0.0.1:9/v1\n1\ninit-model\nnew-custom-key\n1\nnew-openai-key\n",
    });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();

    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "fixture-old") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "fixture-openai") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-custom-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-openai-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved custom provider 'customrelay'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved openai API key") != null);

    const models_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    const models_parsed = try std.json.parseFromSlice(std.json.Value, a, models_text, .{});
    const providers = models_parsed.value.object.get("providers").?.object;
    try std.testing.expect(providers.get("customrelay").?.object.get("apiKey") == null);
    try std.testing.expect(providers.get("openai").?.object.get("apiKey") == null);

    const custom_selection = try config.load(a, std.testing.io, &env, .{
        .provider = "customrelay",
        .model = "init-model",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("new-custom-key", custom_selection.api_key);
    const openai_selection = try config.load(a, std.testing.io, &env, .{
        .provider = "openai",
        .model = "gpt-5",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("new-openai-key", openai_selection.api_key);
}

test "custom init clears endpoint-bound credentials and headers when base url changes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data =
        \\{"providers":{"relay":{
        \\  "api":"openai-completions",
        \\  "baseUrl":"http://127.0.0.1:9/v1",
        \\  "apiKey":"old-relay-key",
        \\  "headers":{"Authorization":"Bearer provider-secret","X-Provider":"old"},
        \\  "models":[
        \\    {"id":"m","headers":{"X-Model":"old-model-header"}},
        \\    {"id":"pinned","baseUrl":"http://127.0.0.1:11/v1","headers":{"X-Pinned-Model":"pinned-model-header"}}
        \\  ],
        \\  "modelOverrides":{
        \\    "m":{"headers":{"X-Override":"old-override-header"}},
        \\    "pinned":{"headers":{"X-Pinned-Override":"pinned-override-header"}}
        \\  }
        \\}}}
        ,
    });
    const auth_path = try std.fs.path.join(a, &.{ agent_dir, "auth.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = auth_path,
        .data = "{\"relay\":{\"type\":\"api_key\",\"key\":\"old-auth-key\",\"endpoint\":\"http://127.0.0.1:9/v1\"}}\n",
    });

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers.txt",
        .data = "7\nrelay\nhttp://127.0.0.1:10/v1\n1\nm\n\n",
    });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);

    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Endpoint changed for 'relay'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "no API key was entered") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "old-relay-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "old-auth-key") == null);

    const models_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    const models_parsed = try std.json.parseFromSlice(std.json.Value, a, models_text, .{});
    const relay = models_parsed.value.object.get("providers").?.object.get("relay").?.object;
    try std.testing.expectEqualStrings("http://127.0.0.1:10/v1", relay.get("baseUrl").?.string);
    try std.testing.expect(relay.get("apiKey") == null or !std.mem.eql(u8, relay.get("apiKey").?.string, "old-relay-key"));
    try std.testing.expect(relay.get("headers") == null);
    const models_arr = relay.get("models").?.array;
    try std.testing.expect(models_arr.items[0].object.get("headers") == null);
    try std.testing.expect(models_arr.items[1].object.get("headers") != null);
    const overrides = relay.get("modelOverrides").?.object;
    try std.testing.expect(overrides.get("m").?.object.get("headers") == null);
    try std.testing.expect(overrides.get("pinned").?.object.get("headers") != null);

    const selection = try config.load(a, std.testing.io, &env, .{
        .provider = "relay",
        .model = "m",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:10/v1", selection.base_endpoint);
    try std.testing.expect(!std.mem.eql(u8, selection.api_key, "old-relay-key"));
    try std.testing.expect(!std.mem.eql(u8, selection.api_key, "old-auth-key"));
    try std.testing.expectEqual(@as(usize, 0), selection.headers.len);

    const pinned_selection = try config.load(a, std.testing.io, &env, .{
        .provider = "relay",
        .model = "pinned",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:11/v1", pinned_selection.base_endpoint);
    try std.testing.expectEqualStrings("pinned-model-header", syncHeaderValue(pinned_selection.headers, "x-pinned-model").?);
    try std.testing.expectEqualStrings("pinned-override-header", syncHeaderValue(pinned_selection.headers, "x-pinned-override").?);
    try std.testing.expect(syncHeaderValue(pinned_selection.headers, "x-model") == null);

    const targets = try collectSyncTargets(a, std.testing.io, ".", &env, null, null);
    var saw_relay = false;
    for (targets) |target| {
        if (!std.mem.eql(u8, target.provider, "relay")) continue;
        saw_relay = true;
        try std.testing.expectEqualStrings("http://127.0.0.1:10/v1/models", target.models_url);
        try std.testing.expect(!std.mem.eql(u8, target.credential, "old-relay-key"));
        try std.testing.expect(syncHeaderValue(target.extra_headers, "authorization") == null);
        try std.testing.expect(syncHeaderValue(target.extra_headers, "x-provider") == null);
    }
    try std.testing.expect(saw_relay);
}

test "custom init keeps same-endpoint credentials and headers" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data = "{\"providers\":{\"same\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:9/v1\",\"apiKey\":\"keep-same-key\",\"headers\":{\"X-Same\":\"provider\"},\"models\":[{\"id\":\"m\",\"headers\":{\"X-Model-Same\":\"model\"}}],\"modelOverrides\":{\"m\":{\"headers\":{\"X-Override-Same\":\"override\"}}}}}}\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_keep.txt",
        .data = "7\nsame\nHTTP://127.0.0.1:9/v1/\n1\nm\n\n",
    });
    const keep_input = try tmp.dir.openFile(std.testing.io, "answers_keep.txt", .{});
    defer keep_input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, keep_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Endpoint changed") == null);

    const kept = try config.load(a, std.testing.io, &env, .{
        .provider = "same",
        .model = "m",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("keep-same-key", kept.api_key);
    try std.testing.expectEqualStrings("provider", syncHeaderValue(kept.headers, "x-same").?);
    try std.testing.expectEqualStrings("model", syncHeaderValue(kept.headers, "x-model-same").?);
    try std.testing.expectEqualStrings("override", syncHeaderValue(kept.headers, "x-override-same").?);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_new.txt",
        .data = "7\nsame\nhttp://127.0.0.1:9/v1\n1\nm\nnew-same-key\n",
    });
    const new_input = try tmp.dir.openFile(std.testing.io, "answers_new.txt", .{});
    defer new_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try runInit(std.testing.io, a, ".", &env, new_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Endpoint changed") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-same-key") == null);

    const replaced = try config.load(a, std.testing.io, &env, .{
        .provider = "same",
        .model = "m",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("new-same-key", replaced.api_key);
    try std.testing.expectEqualStrings("provider", syncHeaderValue(replaced.headers, "x-same").?);
    try std.testing.expectEqualStrings("model", syncHeaderValue(replaced.headers, "x-model-same").?);
    try std.testing.expectEqualStrings("override", syncHeaderValue(replaced.headers, "x-override-same").?);
}

test "custom init keeps old models credential when auth save fails" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });
    const original_models = "{\"providers\":{\"relay\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:9/v1\",\"apiKey\":\"old-relay-key\",\"models\":[{\"id\":\"m\"}]}}}\n";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = models_path, .data = original_models });
    const auth_path = try std.fs.path.join(a, &.{ agent_dir, "auth.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = auth_path, .data = "{broken" });

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers.txt",
        .data = "7\nrelay\nhttp://127.0.0.1:10/v1\n1\nm\nnew-relay-key\n",
    });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try std.testing.expectError(error.InvalidAuthFile, runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-relay-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "old-relay-key") == null);

    const models_after = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    try std.testing.expectEqualStrings(original_models, models_after);
    const auth_after = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, auth_path, a, .limited(4096));
    try std.testing.expectEqualStrings("{broken", auth_after);
    const kept = try config.load(a, std.testing.io, &env, .{
        .provider = "relay",
        .model = "m",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", kept.base_endpoint);
    try std.testing.expectEqualStrings("old-relay-key", kept.api_key);
}

test "custom init restores previous auth when models write fails" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const auth_path = try std.fs.path.join(a, &.{ agent_dir, "auth.json" });
    const original_auth = "{\"relay\":{\"type\":\"api_key\",\"key\":\"old-auth-key\",\"endpoint\":\"http://127.0.0.1:9/v1\"}}\n";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = auth_path, .data = original_auth });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "blocker", .data = "not a directory" });
    const blocked_models = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/blocker/models.json", .{tmp.sub_path});
    try env.put("ZPI_MODELS_FILE", blocked_models);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers.txt",
        .data = "7\nrelay\nhttp://127.0.0.1:10/v1\n1\nm\nnew-relay-key\n",
    });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var failure: ?anyerror = null;
    runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer) catch |err| {
        failure = err;
    };
    try std.testing.expect(failure != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-relay-key") == null);

    const auth_after = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, auth_path, a, .limited(64 * 1024));
    try std.testing.expectEqualStrings(original_auth, auth_after);
    const cred = (try oauth.load(a, std.testing.io, &env, "relay")).?;
    try std.testing.expectEqualStrings("old-auth-key", cred.access);
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", cred.endpoint.?);
}

test "built-in init keeps custom-endpoint models apiKey on endpoint conflict" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data = "{\"providers\":{\"openai\":{\"api\":\"openai-completions\",\"baseUrl\":\"http://127.0.0.1:9/v1\",\"apiKey\":\"old-openai-key\",\"headers\":{\"X-OpenAI-Old\":\"old\"}}}}\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers.txt", .data = "1\nnew-openai-key\n" });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved openai API key") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Kept existing models.json apiKey for 'openai'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup complete") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-openai-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "old-openai-key") == null);

    const models_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    const models_parsed = try std.json.parseFromSlice(std.json.Value, a, models_text, .{});
    const openai = models_parsed.value.object.get("providers").?.object.get("openai").?.object;
    try std.testing.expectEqualStrings("old-openai-key", openai.get("apiKey").?.string);
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", openai.get("baseUrl").?.string);
    try std.testing.expect(openai.get("headers") != null);
    const auth_cred = (try oauth.load(a, std.testing.io, &env, "openai")).?;
    try std.testing.expectEqualStrings("new-openai-key", auth_cred.access);

    const selection = try config.load(a, std.testing.io, &env, .{
        .provider = "openai",
        .model = "gpt-5",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", selection.base_endpoint);
    try std.testing.expectEqualStrings("old-openai-key", selection.api_key);
    try std.testing.expectEqualStrings("old", syncHeaderValue(selection.headers, "x-openai-old").?);
}

test "built-in init degrades when models.json cannot be read" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = models_path, .data = "{not valid json" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers.txt", .data = "1\nsaved-openai-key\n" });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved openai API key") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Warning: models.json could not be read or is invalid") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup complete") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "saved-openai-key") == null);
    const models_after = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(4096));
    try std.testing.expectEqualStrings("{not valid json", models_after);
    const cred = (try oauth.load(a, std.testing.io, &env, "openai")).?;
    try std.testing.expectEqualStrings("saved-openai-key", cred.access);
    const settings_path = try std.fs.path.join(a, &.{ agent_dir, "settings.json" });
    const settings_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, settings_path, a, .limited(64 * 1024));
    try std.testing.expect(std.mem.indexOf(u8, settings_text, "gpt-5") != null);

    // Oversized models.json (stream limit) follows the same degraded path.
    const big_agent_dir = try std.fs.path.join(a, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent-big" });
    try std.Io.Dir.cwd().createDirPath(std.testing.io, big_agent_dir);
    try env.put("PI_CODING_AGENT_DIR", big_agent_dir);
    const big_models_path = try std.fs.path.join(a, &.{ big_agent_dir, "models.json" });
    const big_bytes = try std.testing.allocator.alloc(u8, max_file_bytes + 1);
    defer std.testing.allocator.free(big_bytes);
    @memset(big_bytes, ' ');
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = big_models_path, .data = big_bytes });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers_big.txt", .data = "1\nbig-openai-key\n" });
    const big_input = try tmp.dir.openFile(std.testing.io, "answers_big.txt", .{});
    defer big_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try runInit(std.testing.io, a, ".", &env, big_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Warning: models.json could not be read or is invalid") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup complete") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "big-openai-key") == null);
    const big_cred = (try oauth.load(a, std.testing.io, &env, "openai")).?;
    try std.testing.expectEqualStrings("big-openai-key", big_cred.access);
}

test "built-in init cleanup compares stored OAuth credential endpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });

    // OAuth login binds the env-overridden endpoint. A models.json apiKey on
    // the built-in endpoint must be kept so the pinned endpoint stays usable.
    try env.put("ANTHROPIC_BASE_URL", "http://127.0.0.1:9/v1");
    _ = try oauth.save(a, std.testing.io, &env, "anthropic", .{
        .kind = .oauth,
        .access = "oauth-custom-token",
        .refresh = "oauth-refresh",
        .expires = 4102444800,
        .endpoint = env.get("ANTHROPIC_BASE_URL"),
    });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data = "{\"providers\":{\"anthropic\":{\"api\":\"anthropic-messages\",\"baseUrl\":\"https://api.anthropic.com/v1\",\"apiKey\":\"old-official-key\",\"models\":[{\"id\":\"claude-sonnet-4-5\"}]}}}",
    });
    try std.testing.expectEqual(
        ModelApiKeyCleanup.kept_endpoint_conflict,
        try removeProviderModelApiKey(a, std.testing.io, ".", &env, "anthropic"),
    );
    const kept_models = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    try std.testing.expect(std.mem.indexOf(u8, kept_models, "old-official-key") != null);
    const official = try config.load(a, std.testing.io, &env, .{
        .provider = "anthropic",
        .model = "claude-sonnet-4-5",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("https://api.anthropic.com/v1", official.base_endpoint);
    try std.testing.expectEqualStrings("old-official-key", official.api_key);

    // Same endpoint: the stored OAuth credential serves the pinned endpoint,
    // so the stale models.json key is removed.
    try env.put("ANTHROPIC_BASE_URL", "http://127.0.0.1:10/v1");
    _ = try oauth.save(a, std.testing.io, &env, "anthropic", .{
        .kind = .oauth,
        .access = "oauth-same-token",
        .refresh = "oauth-same-refresh",
        .expires = 4102444800,
        .endpoint = env.get("ANTHROPIC_BASE_URL"),
    });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = models_path,
        .data = "{\"providers\":{\"anthropic\":{\"api\":\"anthropic-messages\",\"baseUrl\":\"http://127.0.0.1:10/v1\",\"apiKey\":\"old-same-key\",\"models\":[{\"id\":\"claude-sonnet-4-5\"}]}}}",
    });
    try std.testing.expectEqual(
        ModelApiKeyCleanup.removed,
        try removeProviderModelApiKey(a, std.testing.io, ".", &env, "anthropic"),
    );
    const same = try config.load(a, std.testing.io, &env, .{
        .provider = "anthropic",
        .model = "claude-sonnet-4-5",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:10/v1", same.base_endpoint);
    try std.testing.expectEqualStrings("oauth-same-token", same.api_key);
}

test "built-in init preserves custom-endpoint auth credential across repeated init" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const agent_dir = try std.fs.path.join(a, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);
    try env.put("PI_CODING_AGENT_DIR", agent_dir);
    const models_path = try std.fs.path.join(a, &.{ agent_dir, "models.json" });

    // First init: custom provider named openai with a custom endpoint stores
    // the key only in auth.json and leaves no models.json apiKey.
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_custom.txt",
        .data = "7\nopenai\nhttp://127.0.0.1:9/v1\n1\ninit-model\ncustom-openai-key\n",
    });
    const custom_input = try tmp.dir.openFile(std.testing.io, "answers_custom.txt", .{});
    defer custom_input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, custom_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved custom provider 'openai'") != null);
    const first = try config.load(a, std.testing.io, &env, .{
        .provider = "openai",
        .model = "init-model",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", first.base_endpoint);
    try std.testing.expectEqualStrings("custom-openai-key", first.api_key);

    // Second init: built-in OpenAI targets the official endpoint. It must not
    // overwrite the credential bound to the custom endpoint.
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_builtin.txt",
        .data = "1\nnew-openai-key\n",
    });
    const builtin_input = try tmp.dir.openFile(std.testing.io, "answers_builtin.txt", .{});
    defer builtin_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try runInit(std.testing.io, a, ".", &env, builtin_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Kept existing auth.json credential for 'openai'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup canceled.") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved openai API key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup complete") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "custom-openai-key") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "new-openai-key") == null);

    const kept_cred = (try oauth.load(a, std.testing.io, &env, "openai")).?;
    try std.testing.expectEqualStrings("custom-openai-key", kept_cred.access);
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", kept_cred.endpoint.?);
    const final = try config.load(a, std.testing.io, &env, .{
        .provider = "openai",
        .model = "init-model",
        .models_file = models_path,
    });
    try std.testing.expectEqualStrings("http://127.0.0.1:9/v1", final.base_endpoint);
    try std.testing.expectEqualStrings("custom-openai-key", final.api_key);

    // Same endpoint: overwriting the stored credential proceeds normally.
    const same_dir = try std.fs.path.join(a, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent-same" });
    try std.Io.Dir.cwd().createDirPath(std.testing.io, same_dir);
    try env.put("PI_CODING_AGENT_DIR", same_dir);
    const same_models_path = try std.fs.path.join(a, &.{ same_dir, "models.json" });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_same_custom.txt",
        .data = "7\nopenai\nhttps://api.openai.com/v1\n1\nsame-model\nold-same-endpoint-key\n",
    });
    const same_custom_input = try tmp.dir.openFile(std.testing.io, "answers_same_custom.txt", .{});
    defer same_custom_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try runInit(std.testing.io, a, ".", &env, same_custom_input, &.{}, &out.writer);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_same_builtin.txt",
        .data = "1\nreplacement-openai-key\n",
    });
    const same_builtin_input = try tmp.dir.openFile(std.testing.io, "answers_same_builtin.txt", .{});
    defer same_builtin_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try runInit(std.testing.io, a, ".", &env, same_builtin_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Kept existing auth.json credential") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved openai API key") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup complete") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "replacement-openai-key") == null);
    const replaced_cred = (try oauth.load(a, std.testing.io, &env, "openai")).?;
    try std.testing.expectEqualStrings("replacement-openai-key", replaced_cred.access);
    try std.testing.expectEqualStrings("https://api.openai.com/v1", replaced_cred.endpoint.?);
    const replaced = try config.load(a, std.testing.io, &env, .{
        .provider = "openai",
        .model = "same-model",
        .models_file = same_models_path,
    });
    try std.testing.expectEqualStrings("https://api.openai.com/v1", replaced.base_endpoint);
    try std.testing.expectEqualStrings("replacement-openai-key", replaced.api_key);
}

test "built-in init blocks OAuth login when stored credential has another endpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);
    _ = env.swapRemove("ANTHROPIC_BASE_URL");

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const custom_endpoint = "http://127.0.0.1:9/v1";
    _ = try oauth.save(a, std.testing.io, &env, "anthropic", .{
        .kind = .oauth,
        .access = "oauth-custom-token",
        .refresh = "oauth-refresh",
        .expires = 4102444800,
        .endpoint = custom_endpoint,
    });

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers.txt", .data = "2\n2\n" });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Kept existing auth.json credential for 'anthropic'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup canceled.") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "oauth-custom-token") == null);

    const kept = (try oauth.load(a, std.testing.io, &env, "anthropic")).?;
    try std.testing.expectEqualStrings("oauth-custom-token", kept.access);
    try std.testing.expectEqualStrings(custom_endpoint, kept.endpoint.?);

    // OAuth target endpoint follows the provider's env override.
    try env.put("ANTHROPIC_BASE_URL", custom_endpoint);
    try std.testing.expect((try setupCredentialEndpointConflict(a, std.testing.io, &env, "anthropic", true)) == null);
    try env.put("ANTHROPIC_BASE_URL", "http://127.0.0.1:10/v1");
    const conflict = (try setupCredentialEndpointConflict(a, std.testing.io, &env, "anthropic", true)).?;
    try std.testing.expectEqualStrings(custom_endpoint, conflict.existing);
    try std.testing.expectEqualStrings("http://127.0.0.1:10/v1", conflict.target);
}

test "built-in init stops on invalid endpoint bindings and preserves stored credential" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const existing_endpoint = "http://127.0.0.1:9/v1";
    _ = try oauth.save(a, std.testing.io, &env, "anthropic", .{
        .kind = .oauth,
        .access = "existing-oauth-token",
        .refresh = "existing-refresh-token",
        .expires = 4102444800,
        .endpoint = existing_endpoint,
    });
    try env.put("ANTHROPIC_BASE_URL", "http://127.0.0.1:10/v1?token=leaked-env-secret");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers_invalid_env.txt", .data = "2\n2\n" });
    const invalid_env_input = try tmp.dir.openFile(std.testing.io, "answers_invalid_env.txt", .{});
    defer invalid_env_input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try std.testing.expectError(error.InvalidBaseUrl, runInit(std.testing.io, a, ".", &env, invalid_env_input, &.{}, &out.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "leaked-env-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "existing-oauth-token") == null);
    const kept = (try oauth.load(a, std.testing.io, &env, "anthropic")).?;
    try std.testing.expectEqualStrings("existing-oauth-token", kept.access);
    try std.testing.expectEqualStrings(existing_endpoint, kept.endpoint.?);

    // A stored credential whose endpoint cannot be normalized also stops setup.
    _ = try oauth.save(a, std.testing.io, &env, "anthropic", .{
        .kind = .oauth,
        .access = "corrupt-endpoint-token",
        .refresh = "corrupt-refresh-token",
        .expires = 4102444800,
        .endpoint = "not-a-url",
    });
    _ = env.swapRemove("ANTHROPIC_BASE_URL");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers_invalid_stored.txt", .data = "2\n2\n" });
    const invalid_stored_input = try tmp.dir.openFile(std.testing.io, "answers_invalid_stored.txt", .{});
    defer invalid_stored_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try std.testing.expectError(error.InvalidBaseUrl, runInit(std.testing.io, a, ".", &env, invalid_stored_input, &.{}, &out.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "corrupt-endpoint-token") == null);
    const kept_corrupt = (try oauth.load(a, std.testing.io, &env, "anthropic")).?;
    try std.testing.expectEqualStrings("corrupt-endpoint-token", kept_corrupt.access);
    try std.testing.expectEqualStrings("not-a-url", kept_corrupt.endpoint.?);

    // Without an existing credential an invalid target still stops before login.
    try std.testing.expect(try oauth.remove(a, std.testing.io, &env, "anthropic"));
    try env.put("ANTHROPIC_BASE_URL", "ftp://127.0.0.1/v1");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers_invalid_new.txt", .data = "2\n2\n" });
    const invalid_new_input = try tmp.dir.openFile(std.testing.io, "answers_invalid_new.txt", .{});
    defer invalid_new_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try std.testing.expectError(error.InvalidBaseUrl, runInit(std.testing.io, a, ".", &env, invalid_new_input, &.{}, &out.writer));
    try std.testing.expect((try oauth.load(a, std.testing.io, &env, "anthropic")) == null);
}

test "init conflict message and custom provider output redact URL userinfo" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    _ = try oauth.save(a, std.testing.io, &env, "anthropic", .{
        .kind = .oauth,
        .access = "bound-access-token",
        .refresh = "bound-refresh-token",
        .expires = 4102444800,
        .endpoint = "https://bound-user:bound-pass-123@existing.example/v1",
    });
    try env.put("ANTHROPIC_BASE_URL", "https://target-user:target-pass-123@target.example/v1");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "answers.txt", .data = "2\n2\n" });
    const input = try tmp.dir.openFile(std.testing.io, "answers.txt", .{});
    defer input.close(std.testing.io);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try runInit(std.testing.io, a, ".", &env, input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Kept existing auth.json credential for 'anthropic'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Setup canceled.") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "https://existing.example/v1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "https://target.example/v1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "bound-user") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "bound-pass-123") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "target-user") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "target-pass-123") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "bound-access-token") == null);

    const conflict = (try setupCredentialEndpointConflict(a, std.testing.io, &env, "anthropic", true)).?;
    try std.testing.expectEqualStrings("https://existing.example/v1", conflict.existing);
    try std.testing.expectEqualStrings("https://target.example/v1", conflict.target);

    const custom_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent-custom" });
    defer std.testing.allocator.free(custom_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, custom_dir);
    try env.put("PI_CODING_AGENT_DIR", custom_dir);
    _ = env.swapRemove("ANTHROPIC_BASE_URL");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "answers_custom.txt",
        .data = "7\nrelay\nhttps://relay-user:relay-pass-123@127.0.0.1:9/v1\n1\nrelay-model\nrelay-api-key-secret\n",
    });
    const custom_input = try tmp.dir.openFile(std.testing.io, "answers_custom.txt", .{});
    defer custom_input.close(std.testing.io);
    out.clearRetainingCapacity();
    try runInit(std.testing.io, a, ".", &env, custom_input, &.{}, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Saved custom provider 'relay' (https://127.0.0.1:9/v1)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "relay-user") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "relay-pass-123") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "relay-api-key-secret") == null);
    const models_path = try std.fs.path.join(a, &.{ custom_dir, "models.json" });
    const models_text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, models_path, a, .limited(64 * 1024));
    try std.testing.expect(std.mem.indexOf(u8, models_text, "relay-user:relay-pass-123@127.0.0.1:9/v1") != null);
}

test "auth login refuses to replace a credential bound to another endpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const agent_dir = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "agent" });
    defer std.testing.allocator.free(agent_dir);
    try std.Io.Dir.cwd().createDirPath(std.testing.io, agent_dir);

    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("PI_CODING_AGENT_DIR", agent_dir);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const existing_endpoint = "http://127.0.0.1:9/v1";
    _ = try oauth.save(a, std.testing.io, &env, "opencode-go", .{
        .kind = .api_key,
        .access = "existing-opencode-token",
        .endpoint = existing_endpoint,
    });
    try env.put("OPENCODE_GO_BASE_URL", "http://127.0.0.1:10/v1");
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try std.testing.expectError(error.CredentialEndpointConflict, runAuth(std.testing.io, a, ".", &env, &.{ "login", "opencode-go", "--code", "replacement-opencode-token" }, null, &out.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Kept existing auth.json credential for 'opencode-go'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "existing-opencode-token") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "replacement-opencode-token") == null);
    const kept = (try oauth.load(a, std.testing.io, &env, "opencode-go")).?;
    try std.testing.expectEqualStrings("existing-opencode-token", kept.access);
    try std.testing.expectEqualStrings(existing_endpoint, kept.endpoint.?);

    const same_spelling = "HTTP://127.0.0.1:9/v1/";
    try env.put("OPENCODE_GO_BASE_URL", same_spelling);
    out.clearRetainingCapacity();
    try runAuth(std.testing.io, a, ".", &env, &.{ "login", "opencode-go", "--code", "same-endpoint-token" }, null, &out.writer);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "Logged in to 'opencode-go'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "same-endpoint-token") == null);
    const replaced = (try oauth.load(a, std.testing.io, &env, "opencode-go")).?;
    try std.testing.expectEqualStrings("same-endpoint-token", replaced.access);
    try std.testing.expectEqualStrings(same_spelling, replaced.endpoint.?);
}

test "model sync uses provider endpoint and credentials when models override baseUrl" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "models.json", .data =
        \\{"providers":{
        \\  "split":{"api":"openai-completions","baseUrl":"http://127.0.0.1:9/v1","apiKey":"provider-key","headers":{"X-Provider":"provider"},"models":[{"id":"m1","baseUrl":"http://127.0.0.1:5/v1","headers":{"X-Model":"model"}}]},
        \\  "openai":{"api":"openai-completions","baseUrl":"http://127.0.0.1:8/v1","apiKey":"builtin-key","headers":{"X-Builtin":"builtin"},"models":[{"id":"gpt-4o-mini","baseUrl":"http://127.0.0.1:6/v1","headers":{"X-Builtin-Model":"model"}}]}
        \\}}
    });
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/models.json", .{tmp.sub_path});
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("HOME", path);

    const targets = try collectSyncTargets(a, std.testing.io, ".", &env, path, null);
    var saw_split = false;
    var saw_openai = false;
    for (targets) |target| {
        if (std.mem.eql(u8, target.provider, "split")) {
            saw_split = true;
            try std.testing.expectEqualStrings("http://127.0.0.1:9/v1/models", target.models_url);
            try std.testing.expectEqualStrings("provider-key", target.credential);
            try std.testing.expectEqualStrings("provider", syncHeaderValue(target.extra_headers, "x-provider").?);
            try std.testing.expect(syncHeaderValue(target.extra_headers, "x-model") == null);
        }
        if (std.mem.eql(u8, target.provider, "openai")) {
            saw_openai = true;
            try std.testing.expectEqualStrings("http://127.0.0.1:8/v1/models", target.models_url);
            try std.testing.expectEqualStrings("builtin-key", target.credential);
            try std.testing.expectEqualStrings("builtin", syncHeaderValue(target.extra_headers, "x-builtin").?);
            try std.testing.expect(syncHeaderValue(target.extra_headers, "x-builtin-model") == null);
        }
    }
    try std.testing.expect(saw_split and saw_openai);
}

test "model sync skips unresolved credentials and filters targets before resolution" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big = try a.alloc(u8, 17 * 1024);
    @memset(big, 'x');
    const models_json_text = try std.fmt.allocPrint(a,
        \\{{"providers":{{
        \\  "sync-a":{{"api":"openai-completions","baseUrl":"http://127.0.0.1:1/v1","apiKey":"key-a","models":[{{"id":"m"}}]}},
        \\  "sync-b":{{"api":"openai-completions","baseUrl":"http://127.0.0.1:2/v1","apiKey":"$ZPI_SYNC_UNSET_KEY","models":[{{"id":"m"}}]}},
        \\  "sync-c":{{"api":"openai-completions","baseUrl":"http://127.0.0.1:3/v1","apiKey":"bad\ncredential","models":[{{"id":"m"}}]}},
        \\  "sync-d":{{"api":"openai-completions","baseUrl":"http://127.0.0.1:4/v1","headers":{{"X-Big":"{s}"}},"models":[{{"id":"m"}}]}},
        \\  "sync-e":{{"api":"openai-completions","baseUrl":"http://127.0.0.1:5/v1","apiKey":"key-e","models":[{{"id":"m"}}]}}
        \\}}}}
    , .{big});
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "models.json", .data = models_json_text });
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/models.json", .{tmp.sub_path});
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("HOME", path);

    // Best-effort unfiltered sync skips providers whose credentials cannot resolve.
    const targets = try collectSyncTargets(a, std.testing.io, ".", &env, path, null);
    var saw_a = false;
    var saw_e = false;
    for (targets) |target| {
        if (std.mem.eql(u8, target.provider, "sync-a")) saw_a = true;
        if (std.mem.eql(u8, target.provider, "sync-e")) saw_e = true;
        try std.testing.expect(!std.mem.eql(u8, target.provider, "sync-b"));
        try std.testing.expect(!std.mem.eql(u8, target.provider, "sync-c"));
        try std.testing.expect(!std.mem.eql(u8, target.provider, "sync-d"));
    }
    try std.testing.expect(saw_a and saw_e);

    // Filtering happens before resolving credentials, so a missing env key on
    // an unrelated provider cannot fail the requested provider's sync.
    const filtered = try collectSyncTargets(a, std.testing.io, ".", &env, path, "sync-a");
    try std.testing.expectEqual(@as(usize, 1), filtered.len);
    try std.testing.expectEqualStrings("sync-a", filtered[0].provider);
    try std.testing.expectEqualStrings("key-a", filtered[0].credential);

    const filtered_e = try collectSyncTargets(a, std.testing.io, ".", &env, path, "sync-e");
    try std.testing.expectEqual(@as(usize, 1), filtered_e.len);
    try std.testing.expectEqualStrings("sync-e", filtered_e[0].provider);
    try std.testing.expectEqualStrings("key-e", filtered_e[0].credential);
}
