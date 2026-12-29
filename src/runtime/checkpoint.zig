//! Bounded per-turn filesystem checkpoints for `/rewind`, persisted per session
//! in a private `<session>.checkpoints.json` sidecar file.
//!
//! Captures pre-mutation file snapshots right before `write` or `edit` modifies
//! a workspace file. Multiple edits to the same file within one turn keep the
//! original pre-turn state. Evicts oldest checkpoints when count or memory
//! bounds are reached so long sessions stay bounded.
const std = @import("std");
const files = @import("platform").filesystem;

pub const max_checkpoints: usize = 24;
pub const max_file_bytes: usize = 2 * 1024 * 1024;
pub const max_total_bytes: usize = 16 * 1024 * 1024;
pub const max_persisted_sidecar_bytes: usize = 24 * 1024 * 1024;
pub const max_checkpoint_id: usize = std.math.maxInt(usize) - 2;
pub const exhausted_next_id: usize = std.math.maxInt(usize) - 1;
const sidecar_version: u32 = 1;

pub const FileSnapshot = struct {
    abs_path: []u8,
    rel_path: []u8,
    existed: bool,
    bytes: ?[]u8 = null,
    /// In-memory flag distinguishing provisional pre-tool snapshots from
    /// mutations whose `write`/`edit` tool call actually succeeded.
    confirmed: bool = true,

    pub fn deinit(self: *FileSnapshot, gpa: std.mem.Allocator) void {
        gpa.free(self.abs_path);
        gpa.free(self.rel_path);
        if (self.bytes) |b| gpa.free(b);
        self.* = undefined;
    }
};

pub const Checkpoint = struct {
    id: usize,
    label: []u8,
    leaf_before: ?[]u8 = null,
    leaf_after: ?[]u8 = null,
    created_at_ms: i64 = 0,
    is_safety: bool = false,
    files: std.ArrayList(FileSnapshot) = .empty,
    total_bytes: usize = 0,
    skipped_large: usize = 0,

    pub fn deinit(self: *Checkpoint, gpa: std.mem.Allocator) void {
        gpa.free(self.label);
        if (self.leaf_before) |l| gpa.free(l);
        if (self.leaf_after) |l| gpa.free(l);
        for (self.files.items) |*f| f.deinit(gpa);
        self.files.deinit(gpa);
        self.* = undefined;
    }
};

pub const SidecarStatus = enum {
    none,
    loaded,
    rejected_workspace_mismatch,
    rejected_invalid,
    load_failed,
};

pub const LeafValidator = struct {
    context: *const anyopaque,
    exists: *const fn (*const anyopaque, []const u8) bool,
};

pub const PersistTarget = struct {
    session_path: []const u8,
    session_inode: u64,
    workspace_root: []const u8,
};

pub const RewindPathAuthorization = struct {
    context: *anyopaque,
    authorize: *const fn (context: *anyopaque, path: []const u8) anyerror!void,
};

pub const RewindOptions = struct {
    /// Workspace root used for canonical confinement and symlink rejection.
    workspace_root: []const u8,
    /// Capture current on-disk state of affected files into a safety checkpoint
    /// before mutating the workspace so the rewind itself can be undone.
    save_safety: bool = false,
    /// Preserve existing checkpoints instead of popping undone entries (used
    /// for non-destructive branch rollbacks).
    keep_history: bool = false,
    /// Conversation leaf active immediately prior to rewinding.
    safety_leaf: ?[]const u8 = null,
    /// Wall-clock timestamp in milliseconds for the safety checkpoint.
    created_at_ms: i64 = 0,
    /// Optional persistence target so safety snapshots are committed and synced
    /// to disk before mutating workspace files.
    persist: ?PersistTarget = null,
    /// Checked for every canonical target path (restore or delete) before any
    /// mutation, safety capture, or persistence so a denial leaves disk intact.
    authorize_write: ?RewindPathAuthorization = null,
};

pub const RewindSummary = struct {
    checkpoints_undone: usize = 0,
    restored_files: usize = 0,
    deleted_files: usize = 0,
    target_id: usize = 0,
    target_leaf: ?[]u8 = null,
    safety_id: ?usize = null,

    pub fn deinit(self: *RewindSummary, gpa: std.mem.Allocator) void {
        if (self.target_leaf) |l| gpa.free(l);
        self.* = undefined;
    }
};

const PersistedFile = struct {
    rel_path: []const u8,
    existed: bool,
    data_b64: ?[]const u8 = null,
};

const PersistedCheckpoint = struct {
    id: usize,
    label: []const u8,
    leaf_before: ?[]const u8 = null,
    leaf_after: ?[]const u8 = null,
    created_at_ms: i64 = 0,
    is_safety: bool = false,
    skipped_large: usize = 0,
    files: []const PersistedFile,
};

const PersistedSidecar = struct {
    version: u32,
    workspace_root: []const u8,
    session_path: []const u8,
    session_inode: u64,
    next_id: usize,
    checkpoints: []const PersistedCheckpoint,
};

pub const Store = struct {
    next_id: usize = 1,
    total_bytes: usize = 0,
    checkpoints: std.ArrayList(Checkpoint) = .empty,
    pending: ?Checkpoint = null,
    bound_workspace_root: ?[]u8 = null,
    dirty: bool = false,
    sidecar_status: SidecarStatus = .none,
    last_persist_error: ?anyerror = null,
    last_capture_error: ?anyerror = null,

    pub fn deinit(self: *Store, gpa: std.mem.Allocator) void {
        if (self.pending) |*p| p.deinit(gpa);
        for (self.checkpoints.items) |*cp| cp.deinit(gpa);
        self.checkpoints.deinit(gpa);
        if (self.bound_workspace_root) |root| gpa.free(root);
        self.* = .{};
    }

    pub fn clear(self: *Store, gpa: std.mem.Allocator) void {
        self.deinit(gpa);
    }

    pub fn markLoadFailed(self: *Store, gpa: std.mem.Allocator, err: anyerror) void {
        self.clear(gpa);
        self.sidecar_status = .load_failed;
        self.last_persist_error = err;
        self.dirty = false;
    }

    pub fn count(self: *const Store) usize {
        return self.checkpoints.items.len;
    }

    pub fn sidecarPathAlloc(allocator: std.mem.Allocator, session_path: []const u8) ![]u8 {
        return allocator.print("{s}.checkpoints.json", .{session_path});
    }

    pub fn beginTurn(self: *Store, gpa: std.mem.Allocator, raw_label: []const u8, leaf_before: ?[]const u8) !void {
        if (self.pending) |*old| {
            old.deinit(gpa);
            self.pending = null;
        }
        if (self.next_id >= exhausted_next_id) {
            self.last_capture_error = error.CheckpointIdExhausted;
            return error.CheckpointIdExhausted;
        }
        const trimmed = std.mem.trim(u8, raw_label, " \t\r\n");
        const nl = std.mem.indexOfAny(u8, trimmed, "\r\n") orelse trimmed.len;
        const preview = trimmed[0..clippedUtf8(trimmed[0..nl], 72)];
        const label = try gpa.dupe(u8, if (preview.len > 0) preview else "(turn)");
        errdefer gpa.free(label);
        const leaf = if (leaf_before) |l| try gpa.dupe(u8, l) else null;
        self.pending = .{
            .id = self.next_id,
            .label = label,
            .leaf_before = leaf,
        };
        self.last_capture_error = null;
    }

    /// Snapshot `raw_path` provisionally before a mutating tool (`write`/`edit`)
    /// runs. Must be confirmed via `confirmWrite` after the tool succeeds; any
    /// unconfirmed entries are discarded when the turn commits.
    pub fn stageBeforeWrite(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        workspace_root: []const u8,
        raw_path: []const u8,
    ) !void {
        return self.recordBeforeWriteMode(gpa, io, workspace_root, raw_path, false);
    }

    /// Mark a provisionally staged pre-write snapshot as confirmed after its
    /// mutating `write`/`edit` tool succeeded. Uses a zero-allocation fast path
    /// first so OOM never silently discards confirmation of an exact match, and
    /// records `last_capture_error` if canonicalization fails.
    pub fn confirmWrite(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        workspace_root: []const u8,
        raw_path: []const u8,
    ) void {
        const pending = if (self.pending) |*p| p else return;
        if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return;

        // Zero-allocation fast path when `raw_path` matches a staged relative or absolute path verbatim.
        for (pending.files.items) |*existing| {
            if (std.mem.eql(u8, existing.rel_path, raw_path) or std.mem.eql(u8, existing.abs_path, raw_path)) {
                existing.confirmed = true;
                return;
            }
        }

        const canon_ws = canonicalizeDirAlloc(gpa, io, workspace_root) catch |err| {
            self.last_capture_error = err;
            return;
        };
        defer gpa.free(canon_ws);
        if (self.bound_workspace_root) |bound| {
            if (!std.mem.eql(u8, bound, canon_ws)) return;
        }
        const target = (resolveTargetInWorkspaceAlloc(gpa, io, workspace_root, canon_ws, raw_path) catch |err| {
            self.last_capture_error = err;
            return;
        }) orelse return;
        defer {
            gpa.free(target.abs_path);
            gpa.free(target.rel_path);
        }
        const parent_dir = std.fs.path.dirname(target.abs_path) orelse canon_ws;
        const case_insensitive = isWorkspaceCaseInsensitive(io, parent_dir);
        for (pending.files.items) |*existing| {
            if (std.mem.eql(u8, existing.abs_path, target.abs_path)) {
                existing.confirmed = true;
                return;
            }
            if (target.existed_on_disk and existing.existed) continue;
            if (sameTrackedPathForVolume(gpa, existing.abs_path, target.abs_path, case_insensitive) or
                sameTrackedPathForVolume(gpa, existing.rel_path, target.rel_path, case_insensitive))
            {
                existing.confirmed = true;
                return;
            }
        }
    }

    /// Snapshot `raw_path` before a mutating tool (`write`/`edit`) runs.
    /// Idempotent per file within the active turn so original pre-turn bytes win.
    pub fn recordBeforeWrite(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        workspace_root: []const u8,
        raw_path: []const u8,
    ) !void {
        return self.recordBeforeWriteMode(gpa, io, workspace_root, raw_path, true);
    }

    fn recordBeforeWriteMode(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        workspace_root: []const u8,
        raw_path: []const u8,
        confirmed: bool,
    ) !void {
        const pending = if (self.pending) |*p| p else return;
        if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return;

        const canon_ws = canonicalizeDirAlloc(gpa, io, workspace_root) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        defer gpa.free(canon_ws);

        if (self.bound_workspace_root) |bound| {
            if (!std.mem.eql(u8, bound, canon_ws)) {
                self.last_capture_error = error.CheckpointWorkspaceMismatch;
                return error.CheckpointWorkspaceMismatch;
            }
        }

        const target = (try resolveTargetInWorkspaceAlloc(gpa, io, workspace_root, canon_ws, raw_path)) orelse return;
        const abs_path = target.abs_path;
        errdefer gpa.free(abs_path);
        const rel_duped = target.rel_path;
        errdefer gpa.free(rel_duped);

        if (self.bound_workspace_root == null) {
            self.bound_workspace_root = try gpa.dupe(u8, canon_ws);
        }

        const parent_dir = std.fs.path.dirname(abs_path) orelse canon_ws;
        const case_insensitive = isWorkspaceCaseInsensitive(io, parent_dir);
        for (pending.files.items) |*existing| {
            if (std.mem.eql(u8, existing.abs_path, abs_path)) {
                if (confirmed) existing.confirmed = true;
                gpa.free(rel_duped);
                gpa.free(abs_path);
                return;
            }
            // When both files already exist on disk with different canonical handle paths
            // (e.g. Windows per-directory case-sensitive NTFS), they are distinct files.
            if (target.existed_on_disk and existing.existed) continue;
            if (sameTrackedPathForVolume(gpa, existing.abs_path, abs_path, case_insensitive) or
                sameTrackedPathForVolume(gpa, existing.rel_path, rel_duped, case_insensitive))
            {
                if (confirmed) existing.confirmed = true;
                gpa.free(rel_duped);
                gpa.free(abs_path);
                return;
            }
        }

        const file_opt: ?std.Io.File = files.openNoFollow(io, .cwd(), abs_path, .read) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => null,
            else => {
                gpa.free(rel_duped);
                gpa.free(abs_path);
                return;
            },
        };
        if (file_opt == null) {
            try pending.files.append(gpa, .{
                .abs_path = abs_path,
                .rel_path = rel_duped,
                .existed = false,
                .bytes = null,
                .confirmed = confirmed,
            });
            return;
        }
        const file = file_opt.?;
        defer file.close(io);

        const stat = file.stat(io) catch {
            gpa.free(rel_duped);
            gpa.free(abs_path);
            return;
        };
        if (stat.kind != .file) {
            gpa.free(rel_duped);
            gpa.free(abs_path);
            return;
        }
        if (stat.size > max_file_bytes or pending.total_bytes +| @as(usize, @intCast(@min(stat.size, std.math.maxInt(usize)))) > max_total_bytes) {
            pending.skipped_large += 1;
            gpa.free(rel_duped);
            gpa.free(abs_path);
            return;
        }
        var read_buf: [4096]u8 = undefined;
        var reader = file.reader(io, &read_buf);
        const bytes = reader.interface.allocRemaining(gpa, .limited(max_file_bytes + 1)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (err == error.StreamTooLong) pending.skipped_large += 1;
                gpa.free(rel_duped);
                gpa.free(abs_path);
                return;
            },
        };
        errdefer gpa.free(bytes);
        if (bytes.len > max_file_bytes or pending.total_bytes +| bytes.len > max_total_bytes) {
            pending.skipped_large += 1;
            gpa.free(bytes);
            gpa.free(rel_duped);
            gpa.free(abs_path);
            return;
        }
        pending.total_bytes += bytes.len;
        try pending.files.append(gpa, .{
            .abs_path = abs_path,
            .rel_path = rel_duped,
            .existed = true,
            .bytes = bytes,
            .confirmed = confirmed,
        });
    }

    pub fn commitTurn(self: *Store, gpa: std.mem.Allocator) void {
        self.commitTurnMeta(gpa, null, 0);
    }

    pub fn commitTurnMeta(self: *Store, gpa: std.mem.Allocator, leaf_after: ?[]const u8, created_at_ms: i64) void {
        var pending = self.pending orelse return;
        self.pending = null;
        // Drop provisional snapshots whose write/edit tool call failed.
        var write_idx: usize = 0;
        for (pending.files.items) |*snap| {
            if (snap.confirmed) {
                pending.files.items[write_idx] = snap.*;
                write_idx += 1;
            } else {
                if (snap.bytes) |b| pending.total_bytes -|= b.len;
                snap.deinit(gpa);
            }
        }
        pending.files.shrinkRetainingCapacity(write_idx);

        if (pending.files.items.len == 0) {
            pending.deinit(gpa);
            return;
        }
        if (self.next_id >= exhausted_next_id) {
            self.last_capture_error = error.CheckpointIdExhausted;
            pending.deinit(gpa);
            return;
        }
        pending.id = self.next_id;
        pending.created_at_ms = created_at_ms;
        if (leaf_after) |l| {
            pending.leaf_after = gpa.dupe(u8, l) catch |err| blk: {
                self.last_capture_error = err;
                break :blk null;
            };
        }
        self.checkpoints.append(gpa, pending) catch |err| {
            self.last_capture_error = err;
            pending.deinit(gpa);
            return;
        };
        self.next_id += 1;
        self.total_bytes += pending.total_bytes;
        self.dirty = true;
        self.evictToBounds(gpa);
    }

    fn evictToBounds(self: *Store, gpa: std.mem.Allocator) void {
        while (self.checkpoints.items.len > max_checkpoints or (self.checkpoints.items.len > 1 and self.total_bytes > max_total_bytes)) {
            var oldest = self.checkpoints.orderedRemove(0);
            self.total_bytes -|= oldest.total_bytes;
            oldest.deinit(gpa);
        }
    }

    fn preflightPersist(
        self: *const Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        target: PersistTarget,
    ) ![]u8 {
        switch (self.sidecar_status) {
            .rejected_workspace_mismatch => return error.CheckpointWorkspaceMismatch,
            .rejected_invalid => return error.CheckpointSidecarRejected,
            .load_failed => return error.CheckpointSidecarLoadFailed,
            .none, .loaded => {},
        }
        const canon_root = canonicalizeDirAlloc(gpa, io, target.workspace_root) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CheckpointWorkspaceMismatch,
        };
        errdefer gpa.free(canon_root);
        if (self.bound_workspace_root) |bound| {
            if (!std.mem.eql(u8, bound, canon_root)) return error.CheckpointWorkspaceMismatch;
        }
        return canon_root;
    }

    /// Persist workspace-scoped checkpoints atomically into `<session_path>.checkpoints.json`
    /// with private `0600` permissions, bound to `(session_path, session_inode, canonical workspace_root)`.
    /// No-ops when clean (`!self.dirty`) without clearing earlier errors, and never deletes or
    /// overwrites a rejected or failed-load sidecar.
    pub fn saveSidecar(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        session_path: []const u8,
        session_inode: u64,
        workspace_root: []const u8,
    ) !void {
        if (!self.dirty) return;
        self.saveSidecarInner(gpa, io, session_path, session_inode, workspace_root) catch |err| {
            self.last_persist_error = err;
            return err;
        };
        self.last_persist_error = null;
    }

    fn saveSidecarInner(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        session_path: []const u8,
        session_inode: u64,
        workspace_root: []const u8,
    ) !void {
        if (!self.dirty) return;
        const canon_root = try self.preflightPersist(gpa, io, .{
            .session_path = session_path,
            .session_inode = session_inode,
            .workspace_root = workspace_root,
        });
        defer gpa.free(canon_root);
        if (session_inode == 0) return;

        const sidecar_path = try sidecarPathAlloc(gpa, session_path);
        defer gpa.free(sidecar_path);

        if (self.checkpoints.items.len == 0) {
            if (self.sidecar_status == .loaded) {
                std.Io.Dir.cwd().deleteFile(io, sidecar_path) catch |err| switch (err) {
                    error.FileNotFound, error.NotDir => {},
                    else => return err,
                };
                self.sidecar_status = .none;
            }
            self.dirty = false;
            return;
        }

        const norm_session = try std.fs.path.resolveAlloc(gpa, &.{session_path});
        defer gpa.free(norm_session);

        var start_idx: usize = self.checkpoints.items.len -| max_checkpoints;
        var encoded_opt: ?[]u8 = null;
        defer if (encoded_opt) |buf| gpa.free(buf);

        while (start_idx < self.checkpoints.items.len) : (start_idx += 1) {
            var scratch = std.heap.ArenaAllocator.init(gpa);
            defer scratch.deinit();
            const a = scratch.allocator();

            var persisted_cps: std.ArrayList(PersistedCheckpoint) = .empty;
            for (self.checkpoints.items[start_idx..]) |cp| {
                var persisted_files: std.ArrayList(PersistedFile) = .empty;
                for (cp.files.items) |snap| {
                    if (!isSafeRelPath(snap.rel_path)) continue;
                    const data_b64: ?[]const u8 = if (snap.existed) blk: {
                        const raw = snap.bytes orelse continue;
                        const out_len = std.base64.standard.Encoder.calcSize(raw.len);
                        const dst = try a.alloc(u8, out_len);
                        _ = std.base64.standard.Encoder.encode(dst, raw);
                        break :blk dst;
                    } else null;
                    try persisted_files.append(a, .{
                        .rel_path = snap.rel_path,
                        .existed = snap.existed,
                        .data_b64 = data_b64,
                    });
                }
                if (persisted_files.items.len == 0) continue;
                try persisted_cps.append(a, .{
                    .id = cp.id,
                    .label = cp.label,
                    .leaf_before = cp.leaf_before,
                    .leaf_after = cp.leaf_after,
                    .created_at_ms = cp.created_at_ms,
                    .is_safety = cp.is_safety,
                    .skipped_large = cp.skipped_large,
                    .files = persisted_files.items,
                });
            }

            if (persisted_cps.items.len == 0) {
                if (self.sidecar_status == .loaded) {
                    std.Io.Dir.cwd().deleteFile(io, sidecar_path) catch |err| switch (err) {
                        error.FileNotFound, error.NotDir => {},
                        else => return err,
                    };
                    self.sidecar_status = .none;
                }
                self.dirty = false;
                return;
            }

            const payload = PersistedSidecar{
                .version = sidecar_version,
                .workspace_root = canon_root,
                .session_path = norm_session,
                .session_inode = session_inode,
                .next_id = self.next_id,
                .checkpoints = persisted_cps.items,
            };
            const encoded = try std.json.Stringify.valueAlloc(gpa, payload, .{ .emit_null_optional_fields = false });
            if (encoded.len + 1 <= max_persisted_sidecar_bytes) {
                encoded_opt = encoded;
                break;
            }
            gpa.free(encoded);
        }

        const encoded = encoded_opt orelse return error.CheckpointPersistenceBudgetExceeded;
        if (std.fs.path.dirname(sidecar_path)) |parent| {
            if (parent.len > 0) try std.Io.Dir.cwd().createDirPath(io, parent);
        }
        var atomic = try std.Io.Dir.cwd().createFileAtomic(io, sidecar_path, .{
            .permissions = try files.privatePermissions(),
            .replace = true,
        });
        defer atomic.deinit(io);
        try files.restrictPrivate(atomic.file);
        try atomic.file.writePositionalAll(io, encoded, 0);
        try atomic.file.writePositionalAll(io, "\n", encoded.len);
        try atomic.file.sync(io);
        try atomic.replace(io);
        self.dirty = false;
        self.sidecar_status = .loaded;
    }

    /// Load checkpoints from `<session_path>.checkpoints.json`, validating file
    /// privacy, workspace identity, session path + inode binding, referenced
    /// conversation leaves, relative path confinement, ID uniqueness, and size bounds.
    /// Missing, corrupted, or mismatched sidecars leave the store cleanly empty
    /// and record `sidecar_status` so foreign sidecars are never erased.
    pub fn loadSidecar(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        session_path: []const u8,
        session_inode: u64,
        workspace_root: []const u8,
        leaf_validator: ?LeafValidator,
    ) !void {
        self.clear(gpa);
        if (session_inode == 0) {
            self.sidecar_status = .none;
            return;
        }
        const loaded = loadSidecarInner(gpa, io, session_path, session_inode, workspace_root, leaf_validator) catch |err| switch (err) {
            error.OutOfMemory => {
                self.markLoadFailed(gpa, error.OutOfMemory);
                return error.OutOfMemory;
            },
            error.SidecarNotFound => {
                self.sidecar_status = .none;
                self.dirty = false;
                return;
            },
            error.WorkspaceMismatch => {
                self.sidecar_status = .rejected_workspace_mismatch;
                self.dirty = false;
                return;
            },
            else => {
                self.sidecar_status = .rejected_invalid;
                self.dirty = false;
                return;
            },
        };
        self.* = loaded;
        self.sidecar_status = .loaded;
        self.dirty = false;
        self.last_persist_error = null;
    }

    fn loadSidecarInner(
        gpa: std.mem.Allocator,
        io: std.Io,
        session_path: []const u8,
        session_inode: u64,
        workspace_root: []const u8,
        leaf_validator: ?LeafValidator,
    ) !Store {
        const sidecar_path = try sidecarPathAlloc(gpa, session_path);
        defer gpa.free(sidecar_path);

        const file = files.openNoFollow(io, .cwd(), sidecar_path, .read) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return error.SidecarNotFound,
            else => return error.InvalidSidecar,
        };
        defer file.close(io);

        const stat = file.stat(io) catch return error.InvalidSidecar;
        if (!files.isPrivateFile(file, stat) or stat.size == 0 or stat.size > max_persisted_sidecar_bytes) return error.InvalidSidecar;

        const bytes = try gpa.alloc(u8, @intCast(stat.size));
        defer gpa.free(bytes);
        if ((file.readPositionalAll(io, bytes, 0) catch return error.InvalidSidecar) != bytes.len) return error.InvalidSidecar;

        const parsed = std.json.parseFromSlice(PersistedSidecar, gpa, bytes, .{
            .ignore_unknown_fields = false,
            .max_value_len = max_persisted_sidecar_bytes,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidSidecar,
        };
        defer parsed.deinit();

        if (parsed.value.version != sidecar_version) return error.InvalidSidecar;
        if (parsed.value.checkpoints.len > max_checkpoints) return error.InvalidSidecar;
        if (parsed.value.session_inode == 0 or parsed.value.session_inode != session_inode) return error.InvalidSidecar;

        const norm_session = try std.fs.path.resolveAlloc(gpa, &.{session_path});
        defer gpa.free(norm_session);
        const sidecar_session = try std.fs.path.resolveAlloc(gpa, &.{parsed.value.session_path});
        defer gpa.free(sidecar_session);
        if (!std.mem.eql(u8, norm_session, sidecar_session)) return error.InvalidSidecar;

        const canon_root = canonicalizeDirAlloc(gpa, io, workspace_root) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.WorkspaceMismatch,
        };
        defer gpa.free(canon_root);
        // Compare strictly against the stored canonical path without re-resolving
        // symlinks from the sidecar so retargeted workspace symlinks are rejected.
        if (!std.mem.eql(u8, canon_root, parsed.value.workspace_root)) return error.WorkspaceMismatch;

        var loaded: Store = .{};
        errdefer loaded.deinit(gpa);
        loaded.bound_workspace_root = try gpa.dupe(u8, canon_root);
        var max_seen_id: usize = 0;

        for (parsed.value.checkpoints) |pcp| {
            if (pcp.id == 0 or pcp.id > max_checkpoint_id) return error.InvalidSidecar;
            if (pcp.label.len == 0 or pcp.label.len > 256 or !std.unicode.utf8ValidateSlice(pcp.label)) return error.InvalidSidecar;
            for (loaded.checkpoints.items) |existing| {
                if (existing.id == pcp.id) return error.InvalidSidecar;
            }
            if (leaf_validator) |lv| {
                if (pcp.leaf_before) |l| if (!lv.exists(lv.context, l)) return error.InvalidSidecar;
                if (pcp.leaf_after) |l| if (!lv.exists(lv.context, l)) return error.InvalidSidecar;
            }

            var cp = Checkpoint{
                .id = pcp.id,
                .label = try gpa.dupe(u8, pcp.label),
                .created_at_ms = pcp.created_at_ms,
                .is_safety = pcp.is_safety,
                .skipped_large = pcp.skipped_large,
            };
            errdefer cp.deinit(gpa);
            if (pcp.leaf_before) |l| cp.leaf_before = try gpa.dupe(u8, l);
            if (pcp.leaf_after) |l| cp.leaf_after = try gpa.dupe(u8, l);

            for (pcp.files) |pf| {
                if (!isSafeRelPath(pf.rel_path)) return error.InvalidSidecar;
                var raw_bytes: ?[]u8 = null;
                errdefer if (raw_bytes) |b| gpa.free(b);
                if (pf.existed) {
                    const b64 = pf.data_b64 orelse return error.InvalidSidecar;
                    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return error.InvalidSidecar;
                    if (decoded_len > max_file_bytes) return error.InvalidSidecar;
                    if (cp.total_bytes +| decoded_len > max_total_bytes) return error.InvalidSidecar;
                    const buf = try gpa.alloc(u8, decoded_len);
                    errdefer gpa.free(buf);
                    std.base64.standard.Decoder.decode(buf, b64) catch return error.InvalidSidecar;
                    raw_bytes = buf;
                    cp.total_bytes += buf.len;
                }
                const abs_path = try std.fs.path.join(gpa, &.{ canon_root, pf.rel_path });
                errdefer gpa.free(abs_path);
                const rel_duped = try gpa.dupe(u8, pf.rel_path);
                errdefer gpa.free(rel_duped);
                try cp.files.append(gpa, .{
                    .abs_path = abs_path,
                    .rel_path = rel_duped,
                    .existed = pf.existed,
                    .bytes = raw_bytes,
                    .confirmed = true,
                });
            }
            if (cp.files.items.len == 0) {
                cp.deinit(gpa);
                continue;
            }
            max_seen_id = @max(max_seen_id, cp.id);
            loaded.total_bytes += cp.total_bytes;
            try loaded.checkpoints.append(gpa, cp);
        }

        if (parsed.value.next_id == 0 or parsed.value.next_id <= max_seen_id or parsed.value.next_id > exhausted_next_id) return error.InvalidSidecar;
        loaded.next_id = parsed.value.next_id;
        loaded.evictToBounds(gpa);
        return loaded;
    }

    pub fn formatListAlloc(self: *const Store, a: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        if (self.checkpoints.items.len == 0) {
            try out.appendSlice(
                a,
                "No file checkpoints recorded for this session yet.\n" ++
                    "Note: checkpoints track write/edit tool mutations and persist per session across /resume.\n" ++
                    "After any turn that edits files, run `/rewind list`, `/rewind diff [last|<N>]`, or `/rewind last|<N> [--branch [--summary]]`.\n",
            );
            if (self.last_persist_error) |err| {
                try out.print(a, "\nWarning: checkpoint persistence error ({s}); checkpoints may not persist across restarts.\n", .{@errorName(err)});
            }
            if (self.last_capture_error) |err| {
                try out.print(a, "\nWarning: checkpoint capture error ({s}); new edits may not be checkpointed.\n", .{@errorName(err)});
            }
            return out.toOwnedSlice(a);
        }
        try out.appendSlice(a, "File Checkpoints (newest last, persisted per session)\n\n");
        for (self.checkpoints.items) |cp| {
            try out.print(a, "  #{d}  ", .{cp.id});
            if (cp.is_safety) try out.appendSlice(a, "[safety] ");
            if (cp.leaf_before) |leaf| {
                const short = leaf[0..@min(leaf.len, 8)];
                try out.print(a, "[leaf:{s}] ", .{short});
            }
            try out.print(a, "{s}  ({d} file(s):", .{ cp.label, cp.files.items.len });
            const show = @min(cp.files.items.len, 4);
            for (cp.files.items[0..show], 0..) |f, i| {
                try out.print(a, "{s}{s}{s}", .{ if (i == 0) " " else ", ", f.rel_path, if (!f.existed) " [new]" else "" });
            }
            if (cp.files.items.len > show) try out.print(a, ", +{d} more", .{cp.files.items.len - show});
            try out.appendSlice(a, ")\n");
        }
        if (self.last_persist_error) |err| {
            try out.print(a, "\nWarning: checkpoint persistence error ({s}); checkpoints may not persist across restarts.\n", .{@errorName(err)});
        }
        if (self.last_capture_error) |err| {
            try out.print(a, "\nWarning: checkpoint capture error ({s}); new edits may not be checkpointed.\n", .{@errorName(err)});
        }
        try out.appendSlice(a, "\nRun `/rewind diff [last|<N>]` to preview, or `/rewind last|<N> [--branch [--summary]]` to restore files (branch rollback saves a safety snapshot).\n");
        return out.toOwnedSlice(a);
    }

    /// Read-only lookup of a target checkpoint's `leaf_before` so callers can
    /// validate and prepare conversation branching before mutating disk.
    pub fn peekTargetLeafAlloc(self: *const Store, a: std.mem.Allocator, target_id_opt: ?usize) !?[]u8 {
        const target_idx = try self.findTargetIndex(target_id_opt);
        const target = &self.checkpoints.items[target_idx];
        return if (target.leaf_before) |l| try a.dupe(u8, l) else null;
    }

    fn findTargetIndex(self: *const Store, target_id_opt: ?usize) !usize {
        if (self.checkpoints.items.len == 0) return error.NoCheckpointsAvailable;
        return if (target_id_opt) |tid| blk: {
            for (self.checkpoints.items, 0..) |cp, i| {
                if (cp.id == tid) break :blk i;
            }
            return error.UnknownCheckpoint;
        } else self.checkpoints.items.len - 1;
    }

    const PlannedRestore = struct {
        snap: *const FileSnapshot,
    };

    /// Collect earliest pre-turn snapshot per unique file identity across
    /// `checkpoints[target_idx..end_idx]` using filesystem-aware canonical identity
    /// (existing on-disk canonical handle path + volume case-sensitivity rules) so
    /// each file is restored/previewed once.
    fn collectPlannedRestores(
        self: *const Store,
        a: std.mem.Allocator,
        io: std.Io,
        canon_workspace: ?[]const u8,
        target_idx: usize,
        end_idx: usize,
    ) ![]PlannedRestore {
        const SeenItem = struct {
            snap: *const FileSnapshot,
            existing_canon: ?[]u8 = null,
        };
        var seen_items: std.ArrayList(SeenItem) = .empty;
        defer {
            for (seen_items.items) |it| if (it.existing_canon) |p| a.free(p);
            seen_items.deinit(a);
        }

        const ws_case_insensitive = if (canon_workspace) |cw| isWorkspaceCaseInsensitive(io, cw) else is_windows;
        for (self.checkpoints.items[target_idx..end_idx]) |*cp| {
            for (cp.files.items) |*snap| {
                const existing_canon: ?[]u8 = if (canon_workspace) |cw| blk: {
                    const vp = validateWorkspaceTarget(a, io, cw, snap.rel_path) catch break :blk null;
                    defer a.free(vp);
                    break :blk canonicalizeRegularFileNoFollowAlloc(a, io, vp) catch null;
                } else null;
                var dup_found = false;
                for (seen_items.items) |existing| {
                    if (existing_canon != null and existing.existing_canon != null) {
                        // Both files currently exist on disk: their canonical handle paths
                        // are authoritative (never merge distinct files in case-sensitive dirs).
                        if (std.mem.eql(u8, existing_canon.?, existing.existing_canon.?)) {
                            dup_found = true;
                            break;
                        }
                        continue;
                    }
                    const dir_ci = if (canon_workspace) |cw| blk: {
                        const rel_dir = std.fs.path.dirname(snap.rel_path) orelse break :blk ws_case_insensitive;
                        const abs_dir = std.fs.path.join(a, &.{ cw, rel_dir }) catch break :blk ws_case_insensitive;
                        defer a.free(abs_dir);
                        break :blk isWorkspaceCaseInsensitive(io, abs_dir);
                    } else ws_case_insensitive;
                    if (sameTrackedPathForVolume(a, existing.snap.rel_path, snap.rel_path, dir_ci)) {
                        dup_found = true;
                        break;
                    }
                }
                if (dup_found) {
                    if (existing_canon) |p| a.free(p);
                } else {
                    seen_items.ensureUnusedCapacity(a, 1) catch |err| {
                        if (existing_canon) |p| a.free(p);
                        return err;
                    };
                    seen_items.appendAssumeCapacity(.{
                        .snap = snap,
                        .existing_canon = existing_canon,
                    });
                }
            }
        }
        const out = try a.alloc(PlannedRestore, seen_items.items.len);
        for (seen_items.items, out) |it, *dst| dst.* = .{ .snap = it.snap };
        return out;
    }

    /// Preview what rewinding to `target_id_opt` (or newest if null) will change
    /// relative to the current workspace files on disk. Distinguishes missing
    /// files from oversized, non-regular/symlink, and unreadable files.
    pub fn diffAlloc(self: *const Store, a: std.mem.Allocator, io: std.Io, workspace_root: []const u8, target_id_opt: ?usize) ![]u8 {
        const target_idx = try self.findTargetIndex(target_id_opt);
        const target = &self.checkpoints.items[target_idx];

        const canon_ws = canonicalizeDirAlloc(a, io, workspace_root) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CheckpointWorkspaceMismatch,
        };
        defer a.free(canon_ws);
        if (self.bound_workspace_root) |bound| {
            if (!std.mem.eql(u8, bound, canon_ws)) return error.CheckpointWorkspaceMismatch;
        }

        const planned = try self.collectPlannedRestores(a, io, canon_ws, target_idx, self.checkpoints.items.len);
        defer a.free(planned);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        try out.print(
            a,
            "Rewind preview -> #{d} ({s}, {d} checkpoint(s) span",
            .{ target.id, target.label, self.checkpoints.items.len - target_idx },
        );
        if (target.leaf_before) |leaf| {
            try out.print(a, ", branch leaf {s}", .{leaf[0..@min(leaf.len, 8)]});
        }
        try out.appendSlice(a, "):\n");

        for (planned) |item| {
            const snap = item.snap;
            const check_path = validateWorkspaceTarget(a, io, canon_ws, snap.rel_path) catch |err| {
                try out.print(a, "  ! {s}  (blocked on disk: {s} — rewind will refuse)\n", .{ snap.rel_path, @errorName(err) });
                continue;
            };
            defer a.free(check_path);

            const st_opt: ?std.Io.File.Stat = std.Io.Dir.cwd().statFile(io, check_path, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound, error.NotDir => null,
                else => {
                    try out.print(a, "  ! {s}  (unreadable on disk: {s})\n", .{ snap.rel_path, @errorName(err) });
                    continue;
                },
            };
            if (st_opt) |st| {
                if (st.kind != .file) {
                    try out.print(a, "  ! {s}  (non-regular file / symlink on disk — rewind will refuse)\n", .{snap.rel_path});
                    continue;
                }
                if (st.size > max_file_bytes) {
                    try out.print(a, "  ! {s}  (exceeds 2 MiB snapshot limit ({d}B) — safety backup unavailable)\n", .{ snap.rel_path, st.size });
                    continue;
                }
            }

            const cur_bytes: ?[]u8 = if (st_opt != null) blk: {
                const raw_cur = std.Io.Dir.cwd().readFileAlloc(io, check_path, a, .limited(max_file_bytes + 1)) catch |err| {
                    try out.print(a, "  ! {s}  (unreadable on disk: {s})\n", .{ snap.rel_path, @errorName(err) });
                    continue;
                };
                if (raw_cur.len > max_file_bytes) {
                    a.free(raw_cur);
                    try out.print(a, "  ! {s}  (exceeds 2 MiB snapshot limit — safety backup unavailable)\n", .{snap.rel_path});
                    continue;
                }
                break :blk raw_cur;
            } else null;
            defer if (cur_bytes) |b| a.free(b);

            if (!snap.existed) {
                if (cur_bytes != null) {
                    try out.print(a, "  D {s}  [delete newly created file, {d}B]\n", .{ snap.rel_path, cur_bytes.?.len });
                } else {
                    try out.print(a, "  - {s}  (already absent on disk)\n", .{snap.rel_path});
                }
            } else {
                const target_bytes = snap.bytes orelse "";
                if (cur_bytes) |cur| {
                    if (std.mem.eql(u8, cur, target_bytes)) {
                        try out.print(a, "  = {s}  (unchanged on disk, {d}B)\n", .{ snap.rel_path, cur.len });
                    } else {
                        try out.print(a, "  M {s}  ({d}B -> {d}B)\n", .{ snap.rel_path, cur.len, target_bytes.len });
                    }
                } else {
                    try out.print(a, "  A {s}  [restore deleted file, {d}B]\n", .{ snap.rel_path, target_bytes.len });
                }
            }
        }
        try out.print(a, "\nRun `/rewind {d}` or `/rewind {d} --branch` to apply.\n", .{ target.id, target.id });
        return out.toOwnedSlice(a);
    }

    pub fn rewindTo(self: *Store, gpa: std.mem.Allocator, io: std.Io, workspace_root: []const u8, target_id_opt: ?usize) !RewindSummary {
        return self.rewindWithOptions(gpa, io, target_id_opt, .{ .workspace_root = workspace_root });
    }

    pub fn rewindWithOptions(
        self: *Store,
        gpa: std.mem.Allocator,
        io: std.Io,
        target_id_opt: ?usize,
        opts: RewindOptions,
    ) !RewindSummary {
        if (opts.save_safety and self.next_id >= exhausted_next_id) return error.CheckpointIdExhausted;

        const target_idx = try self.findTargetIndex(target_id_opt);

        const canon_workspace = canonicalizeDirAlloc(gpa, io, opts.workspace_root) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CheckpointWorkspaceMismatch,
        };
        defer gpa.free(canon_workspace);
        if (self.bound_workspace_root) |bound| {
            if (!std.mem.eql(u8, bound, canon_workspace)) return error.CheckpointWorkspaceMismatch;
        }
        if (opts.persist) |p| {
            const persist_root = try self.preflightPersist(gpa, io, p);
            defer gpa.free(persist_root);
            if (!std.mem.eql(u8, persist_root, canon_workspace)) return error.CheckpointWorkspaceMismatch;
        }

        if (opts.save_safety) try self.checkpoints.ensureUnusedCapacity(gpa, 1);
        const orig_len = self.checkpoints.items.len;
        const target = &self.checkpoints.items[target_idx];
        const planned = try self.collectPlannedRestores(gpa, io, canon_workspace, target_idx, orig_len);
        defer gpa.free(planned);

        var validated_paths = try gpa.alloc([]u8, planned.len);
        var validated_filled: usize = 0;
        defer {
            for (validated_paths[0..validated_filled]) |p| gpa.free(p);
            gpa.free(validated_paths);
        }
        for (planned, 0..) |item, i| {
            validated_paths[i] = try validateWorkspaceTarget(gpa, io, canon_workspace, item.snap.rel_path);
            validated_filled += 1;
        }
        if (opts.authorize_write) |authorize| {
            for (validated_paths[0..validated_filled]) |path| try authorize.authorize(authorize.context, path);
        }

        var summary: RewindSummary = .{
            .checkpoints_undone = orig_len - target_idx,
            .target_id = target.id,
            .target_leaf = if (target.leaf_before) |l| try gpa.dupe(u8, l) else null,
        };
        errdefer summary.deinit(gpa);

        // Pre-flight complete safety capture BEFORE mutating any workspace file.
        var safety_cp: ?Checkpoint = null;
        var safety_committed = false;
        defer if (!safety_committed) if (safety_cp) |*scp| scp.deinit(gpa);

        if (opts.save_safety and planned.len > 0) {
            var scp = Checkpoint{
                .id = self.next_id,
                .label = try gpa.print("pre-rewind #{d}", .{target.id}),
                .created_at_ms = opts.created_at_ms,
                .is_safety = true,
            };
            var scp_moved = false;
            defer if (!scp_moved) scp.deinit(gpa);
            if (opts.safety_leaf) |l| scp.leaf_before = try gpa.dupe(u8, l);
            if (target.leaf_before) |l| scp.leaf_after = try gpa.dupe(u8, l);

            for (planned, validated_paths) |item, vpath| {
                const snap = item.snap;
                const st_opt: ?std.Io.File.Stat = std.Io.Dir.cwd().statFile(io, vpath, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound, error.NotDir => null,
                    else => return error.SafetySnapshotIncomplete,
                };
                if (st_opt) |st| {
                    if (st.kind == .sym_link) return error.PathOutsideWorkspace;
                    if (st.kind != .file) return error.NotRegularFile;
                    if (st.size > max_file_bytes) return error.SafetySnapshotIncomplete;
                    if (scp.total_bytes +| @as(usize, @intCast(@min(st.size, std.math.maxInt(usize)))) > max_total_bytes) {
                        return error.CheckpointBudgetExceeded;
                    }
                    const cur = std.Io.Dir.cwd().readFileAlloc(io, vpath, gpa, .limited(max_file_bytes + 1)) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.SafetySnapshotIncomplete,
                    };
                    errdefer gpa.free(cur);
                    if (cur.len > max_file_bytes) return error.SafetySnapshotIncomplete;
                    if (scp.total_bytes +| cur.len > max_total_bytes) return error.CheckpointBudgetExceeded;
                    const abs_dup = try gpa.dupe(u8, vpath);
                    errdefer gpa.free(abs_dup);
                    const rel_dup = try gpa.dupe(u8, snap.rel_path);
                    errdefer gpa.free(rel_dup);
                    scp.total_bytes += cur.len;
                    try scp.files.append(gpa, .{
                        .abs_path = abs_dup,
                        .rel_path = rel_dup,
                        .existed = true,
                        .bytes = cur,
                        .confirmed = true,
                    });
                } else {
                    const abs_dup = try gpa.dupe(u8, vpath);
                    errdefer gpa.free(abs_dup);
                    const rel_dup = try gpa.dupe(u8, snap.rel_path);
                    errdefer gpa.free(rel_dup);
                    try scp.files.append(gpa, .{
                        .abs_path = abs_dup,
                        .rel_path = rel_dup,
                        .existed = false,
                        .bytes = null,
                        .confirmed = true,
                    });
                }
            }
            safety_cp = scp;
            scp_moved = true;
        }

        // Commit and persist safety checkpoint BEFORE touching any file on disk.
        // If persistence fails here, roll back the append cleanly with zero disk
        // mutations. Once disk mutations start, keep the committed safety
        // snapshot even if a later file restore fails so partial edits remain recoverable.
        var appended_safety = false;
        if (safety_cp) |scp| {
            const prev_next_id = self.next_id;
            const prev_total_bytes = self.total_bytes;
            const prev_dirty = self.dirty;
            summary.safety_id = scp.id;
            self.checkpoints.appendAssumeCapacity(scp);
            safety_committed = true;
            appended_safety = true;
            self.next_id += 1;
            self.total_bytes += scp.total_bytes;
            self.dirty = true;

            if (opts.persist) |p| {
                self.saveSidecar(gpa, io, p.session_path, p.session_inode, p.workspace_root) catch |err| {
                    var rolled = self.checkpoints.pop().?;
                    rolled.deinit(gpa);
                    self.next_id = prev_next_id;
                    self.total_bytes = prev_total_bytes;
                    self.dirty = prev_dirty;
                    summary.safety_id = null;
                    return err;
                };
            }
        }

        // Apply deduplicated file restorations using atomic writes and regular-file checks.
        // If restoration fails after a safety snapshot was committed, still enforce
        // eviction and persist bounds (keeping the newest safety snapshot at tail).
        applyRestores(io, planned, validated_paths, &summary) catch |err| {
            if (appended_safety) {
                const before_evict = self.checkpoints.items.len;
                self.evictToBounds(gpa);
                if (self.checkpoints.items.len != before_evict) self.dirty = true;
                if (opts.persist) |p| {
                    if (self.dirty) {
                        self.saveSidecar(gpa, io, p.session_path, p.session_inode, p.workspace_root) catch {};
                    }
                }
            }
            return err;
        };

        if (!opts.keep_history) {
            var remove_count = orig_len - target_idx;
            while (remove_count > 0) : (remove_count -= 1) {
                var cp = self.checkpoints.orderedRemove(target_idx);
                self.total_bytes -|= cp.total_bytes;
                cp.deinit(gpa);
            }
            self.dirty = true;
        }

        if (appended_safety or !opts.keep_history) {
            const before_evict = self.checkpoints.items.len;
            self.evictToBounds(gpa);
            if (self.checkpoints.items.len != before_evict) self.dirty = true;
        }

        if (opts.persist) |p| {
            if (self.dirty) {
                try self.saveSidecar(gpa, io, p.session_path, p.session_inode, p.workspace_root);
            }
        }

        return summary;
    }
    fn applyRestores(
        io: std.Io,
        planned: []const PlannedRestore,
        validated_paths: []const []u8,
        summary: *RewindSummary,
    ) !void {
        for (planned, validated_paths) |item, vpath| {
            const snap = item.snap;
            if (snap.existed) {
                try writeFileAtomicRegular(io, vpath, snap.bytes.?);
                summary.restored_files += 1;
            } else {
                const st_opt: ?std.Io.File.Stat = std.Io.Dir.cwd().statFile(io, vpath, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound, error.NotDir => null,
                    else => return err,
                };
                if (st_opt) |st| {
                    if (st.kind == .sym_link) return error.PathOutsideWorkspace;
                    if (st.kind != .file) return error.NotRegularFile;
                    std.Io.Dir.cwd().deleteFile(io, vpath) catch |err| switch (err) {
                        error.FileNotFound => {},
                        else => return err,
                    };
                }
                summary.deleted_files += 1;
            }
        }
    }
};

const builtin = @import("builtin");
const is_windows = builtin.target.os.tag == .windows;
const is_macos = builtin.target.os.tag == .macos;

const darwin_pc_case_sensitive: c_int = 11;
extern "c" fn pathconf(path: [*:0]const u8, name: c_int) c_long;
const WinApi = if (is_windows) struct {
    const FILE_CASE_SENSITIVE_INFO = extern struct {
        Flags: u32,
    };
    const FileCaseSensitiveInfo: c_int = 23;
    const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x1;
    extern "kernel32" fn CompareStringOrdinal(lpString1: [*]const u16, cchCount1: i32, lpString2: [*]const u16, cchCount2: i32, bIgnoreCase: i32) callconv(.winapi) i32;
    extern "kernel32" fn GetFileInformationByHandleEx(hFile: std.os.windows.HANDLE, FileInformationClass: c_int, lpFileInformation: *anyopaque, dwBufferSize: u32) callconv(.winapi) i32;
} else struct {};

fn isSep(c: u8) bool {
    return if (comptime is_windows) (c == '/' or c == '\\') else (c == '/');
}

fn splitRelSegments(rel: []const u8) std.mem.SplitIterator(u8, .any) {
    return std.mem.splitAny(u8, rel, if (comptime is_windows) "/\\" else "/");
}

fn canonicalizeDirAlloc(gpa: std.mem.Allocator, io: std.Io, dir_path: []const u8) ![]u8 {
    var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{});
    defer dir.close(io);
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try dir.realPath(io, &buf);
    return gpa.dupe(u8, buf[0..n]);
}

fn canonicalizeRegularFileNoFollowAlloc(gpa: std.mem.Allocator, io: std.Io, file_path: []const u8) !?[]u8 {
    const file = files.openNoFollow(io, .cwd(), file_path, .read) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return null,
        error.SymLinkLoop => return error.PathOutsideWorkspace,
        error.IsDir => return error.NotRegularFile,
        else => return err,
    };
    defer file.close(io);
    const st = try file.stat(io);
    if (st.kind == .sym_link) return error.PathOutsideWorkspace;
    if (st.kind != .file) return error.NotRegularFile;
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try file.realPath(io, &buf);
    return try gpa.dupe(u8, buf[0..n]);
}

fn relFromCanonWorkspace(canon_ws: []const u8, canon_target: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, canon_target, canon_ws)) return null;
    const tail = canon_target[canon_ws.len..];
    if (tail.len <= 1) return null;
    const rel = if (canon_ws.len > 0 and isSep(canon_ws[canon_ws.len - 1]))
        tail
    else if (isSep(tail[0]))
        tail[1..]
    else
        return null;
    if (!isSafeRelPath(rel)) return null;
    return rel;
}

const ResolvedWorkspaceTarget = struct {
    abs_path: []u8,
    rel_path: []u8,
    existed_on_disk: bool,
};

fn resolveTargetInWorkspaceAlloc(
    gpa: std.mem.Allocator,
    io: std.Io,
    workspace_root: []const u8,
    canon_ws: []const u8,
    raw_path: []const u8,
) !?ResolvedWorkspaceTarget {
    if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return null;
    // Resolve relative paths against the original `workspace_root` (matching tool
    // execution & sandbox.resolveToolPath) BEFORE canonicalizing symlinks.
    const lex_abs = try std.fs.path.resolveAlloc(gpa, &.{ workspace_root, raw_path });
    defer gpa.free(lex_abs);

    // 1. If the target already exists as a regular file, handle-based realPath
    // gives its exact canonical on-disk spelling (symlinks resolved + exact APFS/NTFS case).
    const existing_opt = canonicalizeRegularFileNoFollowAlloc(gpa, io, lex_abs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (existing_opt) |canon_file| {
        errdefer gpa.free(canon_file);
        const rel = relFromCanonWorkspace(canon_ws, canon_file) orelse {
            gpa.free(canon_file);
            return null;
        };
        const rel_duped = try gpa.dupe(u8, rel);
        return .{ .abs_path = canon_file, .rel_path = rel_duped, .existed_on_disk = true };
    }

    // 2. Non-existent target: walk up to the nearest existing ancestor directory,
    // rejecting dangling symlinks along the way, canonicalize it via handle-based
    // realPath, then re-join the missing tail.
    var tails: std.ArrayList([]const u8) = .empty;
    defer tails.deinit(gpa);
    var cur: []const u8 = lex_abs;
    var canon_anc: ?[]u8 = null;
    defer if (canon_anc) |ca| gpa.free(ca);
    while (true) {
        const base = std.fs.path.basename(cur);
        const parent = std.fs.path.dirname(cur) orelse return null;
        if (base.len == 0 or std.mem.eql(u8, parent, cur)) return null;
        try tails.append(gpa, base);
        cur = parent;
        if (canonicalizeDirAlloc(gpa, io, cur)) |ca| {
            canon_anc = ca;
            break;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.FileNotFound, error.NotDir => {
                if (std.Io.Dir.cwd().statFile(io, cur, .{ .follow_symlinks = false })) |st| {
                    if (st.kind == .sym_link) return null;
                } else |_| {}
                continue;
            },
            else => return null,
        }
    }
    var joined = try gpa.dupe(u8, canon_anc.?);
    errdefer gpa.free(joined);
    var idx = tails.items.len;
    while (idx > 0) {
        idx -= 1;
        const next = try std.fs.path.join(gpa, &.{ joined, tails.items[idx] });
        gpa.free(joined);
        joined = next;
    }
    const rel = relFromCanonWorkspace(canon_ws, joined) orelse {
        gpa.free(joined);
        return null;
    };
    const rel_duped = try gpa.dupe(u8, rel);
    return .{ .abs_path = joined, .rel_path = rel_duped, .existed_on_disk = false };
}

fn isWorkspaceCaseInsensitive(io: std.Io, canon_dir: []const u8) bool {
    if (comptime is_windows) {
        var dir = std.Io.Dir.cwd().openDir(io, canon_dir, .{}) catch return true;
        defer dir.close(io);
        var info: WinApi.FILE_CASE_SENSITIVE_INFO = .{ .Flags = 0 };
        if (WinApi.GetFileInformationByHandleEx(
            dir.handle,
            WinApi.FileCaseSensitiveInfo,
            @ptrCast(&info),
            @sizeOf(WinApi.FILE_CASE_SENSITIVE_INFO),
        ) != 0) {
            return (info.Flags & WinApi.FILE_CS_FLAG_CASE_SENSITIVE_DIR) == 0;
        }
        return true;
    }
    if (comptime is_macos) {
        if (canon_dir.len >= std.Io.Dir.max_path_bytes) return false;
        var buf: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
        @memcpy(buf[0..canon_dir.len], canon_dir);
        buf[canon_dir.len] = 0;
        return pathconf(buf[0..canon_dir.len :0].ptr, darwin_pc_case_sensitive) == 0;
    }
    return false;
}

fn foldUnicodeCodepoint(cp: u21) u21 {
    if (cp >= 'A' and cp <= 'Z') return cp + 32;
    if ((cp >= 0x00C0 and cp <= 0x00D6) or (cp >= 0x00D8 and cp <= 0x00DE)) return cp + 32;
    if (cp >= 0x0100 and cp <= 0x012E and (cp & 1) == 0) return cp + 1;
    if (cp >= 0x0132 and cp <= 0x0136 and (cp & 1) == 0) return cp + 1;
    if (cp >= 0x0139 and cp <= 0x0147 and (cp & 1) == 1) return cp + 1;
    if (cp >= 0x014A and cp <= 0x0176 and (cp & 1) == 0) return cp + 1;
    if (cp == 0x0178) return 0x00FF;
    if (cp >= 0x0179 and cp <= 0x017D and (cp & 1) == 1) return cp + 1;
    if (cp >= 0x0391 and cp <= 0x03AB and cp != 0x03A2) return cp + 32;
    if (cp >= 0x0410 and cp <= 0x042F) return cp + 32;
    return cp;
}

fn eqlIgnoreCaseUnicode(a: []const u8, b: []const u8) bool {
    const view_a = std.unicode.Utf8View.init(a) catch return std.ascii.eqlIgnoreCase(a, b);
    const view_b = std.unicode.Utf8View.init(b) catch return std.ascii.eqlIgnoreCase(a, b);
    var it_a = view_a.iterator();
    var it_b = view_b.iterator();
    while (true) {
        const ca = it_a.nextCodepoint();
        const cb = it_b.nextCodepoint();
        if (ca == null and cb == null) return true;
        if (ca == null or cb == null) return false;
        const fa = foldUnicodeCodepoint(ca.?);
        const fb = foldUnicodeCodepoint(cb.?);
        if (comptime is_windows) {
            if ((fa == '/' or fa == '\\') and (fb == '/' or fb == '\\')) continue;
        }
        if (fa != fb) return false;
    }
}

fn sameTrackedPathForVolume(gpa: std.mem.Allocator, a: []const u8, b: []const u8, case_insensitive: bool) bool {
    if (!case_insensitive) return std.mem.eql(u8, a, b);
    if (a.len == 0 or b.len == 0) return a.len == b.len;
    if (comptime is_windows) {
        const a_w = std.unicode.utf8ToUtf16LeAlloc(gpa, a) catch return eqlIgnoreCaseUnicode(a, b);
        defer gpa.free(a_w);
        const b_w = std.unicode.utf8ToUtf16LeAlloc(gpa, b) catch return eqlIgnoreCaseUnicode(a, b);
        defer gpa.free(b_w);
        if (a_w.len <= std.math.maxInt(i32) and b_w.len <= std.math.maxInt(i32)) {
            for (a_w) |*ch| if (ch.* == '/') {
                ch.* = '\\';
            };
            for (b_w) |*ch| if (ch.* == '/') {
                ch.* = '\\';
            };
            return WinApi.CompareStringOrdinal(a_w.ptr, @intCast(a_w.len), b_w.ptr, @intCast(b_w.len), 1) == 2;
        }
    }
    return eqlIgnoreCaseUnicode(a, b);
}

fn sameTrackedPathForOs(a: []const u8, b: []const u8, comptime windows_mode: bool) bool {
    if (comptime windows_mode) return eqlIgnoreCaseUnicode(a, b);
    return std.mem.eql(u8, a, b);
}

fn validateWorkspaceTarget(
    gpa: std.mem.Allocator,
    io: std.Io,
    canon_workspace: []const u8,
    rel_path: []const u8,
) ![]u8 {
    if (!isSafeRelPath(rel_path)) return error.PathOutsideWorkspace;
    var cur = try gpa.dupe(u8, canon_workspace);
    errdefer gpa.free(cur);

    var it = splitRelSegments(rel_path);
    while (it.next()) |seg| {
        const next = try std.fs.path.join(gpa, &.{ cur, seg });
        gpa.free(cur);
        cur = next;

        const is_last = it.rest().len == 0;
        const st = std.Io.Dir.cwd().statFile(io, cur, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => {
                if (is_last) return cur;
                while (it.next()) |rem| {
                    const n2 = try std.fs.path.join(gpa, &.{ cur, rem });
                    gpa.free(cur);
                    cur = n2;
                }
                return cur;
            },
            else => return err,
        };
        if (st.kind == .sym_link) return error.PathOutsideWorkspace;
        if (is_last) {
            if (st.kind != .file) return error.NotRegularFile;
        } else {
            if (st.kind != .directory) return error.NotDir;
        }
    }
    return cur;
}

fn writeFileAtomicRegular(io: std.Io, abs_path: []const u8, data: []const u8) !void {
    if (std.fs.path.dirname(abs_path)) |parent| {
        if (parent.len > 0) try std.Io.Dir.cwd().createDirPath(io, parent);
    }
    const existing = std.Io.Dir.cwd().statFile(io, abs_path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (existing) |st| {
        if (st.kind == .sym_link) return error.PathOutsideWorkspace;
        if (st.kind != .file) return error.NotRegularFile;
    }
    var atomic = try std.Io.Dir.cwd().createFileAtomic(io, abs_path, .{
        .replace = true,
        .permissions = if (existing) |st| st.permissions else .default_file,
    });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, data);
    try atomic.replace(io);
}

pub fn isSafeRelPath(rel: []const u8) bool {
    if (rel.len == 0 or !std.unicode.utf8ValidateSlice(rel)) return false;
    if (std.mem.indexOfScalar(u8, rel, 0) != null) return false;
    if (isSep(rel[0])) return false;
    if (rel.len >= 2 and rel[1] == ':') return false;
    var it = splitRelSegments(rel);
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

fn clippedUtf8(text: []const u8, limit: usize) usize {
    var len = @min(text.len, limit);
    while (len > 0 and len < text.len and (text[len] & 0xc0) == 0x80) len -= 1;
    return len;
}

test "checkpoint store snapshots pre-turn state, preserves original across multi-edits, and rewinds cleanly" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    const existing_path = try std.fs.path.join(a, &.{ root, "a.txt" });
    defer a.free(existing_path);
    const created_path = try std.fs.path.join(a, &.{ root, "b.txt" });
    defer a.free(created_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = existing_path, .data = "v1\n" });

    var store: Store = .{};
    defer store.deinit(a);

    // Turn 1: edits a.txt twice and creates b.txt.
    try store.beginTurn(a, "Edit a and create b", "leaf-0");
    try store.recordBeforeWrite(a, io, root, "a.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = existing_path, .data = "v2\n" });
    try store.recordBeforeWrite(a, io, root, "a.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = existing_path, .data = "v3\n" });
    try store.recordBeforeWrite(a, io, root, "b.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = created_path, .data = "brand new\n" });
    store.commitTurn(a);
    try std.testing.expectEqual(@as(usize, 1), store.count());

    // Turn 2: modifies a.txt again.
    try store.beginTurn(a, "Edit a again", "leaf-1");
    try store.recordBeforeWrite(a, io, root, "a.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = existing_path, .data = "v4\n" });
    store.commitTurn(a);
    try std.testing.expectEqual(@as(usize, 2), store.count());

    // Rewind last (#2) -> restores a.txt to v3, b.txt stays.
    var s2 = try store.rewindTo(a, io, root, null);
    defer s2.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), s2.checkpoints_undone);
    try std.testing.expectEqualStrings("leaf-1", s2.target_leaf.?);
    const after_s2 = try std.Io.Dir.cwd().readFileAlloc(io, existing_path, a, .limited(1024));
    defer a.free(after_s2);
    try std.testing.expectEqualStrings("v3\n", after_s2);

    // Rewind #1 -> restores a.txt to v1 and deletes created b.txt.
    var s1 = try store.rewindTo(a, io, root, 1);
    defer s1.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), s1.restored_files);
    try std.testing.expectEqual(@as(usize, 1), s1.deleted_files);
    const after_s1 = try std.Io.Dir.cwd().readFileAlloc(io, existing_path, a, .limited(1024));
    defer a.free(after_s1);
    try std.testing.expectEqualStrings("v1\n", after_s1);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, created_path, .{}));
}

test "checkpoint store persists across restart, previews diff, and supports non-destructive branch rollback with safety undo" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    const session_path = try std.fs.path.join(a, &.{ root, "session.jsonl" });
    defer a.free(session_path);
    const session_inode: u64 = 1001;
    const f1 = try std.fs.path.join(a, &.{ root, "main.zig" });
    defer a.free(f1);
    const f2 = try std.fs.path.join(a, &.{ root, "added.zig" });
    defer a.free(f2);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f1, .data = "pub fn main() void {}\n" });

    {
        var store: Store = .{};
        defer store.deinit(a);
        try store.beginTurn(a, "Refactor main and add helper", "0000000000000001");
        try store.recordBeforeWrite(a, io, root, "main.zig");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f1, .data = "pub fn main() !void {}\n" });
        try store.recordBeforeWrite(a, io, root, "added.zig");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f2, .data = "pub const x = 1;\n" });
        store.commitTurnMeta(a, "0000000000000003", 1_700_000_000_000);
        try store.saveSidecar(a, io, session_path, session_inode, root);
    }

    // Fresh store reloads persisted checkpoints across simulated process restart.
    var reloaded: Store = .{};
    defer reloaded.deinit(a);
    try reloaded.loadSidecar(a, io, session_path, session_inode, root, null);
    try std.testing.expectEqual(@as(usize, 1), reloaded.count());
    try std.testing.expectEqual(@as(usize, 2), reloaded.next_id);
    try std.testing.expectEqual(SidecarStatus.loaded, reloaded.sidecar_status);

    const preview = try reloaded.diffAlloc(a, io, root, 1);
    defer a.free(preview);
    try std.testing.expect(std.mem.indexOf(u8, preview, "M main.zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, preview, "D added.zig") != null);

    // Non-destructive branch rollback commits & persists safety snapshot #2 before restoring.
    var rb = try reloaded.rewindWithOptions(a, io, 1, .{
        .workspace_root = root,
        .save_safety = true,
        .keep_history = true,
        .safety_leaf = "0000000000000003",
        .created_at_ms = 1_700_000_001_000,
        .persist = .{ .session_path = session_path, .session_inode = session_inode, .workspace_root = root },
    });
    defer rb.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), rb.restored_files);
    try std.testing.expectEqual(@as(usize, 1), rb.deleted_files);
    try std.testing.expectEqual(@as(?usize, 2), rb.safety_id);
    try std.testing.expectEqual(@as(usize, 2), reloaded.count());
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, f2, .{}));

    // Rewinding to safety snapshot #2 restores pre-rewind state cleanly!
    var undo = try reloaded.rewindWithOptions(a, io, 2, .{
        .workspace_root = root,
        .save_safety = true,
        .keep_history = true,
        .safety_leaf = "0000000000000001",
        .persist = .{ .session_path = session_path, .session_inode = session_inode, .workspace_root = root },
    });
    defer undo.deinit(a);
    try std.testing.expectEqualStrings("0000000000000003", undo.target_leaf.?);
    const restored_f1 = try std.Io.Dir.cwd().readFileAlloc(io, f1, a, .limited(1024));
    defer a.free(restored_f1);
    try std.testing.expectEqualStrings("pub fn main() !void {}\n", restored_f1);
    const restored_f2 = try std.Io.Dir.cwd().readFileAlloc(io, f2, a, .limited(1024));
    defer a.free(restored_f2);
    try std.testing.expectEqualStrings("pub const x = 1;\n", restored_f2);
}

test "checkpoint sidecar rejects path traversal, mismatched workspace roots, and mismatched session identity" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const other_root = try std.fs.path.join(a, &.{ root, "other-workspace" });
    defer a.free(other_root);

    try std.testing.expect(!isSafeRelPath(""));
    try std.testing.expect(!isSafeRelPath("/etc/passwd"));
    try std.testing.expect(!isSafeRelPath("../escape.txt"));
    try std.testing.expect(!isSafeRelPath("sub/../../escape.txt"));
    try std.testing.expect(!isSafeRelPath("C:\\windows\\system32"));
    try std.testing.expect(isSafeRelPath("src/runtime/checkpoint.zig"));

    const session_path = try std.fs.path.join(a, &.{ root, "s.jsonl" });
    defer a.free(session_path);
    const session_inode: u64 = 777;
    const sidecar_path = try Store.sidecarPathAlloc(a, session_path);
    defer a.free(sidecar_path);

    // 1. Private sidecar with a traversal path -> loadSidecar must ignore it cleanly.
    const evil_files = [_]PersistedFile{.{ .rel_path = "../pwn.txt", .existed = true, .data_b64 = "YQ==" }};
    const evil_cps = [_]PersistedCheckpoint{.{ .id = 1, .label = "bad", .files = &evil_files }};
    const evil_json = try std.json.Stringify.valueAlloc(a, PersistedSidecar{
        .version = sidecar_version,
        .workspace_root = root,
        .session_path = session_path,
        .session_inode = session_inode,
        .next_id = 2,
        .checkpoints = &evil_cps,
    }, .{ .emit_null_optional_fields = false });
    defer a.free(evil_json);
    {
        var atomic = try std.Io.Dir.cwd().createFileAtomic(io, sidecar_path, .{
            .permissions = try files.privatePermissions(),
            .replace = true,
        });
        defer atomic.deinit(io);
        try files.restrictPrivate(atomic.file);
        try atomic.file.writePositionalAll(io, evil_json, 0);
        try atomic.replace(io);
    }

    var store: Store = .{};
    defer store.deinit(a);
    try store.loadSidecar(a, io, session_path, session_inode, root, null);
    try std.testing.expectEqual(@as(usize, 0), store.count());
    try std.testing.expectEqual(SidecarStatus.rejected_invalid, store.sidecar_status);

    // 2. Valid JSON-escaped sidecar loads cleanly for matching workspace + session identity...
    const ok_files = [_]PersistedFile{.{ .rel_path = "ok.txt", .existed = false }};
    const ok_cps = [_]PersistedCheckpoint{.{ .id = 1, .label = "ok", .files = &ok_files }};
    const valid_json = try std.json.Stringify.valueAlloc(a, PersistedSidecar{
        .version = sidecar_version,
        .workspace_root = root,
        .session_path = session_path,
        .session_inode = session_inode,
        .next_id = 2,
        .checkpoints = &ok_cps,
    }, .{ .emit_null_optional_fields = false });
    defer a.free(valid_json);
    {
        var atomic2 = try std.Io.Dir.cwd().createFileAtomic(io, sidecar_path, .{
            .permissions = try files.privatePermissions(),
            .replace = true,
        });
        defer atomic2.deinit(io);
        try files.restrictPrivate(atomic2.file);
        try atomic2.file.writePositionalAll(io, valid_json, 0);
        try atomic2.replace(io);
    }

    try store.loadSidecar(a, io, session_path, session_inode, root, null);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqual(SidecarStatus.loaded, store.sidecar_status);

    // ...is rejected on workspace mismatch AND preserved on subsequent read-only saveSidecar...
    try store.loadSidecar(a, io, session_path, session_inode, other_root, null);
    try std.testing.expectEqual(@as(usize, 0), store.count());
    try std.testing.expectEqual(SidecarStatus.rejected_workspace_mismatch, store.sidecar_status);
    try store.saveSidecar(a, io, session_path, session_inode, other_root);
    _ = try std.Io.Dir.cwd().statFile(io, sidecar_path, .{});

    // ...and is rejected on session inode mismatch (replaced JSONL file at same path).
    try store.loadSidecar(a, io, session_path, session_inode + 1, root, null);
    try std.testing.expectEqual(@as(usize, 0), store.count());
    try std.testing.expectEqual(SidecarStatus.rejected_invalid, store.sidecar_status);
}

test "checkpoint rewind aborts before mutation on oversized or symlinked files and reports accurately in diff" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    const safe_path = try std.fs.path.join(a, &.{ root, "a.txt" });
    defer a.free(safe_path);
    const huge_path = try std.fs.path.join(a, &.{ root, "generated.bin" });
    defer a.free(huge_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = safe_path, .data = "v1\n" });

    var store: Store = .{};
    defer store.deinit(a);
    try store.beginTurn(a, "Edit a and create generated", "leaf-1");
    try store.recordBeforeWrite(a, io, root, "a.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = safe_path, .data = "v2\n" });
    try store.recordBeforeWrite(a, io, root, "generated.bin");
    // File later grows beyond max_file_bytes (2 MiB).
    const huge = try a.alloc(u8, max_file_bytes + 64);
    defer a.free(huge);
    @memset(huge, 'X');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = huge_path, .data = huge });
    store.commitTurn(a);

    // Diff must warn about the oversized file instead of falsely claiming it is absent.
    const preview = try store.diffAlloc(a, io, root, 1);
    defer a.free(preview);
    try std.testing.expect(std.mem.indexOf(u8, preview, "exceeds 2 MiB snapshot limit") != null);
    try std.testing.expect(std.mem.indexOf(u8, preview, "already absent") == null);

    // Reversible rewind with save_safety must abort BEFORE mutating a.txt or deleting generated.bin!
    try std.testing.expectError(error.SafetySnapshotIncomplete, store.rewindWithOptions(a, io, 1, .{
        .workspace_root = root,
        .save_safety = true,
        .keep_history = true,
    }));
    const still_v2 = try std.Io.Dir.cwd().readFileAlloc(io, safe_path, a, .limited(1024));
    defer a.free(still_v2);
    try std.testing.expectEqualStrings("v2\n", still_v2);
    _ = try std.Io.Dir.cwd().statFile(io, huge_path, .{});

    // Replace generated.bin with a symlink on POSIX -> rewind must refuse before touching a.txt.
    if (comptime @import("builtin").target.os.tag != .windows) {
        try std.Io.Dir.cwd().deleteFile(io, huge_path);
        try std.Io.Dir.cwd().symLink(io, safe_path, huge_path, .{});
        try std.testing.expectError(error.PathOutsideWorkspace, store.rewindWithOptions(a, io, 1, .{
            .workspace_root = root,
            .save_safety = false,
        }));
        const still_v2_again = try std.Io.Dir.cwd().readFileAlloc(io, safe_path, a, .limited(1024));
        defer a.free(still_v2_again);
        try std.testing.expectEqualStrings("v2\n", still_v2_again);
    }
}

test "checkpoint provisional staging discards failed edits, validates leaves/IDs, and handles OOM cleanly" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    const f1 = try std.fs.path.join(a, &.{ root, "a.txt" });
    defer a.free(f1);
    const f2 = try std.fs.path.join(a, &.{ root, "b.txt" });
    defer a.free(f2);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f1, .data = "orig-a\n" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f2, .data = "orig-b\n" });

    var store: Store = .{};
    defer store.deinit(a);

    // Turn 1: provisional stage without confirmWrite (simulating failed edit) -> must NOT commit.
    try store.beginTurn(a, "Failed edit", "leaf-0");
    try store.stageBeforeWrite(a, io, root, "a.txt");
    store.commitTurn(a);
    try std.testing.expectEqual(@as(usize, 0), store.count());
    try std.testing.expect(!store.dirty);

    // Turn 2: stage both, confirm only b.txt -> only b.txt enters checkpoint.
    try store.beginTurn(a, "Partial edit", "leaf-1");
    try store.stageBeforeWrite(a, io, root, "a.txt");
    try store.stageBeforeWrite(a, io, root, "b.txt");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f2, .data = "new-b\n" });
    store.confirmWrite(a, io, root, "b.txt");
    store.commitTurnMeta(a, "leaf-2", 1234);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqual(@as(usize, 1), store.checkpoints.items[0].files.items.len);
    try std.testing.expectEqualStrings("b.txt", store.checkpoints.items[0].files.items[0].rel_path);

    const session_path = try std.fs.path.join(a, &.{ root, "sess.jsonl" });
    defer a.free(session_path);
    const sidecar_path = try Store.sidecarPathAlloc(a, session_path);
    defer a.free(sidecar_path);
    const session_inode: u64 = 4242;
    try store.saveSidecar(a, io, session_path, session_inode, root);

    // Leaf validator rejects when referenced leaf is absent in the loaded session.
    const LeafCheck = struct {
        allow: bool,
        fn exists(ctx: *const anyopaque, _: []const u8) bool {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            return self.allow;
        }
    };
    const deny_leaves = LeafCheck{ .allow = false };
    var reloaded: Store = .{};
    defer reloaded.deinit(a);
    try reloaded.loadSidecar(a, io, session_path, session_inode, root, .{ .context = &deny_leaves, .exists = LeafCheck.exists });
    try std.testing.expectEqual(@as(usize, 0), reloaded.count());
    try std.testing.expectEqual(SidecarStatus.rejected_invalid, reloaded.sidecar_status);

    // OOM failure-injection over loadSidecar and rewindWithOptions(save_safety=true): zero leaks / double-frees.
    const allow_leaves = LeafCheck{ .allow = true };
    var fail_idx: usize = 0;
    while (fail_idx < 32) : (fail_idx += 1) {
        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_idx });
        var tmp_store: Store = .{};
        defer tmp_store.deinit(fa.allocator());
        const res = tmp_store.loadSidecar(fa.allocator(), io, session_path, session_inode, root, .{ .context = &allow_leaves, .exists = LeafCheck.exists });
        if (res) |_| {
            try std.testing.expectEqual(@as(usize, 1), tmp_store.count());
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }

    // Duplicate checkpoint IDs in persisted sidecar must be rejected.
    const dup_files = [_]PersistedFile{.{ .rel_path = "b.txt", .existed = false }};
    const dup_cps = [_]PersistedCheckpoint{
        .{ .id = 1, .label = "one", .files = &dup_files },
        .{ .id = 1, .label = "dup", .files = &dup_files },
    };
    const dup_json = try std.json.Stringify.valueAlloc(a, PersistedSidecar{
        .version = sidecar_version,
        .workspace_root = root,
        .session_path = session_path,
        .session_inode = session_inode,
        .next_id = 3,
        .checkpoints = &dup_cps,
    }, .{ .emit_null_optional_fields = false });
    defer a.free(dup_json);
    {
        var atomic = try std.Io.Dir.cwd().createFileAtomic(io, sidecar_path, .{
            .permissions = try files.privatePermissions(),
            .replace = true,
        });
        defer atomic.deinit(io);
        try files.restrictPrivate(atomic.file);
        try atomic.file.writePositionalAll(io, dup_json, 0);
        try atomic.replace(io);
    }
    try reloaded.loadSidecar(a, io, session_path, session_inode, root, null);
    try std.testing.expectEqual(@as(usize, 0), reloaded.count());
    try std.testing.expectEqual(SidecarStatus.rejected_invalid, reloaded.sidecar_status);

    // OOM loop around rewindWithOptions(save_safety=true) proves zero double-free on label/scp.
    fail_idx = 0;
    while (fail_idx < 32) : (fail_idx += 1) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f2, .data = "new-b\n" });
        var fresh: Store = .{};
        defer fresh.deinit(a);
        try fresh.beginTurn(a, "Edit b", "leaf-1");
        try fresh.recordBeforeWrite(a, io, root, "b.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f2, .data = "changed-b\n" });
        fresh.commitTurn(a);

        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_idx });
        const rw = fresh.rewindWithOptions(fa.allocator(), io, 1, .{
            .workspace_root = root,
            .save_safety = true,
            .keep_history = true,
            .safety_leaf = "leaf-2",
        });
        if (rw) |summary_val| {
            var s_mut = summary_val;
            s_mut.deinit(fa.allocator());
            // Cleanly free safety checkpoint allocated with fa before fresh.deinit(a).
            var popped = fresh.checkpoints.pop().?;
            popped.deinit(fa.allocator());
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }
}

test "checkpoint preserves POSIX backslash filenames, captures exact 2 MiB inclusively, rejects exhausted next_id, and refuses clobbering rejected_invalid sidecars" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    // 1. Case-insensitive path identity helper for Windows vs exact for POSIX.
    try std.testing.expect(sameTrackedPathForOs("C:\\Repo\\File.txt", "c:\\repo\\file.txt", true));
    try std.testing.expect(!sameTrackedPathForOs("/repo/File.txt", "/repo/file.txt", false));

    // 2. POSIX literal backslash filename (`a\b.txt`) must NOT delete unrelated `a/b.txt`.
    if (comptime !is_windows) {
        const sub_dir = try std.fs.path.join(a, &.{ root, "a" });
        defer a.free(sub_dir);
        try std.Io.Dir.cwd().createDirPath(io, sub_dir);
        const nested_file = try std.fs.path.join(a, &.{ sub_dir, "b.txt" });
        defer a.free(nested_file);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = nested_file, .data = "nested-precious\n" });

        const literal_backslash = try std.fs.path.join(a, &.{ root, "a\\b.txt" });
        defer a.free(literal_backslash);

        var bs_store: Store = .{};
        defer bs_store.deinit(a);
        try bs_store.beginTurn(a, "Create literal backslash file", "leaf-1");
        try bs_store.recordBeforeWrite(a, io, root, "a\\b.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = literal_backslash, .data = "literal\n" });
        bs_store.commitTurn(a);

        var rw = try bs_store.rewindTo(a, io, root, 1);
        defer rw.deinit(a);
        try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, literal_backslash, .{}));
        const kept = try std.Io.Dir.cwd().readFileAlloc(io, nested_file, a, .limited(1024));
        defer a.free(kept);
        try std.testing.expectEqualStrings("nested-precious\n", kept);
    }

    // 3. Exact 2 MiB file is captured inclusively and restored cleanly.
    const exact_path = try std.fs.path.join(a, &.{ root, "exact2m.bin" });
    defer a.free(exact_path);
    const exact_buf = try a.alloc(u8, max_file_bytes);
    defer a.free(exact_buf);
    @memset(exact_buf, 'E');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = exact_path, .data = exact_buf });

    var exact_store: Store = .{};
    defer exact_store.deinit(a);
    try exact_store.beginTurn(a, "Edit exact 2 MiB", "leaf-1");
    try exact_store.recordBeforeWrite(a, io, root, "exact2m.bin");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = exact_path, .data = "small\n" });
    exact_store.commitTurn(a);
    try std.testing.expectEqual(@as(usize, 1), exact_store.count());

    var rw_exact = try exact_store.rewindWithOptions(a, io, 1, .{
        .workspace_root = root,
        .save_safety = true,
        .keep_history = true,
    });
    defer rw_exact.deinit(a);
    const restored_exact = try std.Io.Dir.cwd().readFileAlloc(io, exact_path, a, .limited(max_file_bytes + 1));
    defer a.free(restored_exact);
    try std.testing.expectEqual(max_file_bytes, restored_exact.len);

    // 4. Exhausted next_id (maxInt) is rejected on load, and saveSidecar refuses to clobber rejected_invalid.
    const session_path = try std.fs.path.join(a, &.{ root, "exhausted.jsonl" });
    defer a.free(session_path);
    const sidecar_path = try Store.sidecarPathAlloc(a, session_path);
    defer a.free(sidecar_path);
    const ok_files = [_]PersistedFile{.{ .rel_path = "ok.txt", .existed = false }};
    const ok_cps = [_]PersistedCheckpoint{.{ .id = 1, .label = "ok", .files = &ok_files }};
    const exh_json = try std.json.Stringify.valueAlloc(a, PersistedSidecar{
        .version = sidecar_version,
        .workspace_root = root,
        .session_path = session_path,
        .session_inode = 9001,
        .next_id = std.math.maxInt(usize),
        .checkpoints = &ok_cps,
    }, .{ .emit_null_optional_fields = false });
    defer a.free(exh_json);
    {
        var atomic = try std.Io.Dir.cwd().createFileAtomic(io, sidecar_path, .{
            .permissions = try files.privatePermissions(),
            .replace = true,
        });
        defer atomic.deinit(io);
        try files.restrictPrivate(atomic.file);
        try atomic.file.writePositionalAll(io, exh_json, 0);
        try atomic.replace(io);
    }

    var rej_store: Store = .{};
    defer rej_store.deinit(a);
    try rej_store.loadSidecar(a, io, session_path, 9001, root, null);
    try std.testing.expectEqual(@as(usize, 0), rej_store.count());
    try std.testing.expectEqual(SidecarStatus.rejected_invalid, rej_store.sidecar_status);

    // Subsequent edit must NOT overwrite the rejected_invalid sidecar, and surfaces warning in formatListAlloc.
    try rej_store.beginTurn(a, "Edit after rejection", "leaf-1");
    try rej_store.recordBeforeWrite(a, io, root, "new.txt");
    rej_store.commitTurn(a);
    try std.testing.expectError(error.CheckpointSidecarRejected, rej_store.saveSidecar(a, io, session_path, 9001, root));
    try std.testing.expectEqual(@as(?anyerror, error.CheckpointSidecarRejected), rej_store.last_persist_error);
    const list_txt = try rej_store.formatListAlloc(a);
    defer a.free(list_txt);
    try std.testing.expect(std.mem.indexOf(u8, list_txt, "CheckpointSidecarRejected") != null);
}

test "checkpoint binds canonical workspace identity across symlink retargeting, preserves load_failed, preflights ordinary rewind, handles case-insensitive volumes, and separates capture vs persist errors" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base_raw = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(base_raw);
    const base = try canonicalizeDirAlloc(a, io, base_raw);
    defer a.free(base);

    // 1. R3-1: Symlinked workspace root retargeted from projA -> projB must NEVER mutate projB.
    if (comptime !is_windows) {
        const proj_a = try std.fs.path.join(a, &.{ base, "projA" });
        defer a.free(proj_a);
        const proj_b = try std.fs.path.join(a, &.{ base, "projB" });
        defer a.free(proj_b);
        try std.Io.Dir.cwd().createDirPath(io, proj_a);
        try std.Io.Dir.cwd().createDirPath(io, proj_b);

        const a_file = try std.fs.path.join(a, &.{ proj_a, "shared.txt" });
        defer a.free(a_file);
        const b_file = try std.fs.path.join(a, &.{ proj_b, "shared.txt" });
        defer a.free(b_file);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = a_file, .data = "A-v1\n" });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = b_file, .data = "B-precious\n" });

        const ws_link = try std.fs.path.join(a, &.{ base, "ws_link" });
        defer a.free(ws_link);
        try std.Io.Dir.cwd().symLink(io, proj_a, ws_link, .{ .is_directory = true });

        const sess_path = try std.fs.path.join(a, &.{ base, "symlink_sess.jsonl" });
        defer a.free(sess_path);
        const sess_inode: u64 = 7771;

        var store: Store = .{};
        defer store.deinit(a);
        try store.beginTurn(a, "Edit via symlink", "leaf-1");
        try store.recordBeforeWrite(a, io, ws_link, "shared.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = a_file, .data = "A-v2\n" });
        store.commitTurn(a);
        try store.saveSidecar(a, io, sess_path, sess_inode, ws_link);

        // Repoint ws_link -> projB.
        try std.Io.Dir.cwd().deleteFile(io, ws_link);
        try std.Io.Dir.cwd().symLink(io, proj_b, ws_link, .{ .is_directory = true });

        // Same-session rewind and diff through retargeted symlink MUST refuse without touching projB.
        try std.testing.expectError(error.CheckpointWorkspaceMismatch, store.diffAlloc(a, io, ws_link, 1));
        try std.testing.expectError(error.CheckpointWorkspaceMismatch, store.rewindTo(a, io, ws_link, 1));
        const b_after_same = try std.Io.Dir.cwd().readFileAlloc(io, b_file, a, .limited(1024));
        defer a.free(b_after_same);
        try std.testing.expectEqualStrings("B-precious\n", b_after_same);

        // Reloaded session through retargeted symlink MUST reject as workspace mismatch.
        var reloaded_b: Store = .{};
        defer reloaded_b.deinit(a);
        try reloaded_b.loadSidecar(a, io, sess_path, sess_inode, ws_link, null);
        try std.testing.expectEqual(@as(usize, 0), reloaded_b.count());
        try std.testing.expectEqual(SidecarStatus.rejected_workspace_mismatch, reloaded_b.sidecar_status);

        // Reloaded session through real projA succeeds and restores A-v1.
        var reloaded_a: Store = .{};
        defer reloaded_a.deinit(a);
        try reloaded_a.loadSidecar(a, io, sess_path, sess_inode, proj_a, null);
        try std.testing.expectEqual(@as(usize, 1), reloaded_a.count());
        var rw_a = try reloaded_a.rewindTo(a, io, proj_a, 1);
        defer rw_a.deinit(a);
        const a_restored = try std.Io.Dir.cwd().readFileAlloc(io, a_file, a, .limited(1024));
        defer a.free(a_restored);
        try std.testing.expectEqualStrings("A-v1\n", a_restored);
    }

    // 2. R3-3: OOM during loadSidecar enters `.load_failed`, refuses overwrite, and ordinary rewind preflights persistence.
    {
        const work = try std.fs.path.join(a, &.{ base, "r3_3" });
        defer a.free(work);
        try std.Io.Dir.cwd().createDirPath(io, work);
        const f = try std.fs.path.join(a, &.{ work, "x.txt" });
        defer a.free(f);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "v1\n" });

        const sp = try std.fs.path.join(a, &.{ work, "s.jsonl" });
        defer a.free(sp);
        var s1: Store = .{};
        defer s1.deinit(a);
        try s1.beginTurn(a, "Edit x", "leaf-1");
        try s1.recordBeforeWrite(a, io, work, "x.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "v2\n" });
        s1.commitTurn(a);
        try s1.saveSidecar(a, io, sp, 8881, work);

        var failed_store: Store = .{};
        defer failed_store.deinit(a);
        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = 2 });
        try std.testing.expectError(error.OutOfMemory, failed_store.loadSidecar(fa.allocator(), io, sp, 8881, work, null));
        try std.testing.expectEqual(SidecarStatus.load_failed, failed_store.sidecar_status);

        // Subsequent edit cannot clobber unread sidecar, and ordinary rewind MUST refuse BEFORE mutating disk.
        try failed_store.beginTurn(a, "Edit after load_failed", "leaf-2");
        try failed_store.recordBeforeWrite(a, io, work, "x.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "v3\n" });
        failed_store.commitTurn(a);
        try std.testing.expectError(error.CheckpointSidecarLoadFailed, failed_store.saveSidecar(a, io, sp, 8881, work));
        try std.testing.expectError(error.CheckpointSidecarLoadFailed, failed_store.rewindWithOptions(a, io, 1, .{
            .workspace_root = work,
            .save_safety = false,
            .keep_history = false,
            .persist = .{ .session_path = sp, .session_inode = 8881, .workspace_root = work },
        }));
        try std.testing.expectEqual(@as(usize, 1), failed_store.count());
        const untouched = try std.Io.Dir.cwd().readFileAlloc(io, f, a, .limited(1024));
        defer a.free(untouched);
        try std.testing.expectEqualStrings("v3\n", untouched);
    }

    // 3. R3-4: Real filesystem case-variation rewind tests on case-insensitive volumes (macOS APFS & Windows NTFS).
    if (isWorkspaceCaseInsensitive(io, base)) {
        const ci_dir = try std.fs.path.join(a, &.{ base, "CaseVol" });
        defer a.free(ci_dir);
        try std.Io.Dir.cwd().createDirPath(io, ci_dir);

        const note_path = try std.fs.path.join(a, &.{ ci_dir, "Note.txt" });
        defer a.free(note_path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = note_path, .data = "v1\n" });

        // Turn 1 edits Note.txt, Turn 2 edits note.txt (different case) -> rewind to #1 must restore v1!
        var ci_store: Store = .{};
        defer ci_store.deinit(a);
        try ci_store.beginTurn(a, "Turn 1 Note.txt", "leaf-1");
        try ci_store.recordBeforeWrite(a, io, ci_dir, "Note.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = note_path, .data = "v2\n" });
        // Same-turn edit under UPPERCASE alias must keep v1.
        try ci_store.recordBeforeWrite(a, io, ci_dir, "NOTE.TXT");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = note_path, .data = "v2b\n" });
        ci_store.commitTurn(a);

        try ci_store.beginTurn(a, "Turn 2 note.txt", "leaf-2");
        // Also exercise absolute path with differently-cased workspace prefix.
        var alt_prefix = try a.dupe(u8, ci_dir);
        defer a.free(alt_prefix);
        if (std.mem.lastIndexOf(u8, alt_prefix, "CaseVol")) |pos| {
            @memcpy(alt_prefix[pos .. pos + 7], "casevol");
        }
        const alt_abs = try std.fs.path.join(a, &.{ alt_prefix, "note.txt" });
        defer a.free(alt_abs);
        try ci_store.recordBeforeWrite(a, io, ci_dir, alt_abs);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = note_path, .data = "v3\n" });
        ci_store.commitTurn(a);

        var rw_ci = try ci_store.rewindTo(a, io, ci_dir, 1);
        defer rw_ci.deinit(a);
        const restored_ci = try std.Io.Dir.cwd().readFileAlloc(io, note_path, a, .limited(1024));
        defer a.free(restored_ci);
        try std.testing.expectEqualStrings("v1\n", restored_ci);

        // Sidecar with mismatched case entries (#1 Note.txt -> v1, #2 note.txt -> v2) must deduplicate on rewind.
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = note_path, .data = "v3\n" });
        const ci_sess = try std.fs.path.join(a, &.{ ci_dir, "ci.jsonl" });
        defer a.free(ci_sess);
        const ci_sidecar = try Store.sidecarPathAlloc(a, ci_sess);
        defer a.free(ci_sidecar);
        const f1_arr = [_]PersistedFile{.{ .rel_path = "Note.txt", .existed = true, .data_b64 = "djEK" }}; // "v1\n"
        const f2_arr = [_]PersistedFile{.{ .rel_path = "note.txt", .existed = true, .data_b64 = "djIK" }}; // "v2\n"
        const cps = [_]PersistedCheckpoint{
            .{ .id = 1, .label = "cp1", .files = &f1_arr },
            .{ .id = 2, .label = "cp2", .files = &f2_arr },
        };
        const sc_json = try std.json.Stringify.valueAlloc(a, PersistedSidecar{
            .version = sidecar_version,
            .workspace_root = ci_dir,
            .session_path = ci_sess,
            .session_inode = 9191,
            .next_id = 3,
            .checkpoints = &cps,
        }, .{ .emit_null_optional_fields = false });
        defer a.free(sc_json);
        {
            var atomic = try std.Io.Dir.cwd().createFileAtomic(io, ci_sidecar, .{
                .permissions = try files.privatePermissions(),
                .replace = true,
            });
            defer atomic.deinit(io);
            try files.restrictPrivate(atomic.file);
            try atomic.file.writePositionalAll(io, sc_json, 0);
            try atomic.replace(io);
        }
        var loaded_ci: Store = .{};
        defer loaded_ci.deinit(a);
        try loaded_ci.loadSidecar(a, io, ci_sess, 9191, ci_dir, null);
        var rw_loaded = try loaded_ci.rewindTo(a, io, ci_dir, 1);
        defer rw_loaded.deinit(a);
        const after_loaded = try std.Io.Dir.cwd().readFileAlloc(io, note_path, a, .limited(1024));
        defer a.free(after_loaded);
        try std.testing.expectEqualStrings("v1\n", after_loaded);

        // Unicode case pair (Ä.txt / ä.txt) if this volume folds them.
        const upper_u = try std.fs.path.join(a, &.{ ci_dir, "Ä.txt" });
        defer a.free(upper_u);
        const lower_u = try std.fs.path.join(a, &.{ ci_dir, "ä.txt" });
        defer a.free(lower_u);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = upper_u, .data = "u1\n" });
        const st_u = try std.Io.Dir.cwd().statFile(io, upper_u, .{ .follow_symlinks = false });
        if (std.Io.Dir.cwd().statFile(io, lower_u, .{ .follow_symlinks = false })) |st_l| {
            if (st_l.inode == st_u.inode) {
                var u_store: Store = .{};
                defer u_store.deinit(a);
                try u_store.beginTurn(a, "Edit Ä.txt", "leaf-1");
                try u_store.recordBeforeWrite(a, io, ci_dir, "Ä.txt");
                try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = upper_u, .data = "u2\n" });
                u_store.commitTurn(a);
                try u_store.beginTurn(a, "Edit ä.txt", "leaf-2");
                try u_store.recordBeforeWrite(a, io, ci_dir, "ä.txt");
                try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = upper_u, .data = "u3\n" });
                u_store.commitTurn(a);
                var rw_u = try u_store.rewindTo(a, io, ci_dir, 1);
                defer rw_u.deinit(a);
                const restored_u = try std.Io.Dir.cwd().readFileAlloc(io, upper_u, a, .limited(1024));
                defer a.free(restored_u);
                try std.testing.expectEqualStrings("u1\n", restored_u);
            }
        } else |_| {}
    }

    // 4. R3-10: Exhausted sentinel round-trips cleanly and clean no-op save does NOT clear capture warning.
    {
        const exh_dir = try std.fs.path.join(a, &.{ base, "exh" });
        defer a.free(exh_dir);
        try std.Io.Dir.cwd().createDirPath(io, exh_dir);
        const ef = try std.fs.path.join(a, &.{ exh_dir, "e.txt" });
        defer a.free(ef);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ef, .data = "e1\n" });
        const esp = try std.fs.path.join(a, &.{ exh_dir, "exh.jsonl" });
        defer a.free(esp);

        var estore: Store = .{ .next_id = max_checkpoint_id };
        defer estore.deinit(a);
        try estore.beginTurn(a, "Last valid ID", "leaf-1");
        try estore.recordBeforeWrite(a, io, exh_dir, "e.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ef, .data = "e2\n" });
        estore.commitTurn(a);
        try std.testing.expectEqual(exhausted_next_id, estore.next_id);
        try estore.saveSidecar(a, io, esp, 9555, exh_dir);

        // Reload MUST accept exhausted_next_id cleanly.
        var ereload: Store = .{};
        defer ereload.deinit(a);
        try ereload.loadSidecar(a, io, esp, 9555, exh_dir, null);
        try std.testing.expectEqual(@as(usize, 1), ereload.count());
        try std.testing.expectEqual(exhausted_next_id, ereload.next_id);

        // Next beginTurn fails with CheckpointIdExhausted; clean no-op saveSidecar must NOT clear last_capture_error.
        try std.testing.expectError(error.CheckpointIdExhausted, ereload.beginTurn(a, "Past max", "leaf-2"));
        try std.testing.expectEqual(@as(?anyerror, error.CheckpointIdExhausted), ereload.last_capture_error);
        try ereload.saveSidecar(a, io, esp, 9555, exh_dir);
        try std.testing.expectEqual(@as(?anyerror, error.CheckpointIdExhausted), ereload.last_capture_error);
        const warn_txt = try ereload.formatListAlloc(a);
        defer a.free(warn_txt);
        try std.testing.expect(std.mem.indexOf(u8, warn_txt, "CheckpointIdExhausted") != null);
    }

    // 5. R4-1: Relative path resolution matches tool execution against original workspace_root BEFORE canonicalizing.
    if (comptime !is_windows) {
        const deep_proj = try std.fs.path.join(a, &.{ base, "deep", "project" });
        defer a.free(deep_proj);
        const deep_sub = try std.fs.path.join(a, &.{ deep_proj, "sub" });
        defer a.free(deep_sub);
        try std.Io.Dir.cwd().createDirPath(io, deep_sub);

        const root_x = try std.fs.path.join(a, &.{ deep_proj, "x.txt" });
        defer a.free(root_x);
        const sub_x = try std.fs.path.join(a, &.{ deep_sub, "x.txt" });
        defer a.free(sub_x);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = root_x, .data = "ROOT-UNRELATED\n" });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = sub_x, .data = "SUB-V1\n" });

        const ws_sym = try std.fs.path.join(a, &.{ base, "ws_r4" });
        defer a.free(ws_sym);
        const proj_sym = try std.fs.path.join(a, &.{ base, "project" });
        defer a.free(proj_sym);
        try std.Io.Dir.cwd().symLink(io, deep_proj, ws_sym, .{ .is_directory = true });
        try std.Io.Dir.cwd().symLink(io, deep_sub, proj_sym, .{ .is_directory = true });

        var r4_store: Store = .{};
        defer r4_store.deinit(a);
        try r4_store.beginTurn(a, "Edit ../project/x.txt", "leaf-1");
        try r4_store.stageBeforeWrite(a, io, ws_sym, "../project/x.txt");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = sub_x, .data = "SUB-V2\n" });
        r4_store.confirmWrite(a, io, ws_sym, "../project/x.txt");
        r4_store.commitTurn(a);

        try std.testing.expectEqual(@as(usize, 1), r4_store.count());
        try std.testing.expectEqualStrings("sub/x.txt", r4_store.checkpoints.items[0].files.items[0].rel_path);

        var rw = try r4_store.rewindTo(a, io, ws_sym, 1);
        defer rw.deinit(a);
        const sub_after = try std.Io.Dir.cwd().readFileAlloc(io, sub_x, a, .limited(1024));
        defer a.free(sub_after);
        try std.testing.expectEqualStrings("SUB-V1\n", sub_after);
        const root_after = try std.Io.Dir.cwd().readFileAlloc(io, root_x, a, .limited(1024));
        defer a.free(root_after);
        try std.testing.expectEqualStrings("ROOT-UNRELATED\n", root_after);
    }

    // 6. R4-9: Zero-alloc confirmWrite fast path succeeds under FailingAllocator(fail_index=0),
    // and commitTurnMeta records last_capture_error on checkpoints.append OOM.
    {
        const r9_dir = try std.fs.path.join(a, &.{ base, "r4_9" });
        defer a.free(r9_dir);
        try std.Io.Dir.cwd().createDirPath(io, r9_dir);
        const rf = try std.fs.path.join(a, &.{ r9_dir, "keep.txt" });
        defer a.free(rf);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = rf, .data = "k1\n" });

        var s9: Store = .{};
        defer s9.deinit(a);
        try s9.beginTurn(a, "Edit keep", "leaf-1");
        try s9.stageBeforeWrite(a, io, r9_dir, "keep.txt");
        var zero_fa = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        s9.confirmWrite(zero_fa.allocator(), io, r9_dir, "keep.txt");
        try std.testing.expect(s9.pending.?.files.items[0].confirmed);

        // Trigger OOM during checkpoints.append inside commitTurnMeta -> must set last_capture_error!
        s9.commitTurnMeta(zero_fa.allocator(), null, 100);
        try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), s9.last_capture_error);
        try std.testing.expectEqual(@as(usize, 0), s9.count());
    }
}
