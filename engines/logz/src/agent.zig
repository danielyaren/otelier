const std = @import("std");
const Allocator = std.mem.Allocator;

const chunk_mod = @import("chunk.zig");
const labels_mod = @import("labels.zig");
const query_mod = @import("query.zig");
const store_mod = @import("store.zig");

const Store = store_mod.Store;

pub const TemplateDigest = struct {
    template: []u8,
    count: u64,
    exemplar: []u8,
    exemplar_ts: i64,
    exemplar_stream: []const u8,
};

pub const SummaryResult = struct {
    total_entries: u64 = 0,
    error_entries: u64 = 0,
    warn_entries: u64 = 0,
    streams_matched: usize = 0,
    min_ts: i64 = 0,
    max_ts: i64 = 0,
    templates: []TemplateDigest,

    pub fn deinit(self: *SummaryResult, allocator: Allocator) void {
        for (self.templates) |t| {
            allocator.free(t.template);
            allocator.free(t.exemplar);
        }
        allocator.free(self.templates);
    }
};

pub const DiffKind = enum {
    new_pattern,
    gone_pattern,
    spike,
    drop,
    steady,
};

pub const DiffEntry = struct {
    kind: DiffKind,
    template: []u8,
    base_count: u64,
    target_count: u64,
    ratio: f64,
    exemplar: []u8,
};

pub const DiffResult = struct {
    base_total: u64 = 0,
    target_total: u64 = 0,
    changes: []DiffEntry,

    pub fn deinit(self: *DiffResult, allocator: Allocator) void {
        for (self.changes) |c| {
            allocator.free(c.template);
            allocator.free(c.exemplar);
        }
        allocator.free(self.changes);
    }
};

const Acc = struct {
    count: u64,
    exemplar: []u8,
    exemplar_ts: i64,
    exemplar_stream: []const u8,
};

pub fn summarize(
    allocator: Allocator,
    store: *const Store,
    selector: []const u8,
    start_ts: i64,
    end_ts: i64,
) !SummaryResult {
    var q = try query_mod.parseWithDialect(allocator, selector, .auto);
    defer q.deinit(allocator);

    const matched_streams = try store.label_index.matchStreams(allocator, q.label_matchers);
    defer allocator.free(matched_streams);

    var stream_set: std.AutoHashMapUnmanaged(labels_mod.StreamId, void) = .empty;
    defer stream_set.deinit(allocator);
    for (matched_streams) |sid| try stream_set.put(allocator, sid, {});

    var map: std.StringHashMapUnmanaged(Acc) = .empty;
    defer {
        var it = map.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            allocator.free(e.value_ptr.exemplar);
        }
        map.deinit(allocator);
    }

    var total: u64 = 0;
    var errors: u64 = 0;
    var warns: u64 = 0;
    var min_ts: i64 = std.math.maxInt(i64);
    var max_ts: i64 = std.math.minInt(i64);

    for (store.chunks.items) |meta| {
        if (!stream_set.contains(meta.stream_id)) continue;
        if (meta.max_ts < start_ts or meta.min_ts > end_ts) continue;

        const raw = try store.readChunkBytes(allocator, meta);
        defer allocator.free(raw);

        const stream_name = store.streams.items[meta.stream_id].canonical;
        try accumulateChunk(
            allocator,
            raw,
            stream_name,
            start_ts,
            end_ts,
            &map,
            &total,
            &errors,
            &warns,
            &min_ts,
            &max_ts,
        );
    }

    var list: std.ArrayList(TemplateDigest) = .empty;
    errdefer {
        for (list.items) |t| {
            allocator.free(t.template);
            allocator.free(t.exemplar);
        }
        list.deinit(allocator);
    }

    var it = map.iterator();
    while (it.next()) |e| {
        try list.append(allocator, .{
            .template = try allocator.dupe(u8, e.key_ptr.*),
            .count = e.value_ptr.count,
            .exemplar = try allocator.dupe(u8, e.value_ptr.exemplar),
            .exemplar_ts = e.value_ptr.exemplar_ts,
            .exemplar_stream = e.value_ptr.exemplar_stream,
        });
    }

    std.mem.sort(TemplateDigest, list.items, {}, struct {
        fn lessThan(_: void, a: TemplateDigest, b: TemplateDigest) bool {
            return a.count > b.count;
        }
    }.lessThan);

    return .{
        .total_entries = total,
        .error_entries = errors,
        .warn_entries = warns,
        .streams_matched = matched_streams.len,
        .min_ts = if (total > 0) min_ts else 0,
        .max_ts = if (total > 0) max_ts else 0,
        .templates = try list.toOwnedSlice(allocator),
    };
}

pub fn diff(
    allocator: Allocator,
    store: *const Store,
    selector: []const u8,
    base_start: i64,
    base_end: i64,
    target_start: i64,
    target_end: i64,
) !DiffResult {
    var base = try summarize(allocator, store, selector, base_start, base_end);
    defer base.deinit(allocator);

    var target = try summarize(allocator, store, selector, target_start, target_end);
    defer target.deinit(allocator);

    var base_map: std.StringHashMapUnmanaged(TemplateDigest) = .empty;
    defer base_map.deinit(allocator);
    for (base.templates) |t| try base_map.put(allocator, t.template, t);

    var target_map: std.StringHashMapUnmanaged(TemplateDigest) = .empty;
    defer target_map.deinit(allocator);
    for (target.templates) |t| try target_map.put(allocator, t.template, t);

    var changes: std.ArrayList(DiffEntry) = .empty;
    errdefer {
        for (changes.items) |c| {
            allocator.free(c.template);
            allocator.free(c.exemplar);
        }
        changes.deinit(allocator);
    }

    for (target.templates) |t| {
        if (base_map.get(t.template)) |b| {
            const ratio = @as(f64, @floatFromInt(t.count)) / @as(f64, @floatFromInt(b.count));
            const kind: DiffKind = if (ratio >= 1.5)
                .spike
            else if (ratio <= 0.67)
                .drop
            else
                .steady;
            try changes.append(allocator, .{
                .kind = kind,
                .template = try allocator.dupe(u8, t.template),
                .base_count = b.count,
                .target_count = t.count,
                .ratio = ratio,
                .exemplar = try allocator.dupe(u8, t.exemplar),
            });
        } else {
            try changes.append(allocator, .{
                .kind = .new_pattern,
                .template = try allocator.dupe(u8, t.template),
                .base_count = 0,
                .target_count = t.count,
                .ratio = std.math.inf(f64),
                .exemplar = try allocator.dupe(u8, t.exemplar),
            });
        }
    }

    for (base.templates) |b| {
        if (!target_map.contains(b.template)) {
            try changes.append(allocator, .{
                .kind = .gone_pattern,
                .template = try allocator.dupe(u8, b.template),
                .base_count = b.count,
                .target_count = 0,
                .ratio = 0.0,
                .exemplar = try allocator.dupe(u8, b.exemplar),
            });
        }
    }

    std.mem.sort(DiffEntry, changes.items, {}, struct {
        fn rank(k: DiffKind) u8 {
            return switch (k) {
                .new_pattern => 0,
                .spike => 1,
                .gone_pattern => 2,
                .drop => 3,
                .steady => 4,
            };
        }
        fn lessThan(_: void, a: DiffEntry, b: DiffEntry) bool {
            const ra = rank(a.kind);
            const rb = rank(b.kind);
            if (ra != rb) return ra < rb;
            return a.target_count > b.target_count;
        }
    }.lessThan);

    return .{
        .base_total = base.total_entries,
        .target_total = target.total_entries,
        .changes = try changes.toOwnedSlice(allocator),
    };
}

pub fn context(
    allocator: Allocator,
    store: *const Store,
    selector: []const u8,
    ts: i64,
    window_sec: i64,
    limit: usize,
) !query_mod.QueryResult {
    var q = try query_mod.parseWithDialect(allocator, selector, .auto);
    defer q.deinit(allocator);
    return query_mod.execute(allocator, store, q, .{
        .start_ts = ts - window_sec,
        .end_ts = ts + window_sec,
        .limit = limit,
    });
}

fn accumulateChunk(
    allocator: Allocator,
    bytes: []const u8,
    stream_name: []const u8,
    start_ts: i64,
    end_ts: i64,
    map: *std.StringHashMapUnmanaged(Acc),
    total: *u64,
    errors: *u64,
    warns: *u64,
    min_ts: *i64,
    max_ts: *i64,
) !void {
    const hdr = try chunk_mod.readHeader(bytes);
    const body_offset = chunk_mod.HEADER_SIZE + hdr.template_table_len;
    if (body_offset > bytes.len) return error.CorruptChunk;
    var pos: usize = chunk_mod.HEADER_SIZE;

    var sa_arena: std.heap.ArenaAllocator = .init(allocator);
    defer sa_arena.deinit();
    const sa = sa_arena.allocator();

    const Tok = union(enum) { wildcard, literal: []const u8 };
    const Tmpl = struct {
        text: []u8,
        tokens: []Tok,
        wildcard_count: usize,
        slot_offset: usize,
        is_error: bool,
        is_warn: bool,
    };

    const tmpls = try sa.alloc(Tmpl, hdr.template_count);
    var total_slots: usize = 0;
    for (0..hdr.template_count) |t_idx| {
        _ = try readIntLE(u32, bytes, &pos);
        const token_count = try readIntLE(u16, bytes, &pos);
        const toks = try sa.alloc(Tok, token_count);
        var wc: usize = 0;
        var text: std.ArrayList(u8) = .empty;

        for (0..token_count) |k| {
            if (k > 0) try text.append(sa, ' ');
            const tag = try readByte(bytes, &pos);
            if (tag == 0) {
                toks[k] = .wildcard;
                wc += 1;
                try text.appendSlice(sa, "<*>");
            } else if (tag == 1) {
                const slen = try chunk_mod.readVarint(bytes, &pos);
                const lit = try readSlice(bytes, &pos, @intCast(slen));
                toks[k] = .{ .literal = lit };
                try text.appendSlice(sa, lit);
            } else return error.CorruptChunk;
        }
        const tstr = text.items;
        tmpls[t_idx] = .{
            .text = tstr,
            .tokens = toks,
            .wildcard_count = wc,
            .slot_offset = total_slots,
            .is_error = std.mem.indexOf(u8, tstr, "ERROR") != null,
            .is_warn = std.mem.indexOf(u8, tstr, "WARN") != null,
        };
        total_slots += wc;
    }

    const body = try chunk_mod.deflateDecompressAlloc(sa, bytes[body_offset..]);
    var bpos: usize = 0;

    const timestamps = try sa.alloc(i64, hdr.entry_count);
    var cur_ts = hdr.min_ts;
    for (0..hdr.entry_count) |i| {
        const delta = try chunk_mod.readVarint(body, &bpos);
        cur_ts += @intCast(delta);
        timestamps[i] = cur_ts;
    }

    const tids = try sa.alloc(u32, hdr.entry_count);
    for (0..hdr.entry_count) |i| {
        const tid = try chunk_mod.readVarint(body, &bpos);
        if (tid >= hdr.template_count) return error.CorruptChunk;
        tids[i] = @intCast(tid);
    }

    const ColCursor = struct { data: []const u8, pos: usize = 0 };
    const cols = try sa.alloc(ColCursor, total_slots);
    for (0..total_slots) |s| {
        const clen = try chunk_mod.readVarint(body, &bpos);
        cols[s] = .{ .data = try readSlice(body, &bpos, @intCast(clen)) };
    }

    var line_buf: std.ArrayList(u8) = .empty;
    for (0..hdr.entry_count) |i| {
        const ts = timestamps[i];
        const tmpl = tmpls[tids[i]];

        if (ts < start_ts or ts > end_ts) {
            for (0..tmpl.wildcard_count) |s_idx| {
                const col = &cols[tmpl.slot_offset + s_idx];
                const plen = try chunk_mod.readVarint(col.data, &col.pos);
                _ = try readSlice(col.data, &col.pos, @intCast(plen));
            }
            continue;
        }

        total.* += 1;
        if (tmpl.is_error) errors.* += 1;
        if (tmpl.is_warn) warns.* += 1;
        if (ts < min_ts.*) min_ts.* = ts;
        if (ts > max_ts.*) max_ts.* = ts;

        const gop = try map.getOrPut(allocator, tmpl.text);
        if (gop.found_existing) {
            gop.value_ptr.count += 1;
            for (0..tmpl.wildcard_count) |s_idx| {
                const col = &cols[tmpl.slot_offset + s_idx];
                const plen = try chunk_mod.readVarint(col.data, &col.pos);
                _ = try readSlice(col.data, &col.pos, @intCast(plen));
            }
        } else {
            line_buf.clearRetainingCapacity();
            var s_idx: usize = 0;
            for (tmpl.tokens, 0..) |tok, k| {
                if (k > 0) try line_buf.append(sa, ' ');
                switch (tok) {
                    .literal => |lit| try line_buf.appendSlice(sa, lit),
                    .wildcard => {
                        const col = &cols[tmpl.slot_offset + s_idx];
                        s_idx += 1;
                        const plen = try chunk_mod.readVarint(col.data, &col.pos);
                        const p = try readSlice(col.data, &col.pos, @intCast(plen));
                        try line_buf.appendSlice(sa, p);
                    },
                }
            }
            gop.key_ptr.* = try allocator.dupe(u8, tmpl.text);
            gop.value_ptr.* = .{
                .count = 1,
                .exemplar = try allocator.dupe(u8, line_buf.items),
                .exemplar_ts = ts,
                .exemplar_stream = stream_name,
            };
        }
    }
}

fn readIntLE(comptime T: type, bytes: []const u8, pos: *usize) !T {
    const n = @sizeOf(T);
    if (pos.* + n > bytes.len) return error.CorruptChunk;
    const val = std.mem.readInt(T, bytes[pos.*..][0..n], .little);
    pos.* += n;
    return val;
}

fn readByte(bytes: []const u8, pos: *usize) !u8 {
    if (pos.* >= bytes.len) return error.CorruptChunk;
    const b = bytes[pos.*];
    pos.* += 1;
    return b;
}

fn readSlice(bytes: []const u8, pos: *usize, len: usize) ![]const u8 {
    if (pos.* + len > bytes.len) return error.CorruptChunk;
    const s = bytes[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

test "agent summarize and diff detect NEW and GONE patterns" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_agent_diff";
    std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_entries = 16 });
    defer store.deinit();

    const api = [_]labels_mod.Label{ .{ .key = "app", .value = "api" }, .{ .key = "env", .value = "prod" } };

    try store.ingest(&api, 110, "INFO GET /users/1 status=200");
    try store.ingest(&api, 120, "INFO GET /users/2 status=200");
    try store.ingest(&api, 130, "INFO heartbeat ok");

    try store.ingest(&api, 210, "INFO GET /users/3 status=200");
    try store.ingest(&api, 220, "INFO GET /users/4 status=200");
    try store.ingest(&api, 230, "ERROR db panic conn_id=99");
    try store.ingest(&api, 240, "ERROR db panic conn_id=100");
    try store.flush();

    var d = try diff(alloc, &store, "app:api", 100, 200, 201, 300);
    defer d.deinit(alloc);

    try std.testing.expectEqual(@as(u64, 3), d.base_total);
    try std.testing.expectEqual(@as(u64, 4), d.target_total);
    try std.testing.expectEqual(DiffKind.new_pattern, d.changes[0].kind);
    try std.testing.expectEqual(@as(u64, 2), d.changes[0].target_count);

    var saw_gone = false;
    for (d.changes) |c| {
        if (c.kind == .gone_pattern) saw_gone = true;
    }
    try std.testing.expect(saw_gone);
}
