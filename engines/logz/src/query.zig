const std = @import("std");
const Allocator = std.mem.Allocator;

const labels_mod = @import("labels.zig");
const chunk_mod = @import("chunk.zig");
const logsql_mod = @import("logsql.zig");
const store_mod = @import("store.zig");

pub const LabelMatcher = labels_mod.LabelMatcher;
pub const MatchOp = labels_mod.MatchOp;
pub const Store = store_mod.Store;

pub const Dialect = enum {
    auto,
    logql,
    logsql,
};

pub const LineFilterOp = enum {
    contains,
    not_contains,
};

pub const LineFilter = struct {
    op: LineFilterOp,
    needle: []const u8,
};

pub const StatsSpec = struct {
    group_by: ?[]const u8 = null,
    top_n: ?usize = null,
};

pub const StatsBucket = struct {
    key: []u8,
    count: u64,
};

pub const Query = struct {
    label_matchers: []LabelMatcher,
    line_filters: []LineFilter,
    stats: ?StatsSpec = null,
    limit_override: ?usize = null,

    pub fn deinit(self: *Query, allocator: Allocator) void {
        allocator.free(self.label_matchers);
        allocator.free(self.line_filters);
    }
};

pub const QueryOptions = struct {
    start_ts: i64 = std.math.minInt(i64),
    end_ts: i64 = std.math.maxInt(i64),
    limit: usize = 100,
};

pub const QueryMatch = struct {
    ts: i64,
    stream: []const u8,
    line: []u8,
};

pub const QueryStats = struct {
    streams_matched: usize = 0,
    chunks_total: usize = 0,
    chunks_pruned_by_label: usize = 0,
    chunks_pruned_by_time: usize = 0,
    chunks_scanned: usize = 0,
    bytes_read: u64 = 0,
    entries_scanned: u64 = 0,
    entries_matched: u64 = 0,
};

pub const QueryResult = struct {
    matches: []QueryMatch,
    buckets: []StatsBucket = &.{},
    stats: QueryStats,

    pub fn deinit(self: *QueryResult, allocator: Allocator) void {
        for (self.matches) |m| allocator.free(m.line);
        allocator.free(self.matches);
        for (self.buckets) |b| allocator.free(b.key);
        if (self.buckets.len > 0) allocator.free(self.buckets);
    }
};

pub fn parseWithDialect(allocator: Allocator, input: []const u8, dialect: Dialect) !Query {
    const trimmed = std.mem.trim(u8, input, " \t\r\n");
    const effective: Dialect = switch (dialect) {
        .auto => if (trimmed.len > 0 and trimmed[0] == '{') .logql else .logsql,
        else => dialect,
    };
    return switch (effective) {
        .logql => parse(allocator, trimmed),
        .logsql => logsql_mod.parse(allocator, trimmed),
        .auto => unreachable,
    };
}

pub fn parse(allocator: Allocator, input: []const u8) !Query {
    var pos: usize = 0;
    skipWs(input, &pos);

    if (pos >= input.len or input[pos] != '{') return error.ExpectedOpenBrace;
    pos += 1;

    var matchers: std.ArrayList(LabelMatcher) = .empty;
    errdefer matchers.deinit(allocator);

    skipWs(input, &pos);
    while (pos < input.len and input[pos] != '}') {
        const key = parseIdent(input, &pos) orelse return error.InvalidLabelKey;
        skipWs(input, &pos);

        var op: MatchOp = undefined;
        if (pos + 1 < input.len and input[pos] == '!' and input[pos + 1] == '=') {
            op = .neq;
            pos += 2;
        } else if (pos < input.len and input[pos] == '=') {
            op = .eq;
            pos += 1;
        } else {
            return error.ExpectedOperator;
        }

        skipWs(input, &pos);
        const val = parseQuoted(input, &pos) orelse return error.ExpectedQuotedString;
        try matchers.append(allocator, .{ .key = key, .value = val, .op = op });

        skipWs(input, &pos);
        if (pos < input.len and input[pos] == ',') {
            pos += 1;
            skipWs(input, &pos);
        } else if (pos < input.len and input[pos] != '}') {
            return error.ExpectedCommaOrCloseBrace;
        }
    }

    if (pos >= input.len or input[pos] != '}') return error.ExpectedCloseBrace;
    pos += 1;

    var filters: std.ArrayList(LineFilter) = .empty;
    errdefer filters.deinit(allocator);

    while (true) {
        skipWs(input, &pos);
        if (pos >= input.len) break;

        if (pos + 1 >= input.len) return error.InvalidLineFilter;
        var fop: LineFilterOp = undefined;
        if (input[pos] == '|' and input[pos + 1] == '=') {
            fop = .contains;
            pos += 2;
        } else if (input[pos] == '!' and input[pos + 1] == '=') {
            fop = .not_contains;
            pos += 2;
        } else {
            return error.InvalidLineFilter;
        }

        skipWs(input, &pos);
        const needle = parseQuoted(input, &pos) orelse return error.ExpectedQuotedString;
        try filters.append(allocator, .{ .op = fop, .needle = needle });
    }

    return .{
        .label_matchers = try matchers.toOwnedSlice(allocator),
        .line_filters = try filters.toOwnedSlice(allocator),
    };
}

pub fn execute(allocator: Allocator, store: *const Store, query: Query, opts: QueryOptions) !QueryResult {
    var stats: QueryStats = .{
        .chunks_total = store.chunks.items.len,
    };

    const matched_streams = try store.label_index.matchStreams(allocator, query.label_matchers);
    defer allocator.free(matched_streams);
    stats.streams_matched = matched_streams.len;

    var matches: std.ArrayList(QueryMatch) = .empty;
    errdefer {
        for (matches.items) |m| allocator.free(m.line);
        matches.deinit(allocator);
    }

    if (matched_streams.len == 0) {
        return .{
            .matches = try matches.toOwnedSlice(allocator),
            .stats = stats,
        };
    }

    var stream_set: std.AutoHashMapUnmanaged(labels_mod.StreamId, void) = .empty;
    defer stream_set.deinit(allocator);
    for (matched_streams) |sid| {
        try stream_set.put(allocator, sid, {});
    }

    var preds_buf: [16]chunk_mod.FilterPred = undefined;
    const preds = if (query.line_filters.len <= preds_buf.len) blk: {
        for (query.line_filters, 0..) |f, i| {
            preds_buf[i] = .{
                .op = switch (f.op) {
                    .contains => .contains,
                    .not_contains => .not_contains,
                },
                .needle = f.needle,
            };
        }
        break :blk preds_buf[0..query.line_filters.len];
    } else return error.TooManyFilters;

    var bucket_counts: std.StringHashMapUnmanaged(u64) = .empty;
    defer bucket_counts.deinit(allocator);

    var candidates: std.ArrayList(store_mod.ChunkMeta) = .empty;
    defer candidates.deinit(allocator);

    for (store.chunks.items) |meta| {
        if (!stream_set.contains(meta.stream_id)) {
            stats.chunks_pruned_by_label += 1;
            continue;
        }
        if (meta.max_ts < opts.start_ts or meta.min_ts > opts.end_ts) {
            stats.chunks_pruned_by_time += 1;
            continue;
        }
        stats.chunks_scanned += 1;
        stats.bytes_read += meta.file_len;
        try candidates.append(allocator, meta);
    }

    const cpu_count = std.Thread.getCpuCount() catch 1;
    const worker_count: usize = if (candidates.items.len >= 8 and cpu_count > 1)
        @min(@as(usize, 8), @min(cpu_count, candidates.items.len / 4))
    else
        1;

    if (worker_count <= 1) {
        try scanChunkSlice(
            allocator,
            store,
            candidates.items,
            opts.start_ts,
            opts.end_ts,
            preds,
            query.stats,
            &matches,
            &bucket_counts,
            &stats.entries_scanned,
            &stats.entries_matched,
        );
    } else {
        const WorkerCtx = struct {
            allocator: Allocator,
            store: *const Store,
            slice: []const store_mod.ChunkMeta,
            start_ts: i64,
            end_ts: i64,
            preds: []const chunk_mod.FilterPred,
            stats_spec: ?StatsSpec,
            matches: std.ArrayList(QueryMatch) = .empty,
            buckets: std.StringHashMapUnmanaged(u64) = .empty,
            scanned: u64 = 0,
            matched: u64 = 0,
            err: ?anyerror = null,

            fn run(ctx: *@This()) void {
                scanChunkSlice(
                    ctx.allocator,
                    ctx.store,
                    ctx.slice,
                    ctx.start_ts,
                    ctx.end_ts,
                    ctx.preds,
                    ctx.stats_spec,
                    &ctx.matches,
                    &ctx.buckets,
                    &ctx.scanned,
                    &ctx.matched,
                ) catch |e| {
                    ctx.err = e;
                };
            }
        };

        var ctxs: [8]WorkerCtx = undefined;
        var threads: [8]std.Thread = undefined;
        var spawned: usize = 0;
        const per = (candidates.items.len + worker_count - 1) / worker_count;

        for (0..worker_count) |w| {
            const s = w * per;
            if (s >= candidates.items.len) break;
            const e = @min(s + per, candidates.items.len);
            ctxs[w] = .{
                .allocator = allocator,
                .store = store,
                .slice = candidates.items[s..e],
                .start_ts = opts.start_ts,
                .end_ts = opts.end_ts,
                .preds = preds,
                .stats_spec = query.stats,
            };
            threads[w] = try std.Thread.spawn(.{}, WorkerCtx.run, .{&ctxs[w]});
            spawned += 1;
        }

        for (0..spawned) |w| threads[w].join();

        defer {
            for (0..spawned) |w| {
                ctxs[w].matches.deinit(allocator);
                ctxs[w].buckets.deinit(allocator);
            }
        }

        for (0..spawned) |w| {
            if (ctxs[w].err) |e| {
                for (w..spawned) |rem| {
                    for (ctxs[rem].matches.items) |m| allocator.free(m.line);
                }
                return e;
            }
            stats.entries_scanned += ctxs[w].scanned;
            stats.entries_matched += ctxs[w].matched;
            try matches.appendSlice(allocator, ctxs[w].matches.items);
            ctxs[w].matches.clearRetainingCapacity();

            var bit = ctxs[w].buckets.iterator();
            while (bit.next()) |be| {
                const gop = try bucket_counts.getOrPut(allocator, be.key_ptr.*);
                if (!gop.found_existing) {
                    gop.value_ptr.* = be.value_ptr.*;
                } else {
                    gop.value_ptr.* += be.value_ptr.*;
                }
            }
        }
    }

    for (matched_streams) |sid| {
        if (store.active_chunks.get(sid)) |mc| {
            if (mc.len() == 0) continue;
            if (mc.max_ts < opts.start_ts or mc.min_ts > opts.end_ts) continue;
            const stream_name = store.streams.items[sid].canonical;
            var active_matched: u64 = 0;
            for (mc.entries.items) |entry| {
                stats.entries_scanned += 1;
                if (entry.ts < opts.start_ts or entry.ts > opts.end_ts) continue;
                if (!matchesLineFilters(entry.line, query.line_filters)) continue;
                stats.entries_matched += 1;
                active_matched += 1;
                if (query.stats == null) {
                    try matches.append(allocator, .{
                        .ts = entry.ts,
                        .stream = stream_name,
                        .line = try allocator.dupe(u8, entry.line),
                    });
                }
            }
            if (query.stats) |spec| {
                if (active_matched > 0) {
                    const bucket_key: []const u8 = if (spec.group_by) |gb|
                        store.streams.items[sid].get(gb) orelse "<none>"
                    else
                        "total";
                    const gop = try bucket_counts.getOrPut(allocator, bucket_key);
                    if (!gop.found_existing) {
                        gop.value_ptr.* = active_matched;
                    } else {
                        gop.value_ptr.* += active_matched;
                    }
                }
            }
        }
    }

    var buckets: []StatsBucket = &.{};
    if (query.stats) |spec| {
        var b_list: std.ArrayList(StatsBucket) = .empty;
        errdefer {
            for (b_list.items) |b| allocator.free(b.key);
            b_list.deinit(allocator);
        }
        var bit = bucket_counts.iterator();
        while (bit.next()) |e| {
            if (e.value_ptr.* == 0) continue;
            try b_list.append(allocator, .{
                .key = try allocator.dupe(u8, e.key_ptr.*),
                .count = e.value_ptr.*,
            });
        }
        std.mem.sort(StatsBucket, b_list.items, {}, struct {
            fn lessThan(_: void, a: StatsBucket, b: StatsBucket) bool {
                return a.count > b.count;
            }
        }.lessThan);
        if (spec.top_n) |n| {
            if (b_list.items.len > n) {
                for (b_list.items[n..]) |b| allocator.free(b.key);
                b_list.items.len = n;
            }
        }
        buckets = try b_list.toOwnedSlice(allocator);
    }

    std.mem.sort(QueryMatch, matches.items, {}, struct {
        fn lessThan(_: void, a: QueryMatch, b: QueryMatch) bool {
            return a.ts < b.ts;
        }
    }.lessThan);

    const eff_limit = query.limit_override orelse opts.limit;
    if (matches.items.len > eff_limit) {
        for (matches.items[eff_limit..]) |m| allocator.free(m.line);
        matches.items.len = eff_limit;
    }

    return .{
        .matches = try matches.toOwnedSlice(allocator),
        .buckets = buckets,
        .stats = stats,
    };
}

fn scanChunkSlice(
    allocator: Allocator,
    store: *const Store,
    slice: []const store_mod.ChunkMeta,
    start_ts: i64,
    end_ts: i64,
    preds: []const chunk_mod.FilterPred,
    stats_spec: ?StatsSpec,
    out_matches: *std.ArrayList(QueryMatch),
    out_buckets: *std.StringHashMapUnmanaged(u64),
    out_scanned: *u64,
    out_matched: *u64,
) !void {
    var chunk_hits: std.ArrayList(chunk_mod.LogEntry) = .empty;
    defer chunk_hits.deinit(allocator);

    for (slice) |meta| {
        const raw = try store.readChunkBytes(allocator, meta);
        defer allocator.free(raw);

        chunk_hits.clearRetainingCapacity();
        const scan = try chunk_mod.scanMatchingEntries(
            allocator,
            raw,
            start_ts,
            end_ts,
            preds,
            &chunk_hits,
        );
        out_scanned.* += scan.entries_scanned;
        out_matched.* += scan.entries_matched;

        if (stats_spec) |spec| {
            const bucket_key: []const u8 = if (spec.group_by) |gb|
                store.streams.items[meta.stream_id].get(gb) orelse "<none>"
            else
                "total";
            const gop = try out_buckets.getOrPut(allocator, bucket_key);
            if (!gop.found_existing) {
                gop.value_ptr.* = scan.entries_matched;
            } else {
                gop.value_ptr.* += scan.entries_matched;
            }
            for (chunk_hits.items) |hit| allocator.free(hit.line);
        } else {
            const stream_name = store.streams.items[meta.stream_id].canonical;
            for (chunk_hits.items) |hit| {
                try out_matches.append(allocator, .{
                    .ts = hit.ts,
                    .stream = stream_name,
                    .line = hit.line,
                });
            }
        }
    }
}

fn matchesLineFilters(line: []const u8, filters: []const LineFilter) bool {
    for (filters) |f| {
        const found = std.mem.indexOf(u8, line, f.needle) != null;
        switch (f.op) {
            .contains => if (!found) return false,
            .not_contains => if (found) return false,
        }
    }
    return true;
}

fn skipWs(s: []const u8, pos: *usize) void {
    while (pos.* < s.len and (s[pos.*] == ' ' or s[pos.*] == '\t' or s[pos.*] == '\n' or s[pos.*] == '\r')) {
        pos.* += 1;
    }
}

fn parseIdent(s: []const u8, pos: *usize) ?[]const u8 {
    const start = pos.*;
    while (pos.* < s.len) {
        const c = s[pos.*];
        if ((c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c == '-' or c == '.') {
            pos.* += 1;
        } else break;
    }
    if (pos.* == start) return null;
    return s[start..pos.*];
}

fn parseQuoted(s: []const u8, pos: *usize) ?[]const u8 {
    if (pos.* >= s.len or s[pos.*] != '"') return null;
    pos.* += 1;
    const start = pos.*;
    while (pos.* < s.len and s[pos.*] != '"') {
        pos.* += 1;
    }
    if (pos.* >= s.len) return null;
    const result = s[start..pos.*];
    pos.* += 1;
    return result;
}

test "LogQL-lite parse and execute with pruning" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_query_exec";
    std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_entries = 2 });
    defer store.deinit();

    const api = [_]labels_mod.Label{ .{ .key = "app", .value = "api" }, .{ .key = "env", .value = "prod" } };
    const auth = [_]labels_mod.Label{ .{ .key = "app", .value = "auth" }, .{ .key = "env", .value = "prod" } };

    try store.ingest(&api, 100, "GET /health status=200");
    try store.ingest(&api, 110, "GET /orders/1 status=500 timeout");
    try store.ingest(&api, 500, "GET /orders/2 status=500 timeout");
    try store.ingest(&api, 510, "GET /orders/3 status=200 ok");
    try store.ingest(&auth, 100, "POST /login status=500 timeout");
    try store.flush();

    var q = try parse(alloc, "{app=\"api\", env=\"prod\"} |= \"timeout\" != \"health\"");
    defer q.deinit(alloc);

    var res = try execute(alloc, &store, q, .{ .start_ts = 200, .end_ts = 600 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 1), res.stats.chunks_pruned_by_label);
    try std.testing.expectEqual(@as(usize, 1), res.stats.chunks_pruned_by_time);
    try std.testing.expectEqual(@as(usize, 1), res.stats.chunks_scanned);
    try std.testing.expectEqual(@as(usize, 1), res.matches.len);
    try std.testing.expectEqualStrings("GET /orders/2 status=500 timeout", res.matches[0].line);
}
