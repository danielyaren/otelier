const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const common = @import("common");
const cjson = common.json;
const chttp = common.http;
const agent_mod = @import("agent.zig");
const chunk_mod = @import("chunk.zig");
const labels_mod = @import("labels.zig");
const otlp_proto = @import("otlp_proto.zig");
const query_mod = @import("query.zig");
const store_mod = @import("store.zig");

const Store = store_mod.Store;

pub fn handleRequest(
    allocator: Allocator,
    store: *Store,
    req: *std.http.Server.Request,
) !void {
    const target = req.head.target;
    const q_pos = std.mem.indexOfScalar(u8, target, '?');
    const path = if (q_pos) |idx| target[0..idx] else target;
    const raw_query = if (q_pos) |idx| target[idx + 1 ..] else "";

    if (std.mem.eql(u8, path, "/api/stats")) {
        const body = try buildStatsJson(allocator, store);
        defer allocator.free(body);
        try respondJson(req, .ok, body);
        return;
    }

    if (std.mem.eql(u8, path, "/api/query")) {
        const body = buildQueryJson(allocator, store, raw_query) catch |err| {
            var err_buf: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &err_buf,
                "{{\"error\":\"Query error: {s}\"}}",
                .{@errorName(err)},
            ) catch "{\"error\":\"Query error\"}";
            try respondJson(req, .bad_request, msg);
            return;
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body);
        return;
    }

    if (std.mem.eql(u8, path, "/api/templates")) {
        const body = buildTemplatesJson(allocator, store, raw_query) catch |err| {
            var err_buf: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &err_buf,
                "{{\"error\":\"Selector error: {s}\"}}",
                .{@errorName(err)},
            ) catch "{\"error\":\"Selector error\"}";
            try respondJson(req, .bad_request, msg);
            return;
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body);
        return;
    }

    if (std.mem.eql(u8, path, "/api/summarize")) {
        const body = buildSummarizeJson(allocator, store, raw_query) catch |err| {
            var err_buf: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &err_buf,
                "{{\"error\":\"Summarize error: {s}\"}}",
                .{@errorName(err)},
            ) catch "{\"error\":\"Summarize error\"}";
            try respondJson(req, .bad_request, msg);
            return;
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body);
        return;
    }

    if (std.mem.eql(u8, path, "/api/diff")) {
        const body = buildDiffJson(allocator, store, raw_query) catch |err| {
            var err_buf: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &err_buf,
                "{{\"error\":\"Diff error: {s}\"}}",
                .{@errorName(err)},
            ) catch "{\"error\":\"Diff error\"}";
            try respondJson(req, .bad_request, msg);
            return;
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body);
        return;
    }

    try respondJson(req, .not_found, "{\"error\":\"Not found\"}");
}

pub fn ingestOtlpLogsBody(
    allocator: Allocator,
    io: Io,
    store: *Store,
    body: []const u8,
    is_proto: bool,
) !usize {
    if (is_proto) {
        return otlp_proto.ingestOtlpLogsProto(allocator, io, store, body);
    }

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidOtlpPayload;
    const res_logs_val = parsed.value.object.get("resourceLogs") orelse return error.MissingResourceLogs;
    if (res_logs_val != .array) return error.InvalidOtlpPayload;
    const res_logs = res_logs_val.array;
    var line_buf: std.ArrayList(u8) = .empty;
    defer line_buf.deinit(allocator);

    var ingested: usize = 0;
    for (res_logs.items) |rl_val| {
        if (rl_val != .object) continue;
        const rl = rl_val.object;
        const service_name = cjson.extractServiceName(rl);

        for (cjson.arr(rl, "scopeLogs") orelse continue) |sl_val| {
            if (sl_val != .object) continue;
            for (cjson.arr(sl_val.object, "logRecords") orelse continue) |rec_val| {
                if (rec_val != .object) continue;
                const rec = rec_val.object;
                var ts: i64 = Io.Timestamp.now(io, .real).toSeconds();
                if (rec.get("timeUnixNano")) |tv| {
                    if (tv == .string and tv.string.len > 0) {
                        const ns = try std.fmt.parseInt(i64, tv.string, 10);
                        ts = if (ns > 1_000_000_000_000) @divTrunc(ns, 1_000_000_000) else ns;
                    } else if (tv == .integer) {
                        ts = if (tv.integer > 1_000_000_000_000) @divTrunc(tv.integer, 1_000_000_000) else tv.integer;
                    }
                }

                line_buf.clearRetainingCapacity();
                if (cjson.str(rec, "severityText")) |sv| {
                    if (sv.len > 0) {
                        try line_buf.appendSlice(allocator, sv);
                        try line_buf.append(allocator, ' ');
                    }
                }
                if (cjson.obj(rec, "body")) |bo| {
                    if (cjson.str(bo, "stringValue")) |sv| try line_buf.appendSlice(allocator, sv);
                } else if (cjson.str(rec, "body")) |bs| {
                    try line_buf.appendSlice(allocator, bs);
                }
                if (cjson.str(rec, "traceId")) |tid| {
                    if (tid.len > 0) {
                        try line_buf.appendSlice(allocator, " trace_id=");
                        try line_buf.appendSlice(allocator, tid);
                    }
                }
                if (cjson.str(rec, "spanId")) |sid| {
                    if (sid.len > 0) {
                        try line_buf.appendSlice(allocator, " span_id=");
                        try line_buf.appendSlice(allocator, sid);
                    }
                }

                const lbls = [_]labels_mod.Label{
                    .{ .key = "app", .value = service_name },
                    .{ .key = "source", .value = "otlp" },
                };
                try store.ingest(&lbls, ts, line_buf.items);
                ingested += 1;
            }
        }
    }
    try store.flushWal();
    return ingested;
}

fn buildSummarizeJson(allocator: Allocator, store: *const Store, raw_query: []const u8) ![]u8 {
    const q_raw = chttp.getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try chttp.percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    var from_ts: i64 = std.math.minInt(i64);
    var to_ts: i64 = std.math.maxInt(i64);
    if (chttp.getQueryParam(raw_query, "from")) |s| {
        if (s.len > 0) from_ts = try std.fmt.parseInt(i64, s, 10);
    }
    if (chttp.getQueryParam(raw_query, "to")) |s| {
        if (s.len > 0) to_ts = try std.fmt.parseInt(i64, s, 10);
    }

    var res = try agent_mod.summarize(allocator, store, q_decoded, from_ts, to_ts);
    defer res.deinit(allocator);

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    var nb: [256]u8 = undefined;

    try buf.appendSlice(allocator, try std.fmt.bufPrint(
        &nb,
        "{{\"total_entries\":{d},\"error_entries\":{d},\"warn_entries\":{d},\"streams_matched\":{d},\"min_ts\":{d},\"max_ts\":{d},\"templates\":[",
        .{ res.total_entries, res.error_entries, res.warn_entries, res.streams_matched, res.min_ts, res.max_ts },
    ));
    for (res.templates, 0..) |t, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, "{\"template\":");
        try cjson.appendJsonString(allocator, &buf, t.template);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&nb, ",\"count\":{d},\"exemplar\":", .{t.count}));
        try cjson.appendJsonString(allocator, &buf, t.exemplar);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&nb, ",\"exemplar_ts\":{d},\"exemplar_stream\":", .{t.exemplar_ts}));
        try cjson.appendJsonString(allocator, &buf, t.exemplar_stream);
        try buf.append(allocator, '}');
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
}

fn buildDiffJson(allocator: Allocator, store: *const Store, raw_query: []const u8) ![]u8 {
    const q_raw = chttp.getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try chttp.percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    const bf = try std.fmt.parseInt(i64, chttp.getQueryParam(raw_query, "base_from") orelse return error.MissingParam, 10);
    const bt = try std.fmt.parseInt(i64, chttp.getQueryParam(raw_query, "base_to") orelse return error.MissingParam, 10);
    const tf = try std.fmt.parseInt(i64, chttp.getQueryParam(raw_query, "target_from") orelse return error.MissingParam, 10);
    const tt = try std.fmt.parseInt(i64, chttp.getQueryParam(raw_query, "target_to") orelse return error.MissingParam, 10);

    var res = try agent_mod.diff(allocator, store, q_decoded, bf, bt, tf, tt);
    defer res.deinit(allocator);

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    var nb: [256]u8 = undefined;

    try buf.appendSlice(allocator, try std.fmt.bufPrint(
        &nb,
        "{{\"base_total\":{d},\"target_total\":{d},\"changes\":[",
        .{ res.base_total, res.target_total },
    ));
    for (res.changes, 0..) |c, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, "{\"kind\":");
        try cjson.appendJsonString(allocator, &buf, @tagName(c.kind));
        try buf.appendSlice(allocator, ",\"template\":");
        try cjson.appendJsonString(allocator, &buf, c.template);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(
            &nb,
            ",\"base_count\":{d},\"target_count\":{d},\"exemplar\":",
            .{ c.base_count, c.target_count },
        ));
        try cjson.appendJsonString(allocator, &buf, c.exemplar);
        try buf.append(allocator, '}');
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
}

fn respondJson(
    req: *std.http.Server.Request,
    status: std.http.Status,
    body: []const u8,
) !void {
    try req.respond(body, .{
        .status = status,
        .extra_headers = &.{
            .{ .name = "content-type", .value = "application/json; charset=utf-8" },
        },
    });
}

fn buildStatsJson(allocator: Allocator, store: *const Store) ![]u8 {
    const st = store.stats();

    var label_map: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .empty;
    defer {
        var it = label_map.valueIterator();
        while (it.next()) |list| list.deinit(allocator);
        label_map.deinit(allocator);
    }

    for (store.streams.items) |s| {
        for (s.labels) |lbl| {
            const gop = try label_map.getOrPut(allocator, lbl.key);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            var exists = false;
            for (gop.value_ptr.items) |v| {
                if (std.mem.eql(u8, v, lbl.value)) {
                    exists = true;
                    break;
                }
            }
            if (!exists) try gop.value_ptr.append(allocator, lbl.value);
        }
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    var num_buf: [128]u8 = undefined;
    try buf.appendSlice(allocator, "{");
    try buf.appendSlice(allocator, try std.fmt.bufPrint(
        &num_buf,
        "\"stream_count\":{d},\"chunk_count\":{d},\"flushed_entries\":{d},",
        .{ st.stream_count, st.chunk_count, st.flushed_entries },
    ));
    try buf.appendSlice(allocator, try std.fmt.bufPrint(
        &num_buf,
        "\"total_raw_bytes\":{d},\"total_encoded_bytes\":{d},\"compression_ratio\":{d:.2},",
        .{ st.total_raw_bytes, st.total_encoded_bytes, st.compressionRatio() },
    ));

    try buf.appendSlice(allocator, "\"streams\":[");
    for (store.streams.items, 0..) |s, i| {
        if (i > 0) try buf.append(allocator, ',');
        try cjson.appendJsonString(allocator, &buf, s.canonical);
    }
    try buf.appendSlice(allocator, "],\"labels\":{");

    var lit = label_map.iterator();
    var first_key = true;
    while (lit.next()) |entry| {
        if (!first_key) try buf.append(allocator, ',');
        first_key = false;
        try cjson.appendJsonString(allocator, &buf, entry.key_ptr.*);
        try buf.appendSlice(allocator, ":[");
        for (entry.value_ptr.items, 0..) |v, j| {
            if (j > 0) try buf.append(allocator, ',');
            try cjson.appendJsonString(allocator, &buf, v);
        }
        try buf.append(allocator, ']');
    }
    try buf.appendSlice(allocator, "}}");

    return buf.toOwnedSlice(allocator);
}

fn buildQueryJson(allocator: Allocator, store: *const Store, raw_query: []const u8) ![]u8 {
    const q_raw = chttp.getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try chttp.percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    var dialect: query_mod.Dialect = .auto;
    if (chttp.getQueryParam(raw_query, "lang")) |l| {
        if (std.mem.eql(u8, l, "logql")) {
            dialect = .logql;
        } else if (std.mem.eql(u8, l, "logsql")) {
            dialect = .logsql;
        }
    }

    var opts: query_mod.QueryOptions = .{ .limit = 200 };
    if (chttp.getQueryParam(raw_query, "from")) |s| {
        if (s.len > 0) opts.start_ts = try std.fmt.parseInt(i64, s, 10);
    }
    if (chttp.getQueryParam(raw_query, "to")) |s| {
        if (s.len > 0) opts.end_ts = try std.fmt.parseInt(i64, s, 10);
    }
    if (chttp.getQueryParam(raw_query, "limit")) |s| {
        if (s.len > 0) opts.limit = try std.fmt.parseInt(usize, s, 10);
    }

    var q = try query_mod.parseWithDialect(allocator, q_decoded, dialect);
    defer q.deinit(allocator);

    var res = try query_mod.execute(allocator, store, q, opts);
    defer res.deinit(allocator);

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    var num_buf: [256]u8 = undefined;
    try buf.appendSlice(allocator, "{\"matches\":[");
    for (res.matches, 0..) |m, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{{\"ts\":{d},\"stream\":", .{m.ts}));
        try cjson.appendJsonString(allocator, &buf, m.stream);
        try buf.appendSlice(allocator, ",\"line\":");
        try cjson.appendJsonString(allocator, &buf, m.line);
        try buf.append(allocator, '}');
    }
    try buf.appendSlice(allocator, "],\"buckets\":[");
    for (res.buckets, 0..) |b, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, "{\"key\":");
        try cjson.appendJsonString(allocator, &buf, b.key);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, ",\"count\":{d}}}", .{b.count}));
    }
    try buf.appendSlice(allocator, "],\"stats\":{");
    try buf.appendSlice(allocator, try std.fmt.bufPrint(
        &num_buf,
        "\"streams_matched\":{d},\"chunks_total\":{d},\"chunks_pruned_by_label\":{d},\"chunks_pruned_by_time\":{d},",
        .{
            res.stats.streams_matched,
            res.stats.chunks_total,
            res.stats.chunks_pruned_by_label,
            res.stats.chunks_pruned_by_time,
        },
    ));
    try buf.appendSlice(allocator, try std.fmt.bufPrint(
        &num_buf,
        "\"chunks_scanned\":{d},\"bytes_read\":{d},\"entries_scanned\":{d},\"entries_matched\":{d}}}}}",
        .{
            res.stats.chunks_scanned,
            res.stats.bytes_read,
            res.stats.entries_scanned,
            res.stats.entries_matched,
        },
    ));

    return buf.toOwnedSlice(allocator);
}

fn buildTemplatesJson(allocator: Allocator, store: *const Store, raw_query: []const u8) ![]u8 {
    const q_raw = chttp.getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try chttp.percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    var q = try query_mod.parseWithDialect(allocator, q_decoded, .auto);
    defer q.deinit(allocator);

    const matched_streams = try store.label_index.matchStreams(allocator, q.label_matchers);
    defer allocator.free(matched_streams);

    var stream_set: std.AutoHashMapUnmanaged(labels_mod.StreamId, void) = .empty;
    defer stream_set.deinit(allocator);
    for (matched_streams) |sid| try stream_set.put(allocator, sid, {});

    var counts: std.StringHashMapUnmanaged(u64) = .empty;
    defer {
        var it = counts.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        counts.deinit(allocator);
    }

    for (store.chunks.items) |meta| {
        if (!stream_set.contains(meta.stream_id)) continue;
        const raw = try store.readChunkBytes(allocator, meta);
        defer allocator.free(raw);

        const summaries = try chunk_mod.decodeTemplatesOnly(allocator, raw);
        defer {
            for (summaries) |s| allocator.free(s.text);
            allocator.free(summaries);
        }

        for (summaries) |s| {
            const gop = try counts.getOrPut(allocator, s.text);
            if (!gop.found_existing) {
                gop.key_ptr.* = try allocator.dupe(u8, s.text);
                gop.value_ptr.* = s.count;
            } else {
                gop.value_ptr.* += s.count;
            }
        }
    }

    const Row = struct { text: []const u8, count: u64 };
    var rows: std.ArrayList(Row) = .empty;
    defer rows.deinit(allocator);
    var it = counts.iterator();
    while (it.next()) |e| {
        try rows.append(allocator, .{ .text = e.key_ptr.*, .count = e.value_ptr.* });
    }
    std.mem.sort(Row, rows.items, {}, struct {
        fn lessThan(_: void, a: Row, b: Row) bool {
            return a.count > b.count;
        }
    }.lessThan);

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    var num_buf: [64]u8 = undefined;

    try buf.appendSlice(allocator, "{\"templates\":[");
    for (rows.items, 0..) |r, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, "{\"text\":");
        try cjson.appendJsonString(allocator, &buf, r.text);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, ",\"count\":{d}}}", .{r.count}));
    }
    try buf.appendSlice(allocator, "]}");

    return buf.toOwnedSlice(allocator);
}
