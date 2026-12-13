const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const agent_mod = @import("agent.zig");
const chunk_mod = @import("chunk.zig");
const labels_mod = @import("labels.zig");
const otlp_proto = @import("otlp_proto.zig");
const query_mod = @import("query.zig");
const store_mod = @import("store.zig");

const Store = store_mod.Store;

pub const ServeOptions = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 8080,
};

pub fn serve(
    allocator: Allocator,
    io: Io,
    store: *Store,
    opts: ServeOptions,
    out: *Io.Writer,
) !void {
    const addr = try Io.net.IpAddress.parseIp4(opts.host, opts.port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    try out.print("logz Web UI listening on http://{s}:{d}\n", .{ opts.host, opts.port });
    try out.print("Press Ctrl+C to stop.\n", .{});
    try out.flush();

    while (true) {
        const stream = listener.accept(io) catch |err| {
            std.log.err("accept failed: {}", .{err});
            continue;
        };
        handleConnection(allocator, io, store, stream);
    }
}

fn handleConnection(
    allocator: Allocator,
    io: Io,
    store: *Store,
    stream: Io.net.Stream,
) void {
    defer stream.close(io);

    var read_buf: [8192]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var net_reader = stream.reader(io, &read_buf);
    var net_writer = stream.writer(io, &write_buf);
    var http_server: std.http.Server = .init(&net_reader.interface, &net_writer.interface);

    while (true) {
        var req = http_server.receiveHead() catch return;
        handleRequest(allocator, io, store, &req) catch |err| {
            std.log.err("request error: {}", .{err});
            return;
        };
        if (!req.head.keep_alive) return;
    }
}

pub fn handleRequest(
    allocator: Allocator,
    io: Io,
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

    if (std.mem.eql(u8, path, "/v1/logs") and req.head.method == .POST) {
        const count = handleOtlpLogsPush(allocator, io, store, req) catch |err| {
            var err_buf: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &err_buf,
                "{{\"error\":\"OTLP logs error: {s}\"}}",
                .{@errorName(err)},
            ) catch "{\"error\":\"OTLP logs error\"}";
            try respondJson(req, .bad_request, msg);
            return;
        };
        var ok_buf: [64]u8 = undefined;
        const ok_msg = std.fmt.bufPrint(&ok_buf, "{{\"partialSuccess\":{{}},\"ingested\":{d}}}", .{count}) catch "{}";
        try respondJson(req, .ok, ok_msg);
        return;
    }

    if (std.mem.eql(u8, path, "/api/flush") and req.head.method == .POST) {
        try store.flush();
        try respondJson(req, .ok, "{\"flushed\":true}");
        return;
    }

    try respondJson(req, .not_found, "{\"error\":\"Not found\"}");
}

pub fn getHeaderValue(req: *const std.http.Server.Request, name: []const u8) ?[]const u8 {
    var it = req.iterateHeaders();
    while (it.next()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

pub fn decodeContentEncoding(
    allocator: Allocator,
    raw: []const u8,
    content_encoding: ?[]const u8,
) ![]u8 {
    const ce = std.mem.trim(u8, content_encoding orelse "", " \t");
    const is_gzip = std.ascii.eqlIgnoreCase(ce, "gzip") or
        std.ascii.eqlIgnoreCase(ce, "x-gzip") or
        (ce.len == 0 and raw.len >= 2 and raw[0] == 0x1f and raw[1] == 0x8b);
    if (is_gzip) {
        var fixed_r: std.Io.Reader = .fixed(raw);
        var decomp: std.compress.flate.Decompress = .init(&fixed_r, .gzip, &.{});
        return decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
    }
    if (std.ascii.eqlIgnoreCase(ce, "deflate")) {
        var fixed_r: std.Io.Reader = .fixed(raw);
        var decomp: std.compress.flate.Decompress = .init(&fixed_r, .zlib, &.{});
        return decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
    }
    return allocator.dupe(u8, raw);
}

pub fn readRequestBodyDecoded(
    allocator: Allocator,
    req: *std.http.Server.Request,
    max_bytes: usize,
) ![]u8 {
    // IMPORTANT: Inspect headers BEFORE readerExpectContinue() consumes/overwrites the head buffer.
    var ce_buf: [32]u8 = undefined;
    var ce_len: usize = 0;
    if (getHeaderValue(req, "content-encoding")) |ce| {
        const trimmed = std.mem.trim(u8, ce, " \t");
        ce_len = @min(trimmed.len, ce_buf.len);
        @memcpy(ce_buf[0..ce_len], trimmed[0..ce_len]);
    }

    var read_buf: [8192]u8 = undefined;
    const body_reader = try req.readerExpectContinue(&read_buf);
    const raw = try body_reader.allocRemaining(allocator, .limited(max_bytes));
    const ce_slice = ce_buf[0..ce_len];
    const has_gzip_magic = raw.len >= 2 and raw[0] == 0x1f and raw[1] == 0x8b;
    if (ce_slice.len == 0 and !has_gzip_magic) return raw;
    defer allocator.free(raw);
    return decodeContentEncoding(allocator, raw, if (ce_slice.len > 0) ce_slice else null);
}

fn handleOtlpLogsPush(
    allocator: Allocator,
    io: Io,
    store: *Store,
    req: *std.http.Server.Request,
) !usize {
    const ct_is_proto = std.mem.indexOf(u8, req.head.content_type orelse "", "protobuf") != null;
    const body = try readRequestBodyDecoded(allocator, req, 32 * 1024 * 1024);
    defer allocator.free(body);

    const is_proto = ct_is_proto or (body.len > 0 and body[0] != '{' and body[0] != ' ');
    return ingestOtlpLogsBody(allocator, io, store, body, is_proto);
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
        var service_name: []const u8 = "unknown";
        if (rl.get("resource")) |rv| {
            if (rv == .object) {
                if (rv.object.get("attributes")) |ra| {
                    if (ra == .array) {
                        for (ra.array.items) |a_val| {
                            if (a_val != .object) continue;
                            const aobj = a_val.object;
                            const kv = aobj.get("key") orelse continue;
                            if (kv != .string) continue;
                            if (std.mem.eql(u8, kv.string, "service.name")) {
                                if (aobj.get("value")) |vv| {
                                    if (vv == .object) {
                                        if (vv.object.get("stringValue")) |sv| {
                                            if (sv == .string) service_name = sv.string;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        const sl_arr_v = rl.get("scopeLogs") orelse continue;
        if (sl_arr_v != .array) continue;
        for (sl_arr_v.array.items) |sl_val| {
            if (sl_val != .object) continue;
            const recs_v = sl_val.object.get("logRecords") orelse continue;
            if (recs_v != .array) continue;
            for (recs_v.array.items) |rec_val| {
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
                if (rec.get("severityText")) |sv| {
                    if (sv == .string and sv.string.len > 0) {
                        try line_buf.appendSlice(allocator, sv.string);
                        try line_buf.append(allocator, ' ');
                    }
                }
                if (rec.get("body")) |bv| {
                    if (bv == .object) {
                        if (bv.object.get("stringValue")) |sv| {
                            if (sv == .string) try line_buf.appendSlice(allocator, sv.string);
                        }
                    } else if (bv == .string) {
                        try line_buf.appendSlice(allocator, bv.string);
                    }
                }
                if (rec.get("traceId")) |tid_v| {
                    if (tid_v == .string and tid_v.string.len > 0) {
                        try line_buf.appendSlice(allocator, " trace_id=");
                        try line_buf.appendSlice(allocator, tid_v.string);
                    }
                }
                if (rec.get("spanId")) |sid_v| {
                    if (sid_v == .string and sid_v.string.len > 0) {
                        try line_buf.appendSlice(allocator, " span_id=");
                        try line_buf.appendSlice(allocator, sid_v.string);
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
    const q_raw = getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    var from_ts: i64 = std.math.minInt(i64);
    var to_ts: i64 = std.math.maxInt(i64);
    if (getQueryParam(raw_query, "from")) |s| {
        if (s.len > 0) from_ts = try std.fmt.parseInt(i64, s, 10);
    }
    if (getQueryParam(raw_query, "to")) |s| {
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
        try appendJsonString(allocator, &buf, t.template);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&nb, ",\"count\":{d},\"exemplar\":", .{t.count}));
        try appendJsonString(allocator, &buf, t.exemplar);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&nb, ",\"exemplar_ts\":{d},\"exemplar_stream\":", .{t.exemplar_ts}));
        try appendJsonString(allocator, &buf, t.exemplar_stream);
        try buf.append(allocator, '}');
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
}

fn buildDiffJson(allocator: Allocator, store: *const Store, raw_query: []const u8) ![]u8 {
    const q_raw = getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    const bf = try std.fmt.parseInt(i64, getQueryParam(raw_query, "base_from") orelse return error.MissingParam, 10);
    const bt = try std.fmt.parseInt(i64, getQueryParam(raw_query, "base_to") orelse return error.MissingParam, 10);
    const tf = try std.fmt.parseInt(i64, getQueryParam(raw_query, "target_from") orelse return error.MissingParam, 10);
    const tt = try std.fmt.parseInt(i64, getQueryParam(raw_query, "target_to") orelse return error.MissingParam, 10);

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
        try appendJsonString(allocator, &buf, @tagName(c.kind));
        try buf.appendSlice(allocator, ",\"template\":");
        try appendJsonString(allocator, &buf, c.template);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(
            &nb,
            ",\"base_count\":{d},\"target_count\":{d},\"exemplar\":",
            .{ c.base_count, c.target_count },
        ));
        try appendJsonString(allocator, &buf, c.exemplar);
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
        try appendJsonString(allocator, &buf, s.canonical);
    }
    try buf.appendSlice(allocator, "],\"labels\":{");

    var lit = label_map.iterator();
    var first_key = true;
    while (lit.next()) |entry| {
        if (!first_key) try buf.append(allocator, ',');
        first_key = false;
        try appendJsonString(allocator, &buf, entry.key_ptr.*);
        try buf.appendSlice(allocator, ":[");
        for (entry.value_ptr.items, 0..) |v, j| {
            if (j > 0) try buf.append(allocator, ',');
            try appendJsonString(allocator, &buf, v);
        }
        try buf.append(allocator, ']');
    }
    try buf.appendSlice(allocator, "}}");

    return buf.toOwnedSlice(allocator);
}

fn buildQueryJson(allocator: Allocator, store: *const Store, raw_query: []const u8) ![]u8 {
    const q_raw = getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try percentDecodeAlloc(allocator, q_raw);
    defer allocator.free(q_decoded);

    var dialect: query_mod.Dialect = .auto;
    if (getQueryParam(raw_query, "lang")) |l| {
        if (std.mem.eql(u8, l, "logql")) {
            dialect = .logql;
        } else if (std.mem.eql(u8, l, "logsql")) {
            dialect = .logsql;
        }
    }

    var opts: query_mod.QueryOptions = .{ .limit = 200 };
    if (getQueryParam(raw_query, "from")) |s| {
        if (s.len > 0) opts.start_ts = try std.fmt.parseInt(i64, s, 10);
    }
    if (getQueryParam(raw_query, "to")) |s| {
        if (s.len > 0) opts.end_ts = try std.fmt.parseInt(i64, s, 10);
    }
    if (getQueryParam(raw_query, "limit")) |s| {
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
        try appendJsonString(allocator, &buf, m.stream);
        try buf.appendSlice(allocator, ",\"line\":");
        try appendJsonString(allocator, &buf, m.line);
        try buf.append(allocator, '}');
    }
    try buf.appendSlice(allocator, "],\"buckets\":[");
    for (res.buckets, 0..) |b, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, "{\"key\":");
        try appendJsonString(allocator, &buf, b.key);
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
    const q_raw = getQueryParam(raw_query, "q") orelse "{}";
    const q_decoded = try percentDecodeAlloc(allocator, q_raw);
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
        try appendJsonString(allocator, &buf, r.text);
        try buf.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, ",\"count\":{d}}}", .{r.count}));
    }
    try buf.appendSlice(allocator, "]}");

    return buf.toOwnedSlice(allocator);
}

fn getQueryParam(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        if (std.mem.indexOfScalar(u8, pair, '=')) |eq| {
            if (std.mem.eql(u8, pair[0..eq], name)) return pair[eq + 1 ..];
        }
    }
    return null;
}

pub fn percentDecodeAlloc(allocator: Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '+') {
            try out.append(allocator, ' ');
            i += 1;
        } else if (input[i] == '%' and i + 2 < input.len) {
            const hi = hexVal(input[i + 1]) orelse return error.InvalidPercentEncoding;
            const lo = hexVal(input[i + 2]) orelse return error.InvalidPercentEncoding;
            try out.append(allocator, (hi << 4) | lo);
            i += 3;
        } else {
            try out.append(allocator, input[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn hexVal(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

pub fn appendJsonString(
    allocator: Allocator,
    buf: *std.ArrayList(u8),
    s: []const u8,
) !void {
    try buf.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            else => {
                if (c < 0x20) {
                    var esc: [6]u8 = undefined;
                    const formatted = std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{c}) catch unreachable;
                    try buf.appendSlice(allocator, formatted);
                } else {
                    try buf.append(allocator, c);
                }
            },
        }
    }
    try buf.append(allocator, '"');
}

test "percentDecodeAlloc and appendJsonString" {
    const alloc = std.testing.allocator;
    const decoded = try percentDecodeAlloc(alloc, "%7Bapp%3D%22api%22%7D+%7C%3D+%22500%22");
    defer alloc.free(decoded);
    try std.testing.expectEqualStrings("{app=\"api\"} |= \"500\"", decoded);

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(alloc);
    try appendJsonString(alloc, &buf, "a\"b\\c\nd");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\nd\"", buf.items);
}

test "decodeContentEncoding supports gzip, deflate, and plain payloads" {
    const alloc = std.testing.allocator;
    const payload = "{\"resourceLogs\":[{\"scopeLogs\":[]}]}";

    // Plain passthrough
    const plain = try decodeContentEncoding(alloc, payload, null);
    defer alloc.free(plain);
    try std.testing.expectEqualStrings(payload, plain);

    // Gzip compress + decode (explicit header & magic sniff)
    var win_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var gz_out: std.Io.Writer.Allocating = .init(alloc);
    defer gz_out.deinit();
    try gz_out.ensureUnusedCapacity(64);
    var gz_comp = try std.compress.flate.Compress.init(&gz_out.writer, &win_buf, .gzip, .fastest);
    try gz_comp.writer.writeAll(payload);
    try gz_comp.finish();
    const gz_bytes = gz_out.written();

    const dec_gz = try decodeContentEncoding(alloc, gz_bytes, "gzip");
    defer alloc.free(dec_gz);
    try std.testing.expectEqualStrings(payload, dec_gz);

    const dec_sniff = try decodeContentEncoding(alloc, gz_bytes, null);
    defer alloc.free(dec_sniff);
    try std.testing.expectEqualStrings(payload, dec_sniff);

    // Deflate (zlib) compress + decode
    var zl_out: std.Io.Writer.Allocating = .init(alloc);
    defer zl_out.deinit();
    try zl_out.ensureUnusedCapacity(64);
    var zl_comp = try std.compress.flate.Compress.init(&zl_out.writer, &win_buf, .zlib, .fastest);
    try zl_comp.writer.writeAll(payload);
    try zl_comp.finish();

    const dec_zl = try decodeContentEncoding(alloc, zl_out.written(), "deflate");
    defer alloc.free(dec_zl);
    try std.testing.expectEqualStrings(payload, dec_zl);
}
