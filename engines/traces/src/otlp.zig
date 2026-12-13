const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const common = @import("common");
const cjson = common.json;
const chttp = common.http;
const block_mod = @import("block.zig");
const span_mod = @import("span.zig");
const store_mod = @import("store.zig");
const traceql_mod = @import("traceql.zig");

const Store = store_mod.Store;
const Attr = span_mod.Attr;

pub fn handleRequest(allocator: Allocator, store: *Store, req: *std.http.Server.Request) !void {
    const target = req.head.target;
    const q_pos = std.mem.indexOfScalar(u8, target, '?');
    const path = if (q_pos) |idx| target[0..idx] else target;
    const raw_query = if (q_pos) |idx| target[idx + 1 ..] else "";

    if (std.mem.eql(u8, path, "/api/stats") or std.mem.eql(u8, path, "/api/traces/stats")) {
        const st = store.stats();
        var sb: [256]u8 = undefined;
        const msg = try std.fmt.bufPrint(
            &sb,
            "{{\"blocks\":{d},\"traces\":{d},\"spans\":{d},\"buffered_spans\":{d},\"raw_bytes\":{d},\"encoded_bytes\":{d},\"compression_ratio\":{d:.2}}}",
            .{
                st.block_count,
                st.trace_count,
                st.span_count,
                st.buffered_spans,
                st.total_raw_bytes,
                st.total_encoded_bytes,
                st.compressionRatio(),
            },
        );
        try respondJson(req, .ok, msg);
        return;
    }

    if (std.mem.eql(u8, path, "/api/search")) {
        var filter: block_mod.SearchFilter = .{ .limit = 50 };
        var decoded_q: ?[]u8 = null;
        defer if (decoded_q) |dq| allocator.free(dq);

        if (chttp.getQueryParam(raw_query, "q")) |q_raw| {
            if (q_raw.len > 0) {
                decoded_q = try chttp.percentDecodeAlloc(allocator, q_raw);
                filter = traceql_mod.parse(decoded_q.?) catch |err| {
                    var eb: [128]u8 = undefined;
                    const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"TraceQL error: {s}\"}}", .{@errorName(err)}) catch "{}";
                    try respondJson(req, .bad_request, msg);
                    return;
                };
                filter.limit = 50;
            }
        }
        if (chttp.getQueryParam(raw_query, "service")) |s| {
            if (s.len > 0) filter.service = s;
        }
        if (chttp.getQueryParam(raw_query, "name")) |s| {
            if (s.len > 0) filter.name = s;
        }
        if (chttp.getQueryParam(raw_query, "min_ms")) |s| {
            if (s.len > 0) filter.min_duration_ns = (std.fmt.parseInt(u64, s, 10) catch 0) *| 1_000_000;
        }
        if (chttp.getQueryParam(raw_query, "error")) |s| {
            if (std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true")) filter.only_errors = true;
        }
        if (chttp.getQueryParam(raw_query, "limit")) |s| {
            if (s.len > 0) filter.limit = std.math.clamp(std.fmt.parseInt(usize, s, 10) catch 50, 1, 1000);
        }

        const hits = try store.search(allocator, filter);
        defer {
            for (hits) |h| {
                allocator.free(h.root_service);
                allocator.free(h.root_name);
            }
            allocator.free(hits);
        }

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        var nb: [256]u8 = undefined;
        try out.appendSlice(allocator, "{\"traces\":[");
        for (hits, 0..) |h, i| {
            if (i > 0) try out.append(allocator, ',');
            const hex = span_mod.formatHex(16, h.trace_id);
            try out.appendSlice(allocator, "{\"traceId\":\"");
            try out.appendSlice(allocator, &hex);
            try out.appendSlice(allocator, "\",\"rootService\":");
            try cjson.appendJsonString(allocator, &out, h.root_service);
            try out.appendSlice(allocator, ",\"rootName\":");
            try cjson.appendJsonString(allocator, &out, h.root_name);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &nb,
                ",\"startNs\":{d},\"durationNs\":{d},\"spanCount\":{d},\"hasError\":{s}}}",
                .{ h.start_ns, h.duration_ns, h.span_count, if (h.has_error) "true" else "false" },
            ));
        }
        try out.appendSlice(allocator, "]}");
        try respondJson(req, .ok, out.items);
        return;
    }

    const trace_prefix = "/api/traces/";
    if (std.mem.startsWith(u8, path, trace_prefix)) {
        const hex = path[trace_prefix.len..];
        const tid = span_mod.parseHex(16, hex) catch {
            try respondJson(req, .bad_request, "{\"error\":\"Invalid 32-char hex trace_id\"}");
            return;
        };
        var res = try store.getTrace(allocator, tid);
        defer res.deinit(allocator);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        var nb: [256]u8 = undefined;
        try out.appendSlice(allocator, "{\"spans\":[");
        for (res.spans, 0..) |sp, i| {
            if (i > 0) try out.append(allocator, ',');
            const sh = span_mod.formatHex(8, sp.span_id);
            const ph = span_mod.formatHex(8, sp.parent_span_id);
            try out.appendSlice(allocator, "{\"spanId\":\"");
            try out.appendSlice(allocator, &sh);
            try out.appendSlice(allocator, "\",\"parentSpanId\":\"");
            try out.appendSlice(allocator, &ph);
            try out.appendSlice(allocator, "\",\"service\":");
            try cjson.appendJsonString(allocator, &out, sp.service);
            try out.appendSlice(allocator, ",\"name\":");
            try cjson.appendJsonString(allocator, &out, sp.name);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &nb,
                ",\"startNs\":{d},\"endNs\":{d},\"durationNs\":{d},\"status\":{d},\"attrs\":[",
                .{ sp.start_ns, sp.end_ns, sp.durationNs(), @backingInt(sp.status) },
            ));
            for (sp.attrs, 0..) |a, ai| {
                if (ai > 0) try out.append(allocator, ',');
                try out.appendSlice(allocator, "{\"key\":");
                try cjson.appendJsonString(allocator, &out, a.key);
                try out.appendSlice(allocator, ",\"value\":");
                try cjson.appendJsonString(allocator, &out, a.value);
                try out.append(allocator, '}');
            }
            try out.appendSlice(allocator, "]}");
        }
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &nb,
            "],\"stats\":{{\"blocks_total\":{d},\"blocks_pruned_by_bloom\":{d},\"blocks_read\":{d},\"bytes_read\":{d}}}}}",
            .{ res.stats.blocks_total, res.stats.blocks_pruned_by_bloom, res.stats.blocks_read, res.stats.bytes_read },
        ));
        try respondJson(req, .ok, out.items);
        return;
    }

    try respondJson(req, .not_found, "{\"error\":\"Not found\"}");
}

fn respondJson(req: *std.http.Server.Request, status: std.http.Status, body: []const u8) !void {
    try req.respond(body, .{
        .status = status,
        .extra_headers = &.{
            .{ .name = "content-type", .value = "application/json; charset=utf-8" },
        },
    });
}

pub fn ingestOtlpJson(allocator: Allocator, store: *Store, body: []const u8) !usize {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidOtlpPayload;
    const root_obj = parsed.value.object;
    const rs_val_root = root_obj.get("resourceSpans") orelse return error.MissingResourceSpans;
    if (rs_val_root != .array) return error.InvalidOtlpPayload;
    const res_spans = rs_val_root.array;

    var attrs_buf: std.ArrayList(Attr) = .empty;
    defer attrs_buf.deinit(allocator);
    var num_strings: std.ArrayList([]u8) = .empty;
    defer {
        for (num_strings.items) |s| allocator.free(s);
        num_strings.deinit(allocator);
    }

    var ingested: usize = 0;

    for (res_spans.items) |rs_val| {
        if (rs_val != .object) continue;
        const rs = rs_val.object;
        const service_name = cjson.extractServiceName(rs);

        for (cjson.arr(rs, "scopeSpans") orelse continue) |ss_val| {
            if (ss_val != .object) continue;
            for (cjson.arr(ss_val.object, "spans") orelse continue) |sp_val| {
                if (sp_val != .object) continue;
                const sp = sp_val.object;
                const tid_hex = cjson.str(sp, "traceId") orelse continue;
                const sid_hex = cjson.str(sp, "spanId") orelse continue;
                const tid = try span_mod.parseHex(16, tid_hex);
                const sid = try span_mod.parseHex(8, sid_hex);

                const pid: span_mod.SpanId = if (cjson.str(sp, "parentSpanId")) |ps|
                    (if (ps.len == 16) try span_mod.parseHex(8, ps) else span_mod.empty_span_id)
                else
                    span_mod.empty_span_id;

                const name = cjson.str(sp, "name") orelse "unnamed";
                const start_ns = try parseOtlpNano(sp.get("startTimeUnixNano"));
                const end_ns = try parseOtlpNano(sp.get("endTimeUnixNano"));

                const kind: span_mod.SpanKind = if (sp.get("kind")) |kv| blk: {
                    if (kv == .integer and kv.integer >= 0 and kv.integer <= 5) {
                        break :blk @fromBackingInt(@intCast(@as(u8, @intCast(kv.integer))));
                    }
                    break :blk .unspecified;
                } else .unspecified;

                const status: span_mod.StatusCode = if (cjson.obj(sp, "status")) |so| blk: {
                    if (so.get("code")) |cv| {
                        if (cv == .integer and cv.integer >= 0 and cv.integer <= 2) {
                            break :blk @fromBackingInt(@intCast(@as(u8, @intCast(cv.integer))));
                        }
                    }
                    break :blk .unset;
                } else .unset;

                attrs_buf.clearRetainingCapacity();
                for (cjson.arr(sp, "attributes") orelse &.{}) |a_item| {
                    if (a_item != .object) continue;
                    const k = cjson.str(a_item.object, "key") orelse continue;
                    const vv = cjson.obj(a_item.object, "value") orelse continue;
                    if (cjson.str(vv, "stringValue")) |sv| {
                        try attrs_buf.append(allocator, .{ .key = k, .value = sv });
                    } else if (vv.get("intValue")) |iv| {
                        if (iv == .string) {
                            try attrs_buf.append(allocator, .{ .key = k, .value = iv.string });
                        } else if (iv == .integer) {
                            const s = try std.fmt.allocPrint(allocator, "{d}", .{iv.integer});
                            try num_strings.append(allocator, s);
                            try attrs_buf.append(allocator, .{ .key = k, .value = s });
                        }
                    } else if (vv.get("boolValue")) |bv| {
                        if (bv == .bool) {
                            try attrs_buf.append(allocator, .{ .key = k, .value = if (bv.bool) "true" else "false" });
                        }
                    }
                }

                try store.ingestSpan(.{
                    .trace_id = tid,
                    .span_id = sid,
                    .parent_span_id = pid,
                    .service = service_name,
                    .name = name,
                    .kind = kind,
                    .status = status,
                    .start_ns = start_ns,
                    .end_ns = end_ns,
                    .attrs = attrs_buf.items,
                });
                ingested += 1;
            }
        }
    }

    return ingested;
}

fn parseOtlpNano(val: ?std.json.Value) !u64 {
    const v = val orelse return 0;
    return switch (v) {
        .string => |s| try std.fmt.parseInt(u64, s, 10),
        .integer => |n| blk: {
            if (n < 0) return error.InvalidTimestamp;
            break :blk @intCast(n);
        },
        else => 0,
    };
}

test "OTLP JSON ingestion round-trip" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_traces_otlp";
    Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    var store: Store = try .open(alloc, io, test_dir, .{ .max_block_spans = 16 });
    defer store.deinit();

    const otlp_payload =
        \\{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeSpans":[{"spans":[{"traceId":"0123456789abcdef0123456789abcdef","spanId":"1111222233334444","parentSpanId":"","name":"POST /checkout","kind":2,"startTimeUnixNano":"1733400000000000000","endTimeUnixNano":"1733400000042000000","status":{"code":2},"attributes":[{"key":"http.status_code","value":{"intValue":"500"}}]}]}]}]}
    ;

    const n = try ingestOtlpJson(alloc, &store, otlp_payload);
    try std.testing.expectEqual(@as(usize, 1), n);
    try store.flush();

    const tid = try span_mod.parseHex(16, "0123456789abcdef0123456789abcdef");
    var res = try store.getTrace(alloc, tid);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 1), res.spans.len);
    try std.testing.expectEqualStrings("checkout", res.spans[0].service);
    try std.testing.expectEqualStrings("POST /checkout", res.spans[0].name);
    try std.testing.expectEqual(span_mod.StatusCode.err, res.spans[0].status);
    try std.testing.expectEqual(@as(u64, 42_000_000), res.spans[0].durationNs());
}
