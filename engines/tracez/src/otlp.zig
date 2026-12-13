const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const tracez_block = @import("block.zig");
const otlp_proto = @import("otlp_proto.zig");
const span_mod = @import("span.zig");
const store_mod = @import("store.zig");
const traceql_mod = @import("traceql.zig");

const Store = store_mod.Store;
const Span = span_mod.Span;
const Attr = span_mod.Attr;

pub const ServeOptions = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 4318,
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

    try out.print("tracez OTLP/HTTP server listening on http://{s}:{d}\n", .{ opts.host, opts.port });
    try out.print("  POST /v1/traces           (OpenTelemetry OTLP/HTTP JSON)\n", .{});
    try out.print("  GET  /api/traces/<hex_id> (Bloom-pruned trace lookup)\n", .{});
    try out.print("  GET  /api/stats           (Store metrics)\n", .{});
    try out.flush();

    while (true) {
        const stream = listener.accept(io) catch continue;
        handleConnection(allocator, io, store, stream);
    }
}

fn handleConnection(allocator: Allocator, io: Io, store: *Store, stream: Io.net.Stream) void {
    defer stream.close(io);
    var read_buf: [8192]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var nr = stream.reader(io, &read_buf);
    var nw = stream.writer(io, &write_buf);
    var http_srv: std.http.Server = .init(&nr.interface, &nw.interface);

    while (true) {
        var req = http_srv.receiveHead() catch return;
        handleRequest(allocator, store, &req) catch return;
        if (!req.head.keep_alive) return;
    }
}

pub fn handleRequest(allocator: Allocator, store: *Store, req: *std.http.Server.Request) !void {
    if (req.head.method == .OPTIONS) {
        try req.respond("", .{ .status = .no_content });
        return;
    }

    const target = req.head.target;
    const q_pos = std.mem.indexOfScalar(u8, target, '?');
    const path = if (q_pos) |idx| target[0..idx] else target;
    const raw_query = if (q_pos) |idx| target[idx + 1 ..] else "";

    if (std.mem.eql(u8, path, "/v1/traces") and req.head.method == .POST) {
        const ct_is_proto = std.mem.indexOf(u8, req.head.content_type orelse "", "protobuf") != null;
        var ce_buf: [32]u8 = undefined;
        var ce_len: usize = 0;
        var hit = req.iterateHeaders();
        while (hit.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "content-encoding")) {
                const trimmed = std.mem.trim(u8, h.value, " \t");
                ce_len = @min(trimmed.len, ce_buf.len);
                @memcpy(ce_buf[0..ce_len], trimmed[0..ce_len]);
                break;
            }
        }
        const ce = ce_buf[0..ce_len];
        var buf: [8192]u8 = undefined;
        const body_r = try req.readerExpectContinue(&buf);
        const raw = try body_r.allocRemaining(allocator, .limited(32 * 1024 * 1024));
        const is_gzip = std.ascii.eqlIgnoreCase(ce, "gzip") or
            std.ascii.eqlIgnoreCase(ce, "x-gzip") or
            (ce.len == 0 and raw.len >= 2 and raw[0] == 0x1f and raw[1] == 0x8b);
        const is_deflate = std.ascii.eqlIgnoreCase(ce, "deflate");
        const body = if (is_gzip or is_deflate) blk: {
            defer allocator.free(raw);
            var fixed_r: std.Io.Reader = .fixed(raw);
            var decomp: std.compress.flate.Decompress = .init(&fixed_r, if (is_gzip) .gzip else .zlib, &.{});
            break :blk decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024)) catch |err| {
                var eb: [128]u8 = undefined;
                const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"Decode error: {s}\"}}", .{@errorName(err)}) catch "{}";
                try respondJson(req, .bad_request, msg);
                return;
            };
        } else raw;
        defer allocator.free(body);

        const is_proto = ct_is_proto or (body.len > 0 and body[0] != '{' and body[0] != ' ');

        const count = (if (is_proto)
            otlp_proto.ingestOtlpProto(allocator, store, body)
        else
            ingestOtlpJson(allocator, store, body)) catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg);
            return;
        };
        var okb: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&okb, "{{\"partialSuccess\":{{}},\"ingestedSpans\":{d}}}", .{count}) catch "{}";
        try respondJson(req, .ok, msg);
        return;
    }

    if (std.mem.eql(u8, path, "/api/flush") and req.head.method == .POST) {
        try store.flush();
        try respondJson(req, .ok, "{\"flushed\":true}");
        return;
    }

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
        var filter: tracez_block.SearchFilter = .{ .limit = 50 };
        var decoded_q: ?[]u8 = null;
        defer if (decoded_q) |dq| allocator.free(dq);

        if (getQueryParam(raw_query, "q")) |q_raw| {
            if (q_raw.len > 0) {
                decoded_q = try percentDecodeAlloc(allocator, q_raw);
                filter = traceql_mod.parse(decoded_q.?) catch |err| {
                    var eb: [128]u8 = undefined;
                    const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"TraceQL error: {s}\"}}", .{@errorName(err)}) catch "{}";
                    try respondJson(req, .bad_request, msg);
                    return;
                };
                filter.limit = 50;
            }
        }
        if (getQueryParam(raw_query, "service")) |s| {
            if (s.len > 0) filter.service = s;
        }
        if (getQueryParam(raw_query, "name")) |s| {
            if (s.len > 0) filter.name = s;
        }
        if (getQueryParam(raw_query, "min_ms")) |s| {
            if (s.len > 0) filter.min_duration_ns = (std.fmt.parseInt(u64, s, 10) catch 0) *| 1_000_000;
        }
        if (getQueryParam(raw_query, "error")) |s| {
            if (std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true")) filter.only_errors = true;
        }
        if (getQueryParam(raw_query, "limit")) |s| {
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
            try appendJsonString(allocator, &out, h.root_service);
            try out.appendSlice(allocator, ",\"rootName\":");
            try appendJsonString(allocator, &out, h.root_name);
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
            try appendJsonString(allocator, &out, sp.service);
            try out.appendSlice(allocator, ",\"name\":");
            try appendJsonString(allocator, &out, sp.name);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &nb,
                ",\"startNs\":{d},\"endNs\":{d},\"durationNs\":{d},\"status\":{d},\"attrs\":[",
                .{ sp.start_ns, sp.end_ns, sp.durationNs(), @backingInt(sp.status) },
            ));
            for (sp.attrs, 0..) |a, ai| {
                if (ai > 0) try out.append(allocator, ',');
                try out.appendSlice(allocator, "{\"key\":");
                try appendJsonString(allocator, &out, a.key);
                try out.appendSlice(allocator, ",\"value\":");
                try appendJsonString(allocator, &out, a.value);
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

fn percentDecodeAlloc(allocator: Allocator, input: []const u8) ![]u8 {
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

fn appendJsonString(allocator: Allocator, buf: *std.ArrayList(u8), s: []const u8) !void {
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
        var service_name: []const u8 = "unknown";
        if (rs.get("resource")) |res_v| {
            if (res_v == .object) {
                if (res_v.object.get("attributes")) |ra| {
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

        const ss_arr_v = rs.get("scopeSpans") orelse continue;
        if (ss_arr_v != .array) continue;
        for (ss_arr_v.array.items) |ss_val| {
            if (ss_val != .object) continue;
            const spans_v = ss_val.object.get("spans") orelse continue;
            if (spans_v != .array) continue;
            for (spans_v.array.items) |sp_val| {
                if (sp_val != .object) continue;
                const sp = sp_val.object;
                const tid_v = sp.get("traceId") orelse continue;
                const sid_v = sp.get("spanId") orelse continue;
                if (tid_v != .string or sid_v != .string) continue;
                const tid = try span_mod.parseHex(16, tid_v.string);
                const sid = try span_mod.parseHex(8, sid_v.string);

                const pid: span_mod.SpanId = if (sp.get("parentSpanId")) |pv| blk: {
                    if (pv == .string and pv.string.len == 16) {
                        break :blk try span_mod.parseHex(8, pv.string);
                    }
                    break :blk span_mod.empty_span_id;
                } else span_mod.empty_span_id;

                const name = if (sp.get("name")) |nv| (if (nv == .string) nv.string else "unnamed") else "unnamed";
                const start_ns = try parseOtlpNano(sp.get("startTimeUnixNano"));
                const end_ns = try parseOtlpNano(sp.get("endTimeUnixNano"));

                const kind: span_mod.SpanKind = if (sp.get("kind")) |kv| blk: {
                    if (kv == .integer and kv.integer >= 0 and kv.integer <= 5) {
                        break :blk @fromBackingInt(@intCast(@as(u8, @intCast(kv.integer))));
                    }
                    break :blk .unspecified;
                } else .unspecified;

                const status: span_mod.StatusCode = if (sp.get("status")) |sv| blk: {
                    if (sv == .object) {
                        if (sv.object.get("code")) |cv| {
                            if (cv == .integer and cv.integer >= 0 and cv.integer <= 2) {
                                break :blk @fromBackingInt(@intCast(@as(u8, @intCast(cv.integer))));
                            }
                        }
                    }
                    break :blk .unset;
                } else .unset;

                attrs_buf.clearRetainingCapacity();
                if (sp.get("attributes")) |av| {
                    if (av == .array) {
                        for (av.array.items) |a_item| {
                            if (a_item != .object) continue;
                            const aobj = a_item.object;
                            const kv = aobj.get("key") orelse continue;
                            if (kv != .string) continue;
                            const k = kv.string;
                            const vv_raw = aobj.get("value") orelse continue;
                            if (vv_raw != .object) continue;
                            const vv = vv_raw.object;
                            if (vv.get("stringValue")) |sv| {
                                if (sv == .string) {
                                    try attrs_buf.append(allocator, .{ .key = k, .value = sv.string });
                                }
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

    const test_dir = ".zig-cache/test_tracez_otlp";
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
