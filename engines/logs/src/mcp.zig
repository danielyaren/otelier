const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const traces_mod = @import("traces");
const agent_mod = @import("agent.zig");
const labels_mod = @import("labels.zig");
const query_mod = @import("query.zig");
const server_mod = @import("server.zig");
const store_mod = @import("store.zig");

const Store = store_mod.Store;
const TraceStore = traces_mod.store.Store;

const tools_list_json =
    \\{"tools":[
    \\{"name":"logs_summarize","description":"Return a token-efficient template digest with counts, severity totals, and 1 exemplar per log pattern.","inputSchema":{"type":"object","properties":{"selector":{"type":"string","default":"{}"},"from":{"type":"integer"},"to":{"type":"integer"}}}},
    \\{"name":"logs_diff","description":"Compare log patterns between a baseline window and a target window to surface NEW, SPIKE, DROP, and GONE patterns.","inputSchema":{"type":"object","required":["base_from","base_to","target_from","target_to"],"properties":{"selector":{"type":"string","default":"{}"},"base_from":{"type":"integer"},"base_to":{"type":"integer"},"target_from":{"type":"integer"},"target_to":{"type":"integer"}}}},
    \\{"name":"logs_query","description":"Query logs using LogQL ({app=\"api\"} |= \"500\") or LogsQL (app:api ERROR | stats by (host) count()).","inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"lang":{"type":"string","enum":["auto","logql","logsql"],"default":"auto"},"from":{"type":"integer"},"to":{"type":"integer"},"limit":{"type":"integer","default":50}}}},
    \\{"name":"logs_context","description":"Fetch surrounding log lines within ±window_sec of a timestamp for a stream selector.","inputSchema":{"type":"object","required":["selector","ts"],"properties":{"selector":{"type":"string"},"ts":{"type":"integer"},"window_sec":{"type":"integer","default":10},"limit":{"type":"integer","default":30}}}},
    \\{"name":"traces_search","description":"Search OpenTelemetry traces using TraceQL-lite, e.g. '{ service=\"payments\" && status=error && duration>100ms }'.","inputSchema":{"type":"object","properties":{"query":{"type":"string","default":"{}"},"limit":{"type":"integer","default":20}}}},
    \\{"name":"traces_get","description":"Fetch a full trace span tree by 32-char hex trace_id along with correlated logs entries.","inputSchema":{"type":"object","required":["trace_id"],"properties":{"trace_id":{"type":"string"}}}}
    \\]}
;

pub fn serveStdio(allocator: Allocator, io: Io, store: *const Store, trace_store: ?*const TraceStore) !void {
    var in_buf: [65536]u8 = undefined;
    var stdin_fr: Io.File.Reader = .initStreaming(.stdin(), io, &in_buf);
    const stdin_r = &stdin_fr.interface;

    var out_buf: [16384]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &out_buf);
    const stdout_w = &stdout_fw.interface;

    var line_aw: Io.Writer.Allocating = .init(allocator);
    defer line_aw.deinit();

    while (true) {
        line_aw.clearRetainingCapacity();
        var reached_eof = false;
        _ = stdin_r.streamDelimiterLimit(&line_aw.writer, '\n', .limited(4 * 1024 * 1024)) catch |err| return err;
        _ = stdin_r.takeByte() catch |err| switch (err) {
            error.EndOfStream => reached_eof = true,
            else => |e| return e,
        };

        const trimmed = std.mem.trim(u8, line_aw.written(), " \t\r\n");
        if (trimmed.len > 0) {
            const maybe_resp = try handleJsonRpcLine(allocator, store, trace_store, trimmed);
            if (maybe_resp) |resp| {
                defer allocator.free(resp);
                try stdout_w.writeAll(resp);
                try stdout_w.writeByte('\n');
                try stdout_w.flush();
            }
        }
        if (reached_eof) break;
    }
}

pub fn handleJsonRpcLine(
    allocator: Allocator,
    store: *const Store,
    trace_store: ?*const TraceStore,
    line: []const u8,
) !?[]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, line, .{}) catch {
        return try allocator.dupe(
            u8,
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}",
        );
    };
    defer parsed.deinit();

    if (parsed.value != .object) {
        return try allocator.dupe(
            u8,
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}",
        );
    }

    const obj = parsed.value.object;
    const method_val = obj.get("method") orelse return null;
    if (method_val != .string) return null;
    const method = method_val.string;
    const id_val = obj.get("id");

    if (id_val == null) return null;

    var id_buf: std.ArrayList(u8) = .empty;
    defer id_buf.deinit(allocator);
    try writeIdJson(allocator, &id_buf, id_val.?);

    if (std.mem.eql(u8, method, "initialize")) {
        return try std.fmt.allocPrint(
            allocator,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"logs\",\"version\":\"0.1.0\"}}}}}}",
            .{id_buf.items},
        );
    }

    if (std.mem.eql(u8, method, "ping")) {
        return try std.fmt.allocPrint(
            allocator,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{}}}}",
            .{id_buf.items},
        );
    }

    if (std.mem.eql(u8, method, "tools/list")) {
        return try std.fmt.allocPrint(
            allocator,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{s}}}",
            .{ id_buf.items, tools_list_json },
        );
    }

    if (std.mem.eql(u8, method, "tools/call")) {
        const params_val = obj.get("params") orelse return try errorResp(allocator, id_buf.items, -32602, "Missing params");
        if (params_val != .object) return try errorResp(allocator, id_buf.items, -32602, "Invalid params");
        const params = params_val.object;
        const name_val = params.get("name") orelse return try errorResp(allocator, id_buf.items, -32602, "Missing tool name");
        if (name_val != .string) return try errorResp(allocator, id_buf.items, -32602, "Invalid tool name");
        const tool_name = name_val.string;
        const args: std.json.ObjectMap = if (params.get("arguments")) |a| (if (a == .object) a.object else .empty) else .empty;

        const text = dispatchTool(allocator, store, trace_store, tool_name, args) catch |err| {
            const emsg = try std.fmt.allocPrint(allocator, "Tool error: {s}", .{@errorName(err)});
            defer allocator.free(emsg);
            return try wrapToolResult(allocator, id_buf.items, emsg, true);
        };
        defer allocator.free(text);
        return try wrapToolResult(allocator, id_buf.items, text, false);
    }

    return try errorResp(allocator, id_buf.items, -32601, "Method not found");
}

fn dispatchTool(
    allocator: Allocator,
    store: *const Store,
    trace_store: ?*const TraceStore,
    name: []const u8,
    args: std.json.ObjectMap,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [256]u8 = undefined;

    if (std.mem.eql(u8, name, "logs_summarize")) {
        const selector = getStrArg(args, "selector") orelse "{}";
        const from_ts = getIntArg(args, "from") orelse std.math.minInt(i64);
        const to_ts = getIntArg(args, "to") orelse std.math.maxInt(i64);

        var res = try agent_mod.summarize(allocator, store, selector, from_ts, to_ts);
        defer res.deinit(allocator);

        try out.appendSlice(allocator, "Summary for ");
        try out.appendSlice(allocator, selector);
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            ": {d} entries ({d} ERROR, {d} WARN) across {d} streams, ts=[{d}..{d}], {d} unique templates:\n",
            .{ res.total_entries, res.error_entries, res.warn_entries, res.streams_matched, res.min_ts, res.max_ts, res.templates.len },
        ));
        for (res.templates) |t| {
            try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "\n[{d}x] ", .{t.count}));
            try out.appendSlice(allocator, t.template);
            try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "\n  exemplar (ts={d} ", .{t.exemplar_ts}));
            try out.appendSlice(allocator, t.exemplar_stream);
            try out.appendSlice(allocator, "): ");
            try out.appendSlice(allocator, t.exemplar);
            try out.append(allocator, '\n');
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "logs_diff")) {
        const selector = getStrArg(args, "selector") orelse "{}";
        const base_from = getIntArg(args, "base_from") orelse return error.MissingBaseFrom;
        const base_to = getIntArg(args, "base_to") orelse return error.MissingBaseTo;
        const target_from = getIntArg(args, "target_from") orelse return error.MissingTargetFrom;
        const target_to = getIntArg(args, "target_to") orelse return error.MissingTargetTo;

        var res = try agent_mod.diff(allocator, store, selector, base_from, base_to, target_from, target_to);
        defer res.deinit(allocator);

        try out.appendSlice(allocator, "Diff for ");
        try out.appendSlice(allocator, selector);
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            ": baseline={d} entries vs target={d} entries:\n",
            .{ res.base_total, res.target_total },
        ));
        for (res.changes) |c| {
            const tag: []const u8 = switch (c.kind) {
                .new_pattern => "NEW  ",
                .gone_pattern => "GONE ",
                .spike => "SPIKE",
                .drop => "DROP ",
                .steady => "OK   ",
            };
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &tmp,
                "\n[{s}] {d} -> {d} ({d:.2}x): ",
                .{ tag, c.base_count, c.target_count, c.ratio },
            ));
            try out.appendSlice(allocator, c.template);
            try out.appendSlice(allocator, "\n  exemplar: ");
            try out.appendSlice(allocator, c.exemplar);
            try out.append(allocator, '\n');
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "logs_query")) {
        const qstr = getStrArg(args, "query") orelse return error.MissingQuery;
        const lang_s = getStrArg(args, "lang") orelse "auto";
        const dialect: query_mod.Dialect = if (std.mem.eql(u8, lang_s, "logql"))
            .logql
        else if (std.mem.eql(u8, lang_s, "logsql"))
            .logsql
        else
            .auto;

        var q = try query_mod.parseWithDialect(allocator, qstr, dialect);
        defer q.deinit(allocator);

        var res = try query_mod.execute(allocator, store, q, .{
            .start_ts = getIntArg(args, "from") orelse std.math.minInt(i64),
            .end_ts = getIntArg(args, "to") orelse std.math.maxInt(i64),
            .limit = @intCast(std.math.clamp(getIntArg(args, "limit") orelse 50, 1, 1000)),
        });
        defer res.deinit(allocator);

        if (res.buckets.len > 0) {
            for (res.buckets) |b| {
                try out.appendSlice(allocator, b.key);
                try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, ": {d}\n", .{b.count}));
            }
        } else {
            for (res.matches) |m| {
                try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "{d} ", .{m.ts}));
                try out.appendSlice(allocator, m.stream);
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, m.line);
                try out.append(allocator, '\n');
            }
        }
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "\n(matched={d}/{d} entries, chunks_scanned={d}/{d})\n",
            .{ res.stats.entries_matched, res.stats.entries_scanned, res.stats.chunks_scanned, res.stats.chunks_total },
        ));
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "logs_context")) {
        const selector = getStrArg(args, "selector") orelse return error.MissingSelector;
        const ts = getIntArg(args, "ts") orelse return error.MissingTs;
        const win = getIntArg(args, "window_sec") orelse 10;
        const limit: usize = @intCast(std.math.clamp(getIntArg(args, "limit") orelse 30, 1, 1000));

        var res = try agent_mod.context(allocator, store, selector, ts, win, limit);
        defer res.deinit(allocator);

        for (res.matches) |m| {
            const marker: []const u8 = if (m.ts == ts) ">>> " else "    ";
            try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "{s}{d} ", .{ marker, m.ts }));
            try out.appendSlice(allocator, m.stream);
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, m.line);
            try out.append(allocator, '\n');
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "traces_search")) {
        const ts = trace_store orelse return error.TracesStoreNotConfigured;
        const qstr = getStrArg(args, "query") orelse "{}";
        var filter = try traces_mod.traceql.parse(qstr);
        filter.limit = @intCast(std.math.clamp(getIntArg(args, "limit") orelse 20, 1, 1000));

        const hits = try ts.search(allocator, filter);
        defer {
            for (hits) |h| {
                allocator.free(h.root_service);
                allocator.free(h.root_name);
            }
            allocator.free(hits);
        }

        try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "Found {d} traces:\n", .{hits.len}));
        for (hits) |h| {
            const hex = traces_mod.span.formatHex(16, h.trace_id);
            const tag: []const u8 = if (h.has_error) "ERR" else "OK ";
            try out.appendSlice(allocator, "  ");
            try out.appendSlice(allocator, &hex);
            try out.appendSlice(allocator, " [");
            try out.appendSlice(allocator, tag);
            try out.appendSlice(allocator, "] ");
            try out.appendSlice(allocator, h.root_service);
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, h.root_name);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &tmp,
                " ({d} spans, {d:.2}ms)\n",
                .{ h.span_count, @as(f64, @floatFromInt(h.duration_ns)) / 1e6 },
            ));
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "traces_get")) {
        const ts = trace_store orelse return error.TracesStoreNotConfigured;
        const hex = getStrArg(args, "trace_id") orelse return error.MissingTraceId;
        const tid = try traces_mod.span.parseHex(16, hex);

        var res = try ts.getTrace(allocator, tid);
        defer res.deinit(allocator);

        if (res.spans.len == 0) {
            return try std.fmt.allocPrint(allocator, "Trace {s} not found.", .{hex});
        }

        var min_s: u64 = std.math.maxInt(u64);
        var max_e: u64 = 0;
        for (res.spans) |sp| {
            if (sp.start_ns < min_s) min_s = sp.start_ns;
            if (sp.end_ns > max_e) max_e = sp.end_ns;
        }
        const total_dur_ns: u64 = if (max_e > min_s) max_e - min_s else 0;

        try out.appendSlice(allocator, "Trace ");
        try out.appendSlice(allocator, hex);
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            " ({d} spans, {d:.2}ms):\n",
            .{ res.spans.len, @as(f64, @floatFromInt(total_dur_ns)) / 1e6 },
        ));
        for (res.spans) |sp| {
            const tag: []const u8 = if (sp.status == .err) "ERR" else "OK ";
            const sh = traces_mod.span.formatHex(8, sp.span_id);
            try out.appendSlice(allocator, "  [");
            try out.appendSlice(allocator, tag);
            try out.appendSlice(allocator, "] ");
            try out.appendSlice(allocator, sp.service);
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, sp.name);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &tmp,
                " ({d:.2}ms) span_id={s}\n",
                .{ @as(f64, @floatFromInt(sp.durationNs())) / 1e6, &sh },
            ));
        }

        var qbuf: [96]u8 = undefined;
        const lq_str = try std.fmt.bufPrint(&qbuf, "trace_id={s}", .{hex});
        var lq = try query_mod.parseWithDialect(allocator, lq_str, .logsql);
        defer lq.deinit(allocator);
        const start_sec: i64 = if (min_s <= max_e) @intCast(@min(min_s / 1_000_000_000, @as(u64, std.math.maxInt(i64)))) else 0;
        const end_sec: i64 = if (max_e >= min_s) @intCast(@min(max_e / 1_000_000_000, @as(u64, std.math.maxInt(i64)))) else start_sec;
        var logs = try query_mod.execute(allocator, store, lq, .{
            .start_ts = start_sec -| 2,
            .end_ts = end_sec +| 2,
            .limit = 50,
        });
        defer logs.deinit(allocator);

        if (logs.matches.len > 0) {
            try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "\nCorrelated logs ({d}):\n", .{logs.matches.len}));
            for (logs.matches) |m| {
                try out.appendSlice(allocator, "  ");
                try out.appendSlice(allocator, m.line);
                try out.append(allocator, '\n');
            }
        }
        return out.toOwnedSlice(allocator);
    }

    return error.UnknownTool;
}

fn getStrArg(args: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = args.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn getIntArg(args: std.json.ObjectMap, key: []const u8) ?i64 {
    const v = args.get(key) orelse return null;
    return switch (v) {
        .integer => |n| n,
        else => null,
    };
}

fn writeIdJson(allocator: Allocator, buf: *std.ArrayList(u8), v: std.json.Value) !void {
    var num_buf: [32]u8 = undefined;
    switch (v) {
        .integer => |n| try buf.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{n})),
        .string => |s| try server_mod.appendJsonString(allocator, buf, s),
        else => try buf.appendSlice(allocator, "null"),
    }
}

fn wrapToolResult(allocator: Allocator, id_json: []const u8, text: []const u8, is_error: bool) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"jsonrpc\":\"2.0\",\"id\":");
    try buf.appendSlice(allocator, id_json);
    try buf.appendSlice(allocator, ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":");
    try server_mod.appendJsonString(allocator, &buf, text);
    try buf.appendSlice(allocator, "}]");
    if (is_error) try buf.appendSlice(allocator, ",\"isError\":true");
    try buf.appendSlice(allocator, "}}");
    return buf.toOwnedSlice(allocator);
}

fn errorResp(allocator: Allocator, id_json: []const u8, code: i32, msg: []const u8) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":{d},\"message\":\"{s}\"}}}}",
        .{ id_json, code, msg },
    );
}

test "MCP initialize, tools/list, and logs_summarize" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_mcp";
    std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_entries = 16 });
    defer store.deinit();

    const api = [_]labels_mod.Label{.{ .key = "app", .value = "api" }};
    try store.ingest(&api, 1000, "ERROR checkout failed order_id=42");
    try store.ingest(&api, 1001, "ERROR checkout failed order_id=43");
    try store.flush();

    const init_resp = (try handleJsonRpcLine(
        alloc,
        &store,
        null,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
    )).?;
    defer alloc.free(init_resp);
    try std.testing.expect(std.mem.indexOf(u8, init_resp, "\"name\":\"logs\"") != null);

    const call_resp = (try handleJsonRpcLine(
        alloc,
        &store,
        null,
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"logs_summarize\",\"arguments\":{\"selector\":\"app:api\"}}}",
    )).?;
    defer alloc.free(call_resp);
    try std.testing.expect(std.mem.indexOf(u8, call_resp, "[2x] ERROR checkout failed <*>") != null);
}
