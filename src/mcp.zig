const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const common = @import("common");
const cjson = common.json;
const logs_mod = @import("logs");
const metrics_mod = @import("metrics");
const traces_mod = @import("traces");
const fleet_mod = @import("fleet.zig");
const forwarder_mod = @import("forwarder.zig");

const FleetTracker = fleet_mod.FleetTracker;
const Forwarder = forwarder_mod.Forwarder;

pub const Context = struct {
    logs: *const logs_mod.store.Store,
    traces: *const traces_mod.store.Store,
    metrics: *metrics_mod.store.Store,
    forwarder: ?*Forwarder = null,
    fleet: ?*FleetTracker = null,
};

const tools_list_json =
    \\{"tools":[
    \\{"name":"logs_summarize","description":"Return a token-efficient template digest with counts, severity totals, and 1 exemplar per log pattern.","inputSchema":{"type":"object","properties":{"selector":{"type":"string","default":"{}"},"from":{"type":"integer"},"to":{"type":"integer"}}}},
    \\{"name":"logs_diff","description":"Compare log patterns between a baseline window and a target window to surface NEW, SPIKE, DROP, and GONE patterns.","inputSchema":{"type":"object","required":["base_from","base_to","target_from","target_to"],"properties":{"selector":{"type":"string","default":"{}"},"base_from":{"type":"integer"},"base_to":{"type":"integer"},"target_from":{"type":"integer"},"target_to":{"type":"integer"}}}},
    \\{"name":"logs_query","description":"Query logs using LogQL ({app=\"api\"} |= \"500\") or LogsQL (app:api ERROR | stats by (host) count()).","inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"lang":{"type":"string","enum":["auto","logql","logsql"],"default":"auto"},"from":{"type":"integer"},"to":{"type":"integer"},"limit":{"type":"integer","default":50}}}},
    \\{"name":"logs_context","description":"Fetch surrounding log lines within ±window_sec of a timestamp for a stream selector.","inputSchema":{"type":"object","required":["selector","ts"],"properties":{"selector":{"type":"string"},"ts":{"type":"integer"},"window_sec":{"type":"integer","default":10},"limit":{"type":"integer","default":30}}}},
    \\{"name":"traces_search","description":"Search OpenTelemetry traces using TraceQL-lite, e.g. '{ service=\"payments\" && status=error && duration>100ms }'.","inputSchema":{"type":"object","properties":{"query":{"type":"string","default":"{}"},"limit":{"type":"integer","default":20}}}},
    \\{"name":"traces_get","description":"Fetch a full trace span tree by 32-char hex trace_id along with correlated logs entries.","inputSchema":{"type":"object","required":["trace_id"],"properties":{"trace_id":{"type":"string"}}}},
    \\{"name":"metrics_names","description":"List all available metric names and metric store statistics.","inputSchema":{"type":"object","properties":{}}},
    \\{"name":"metrics_query","description":"Query metrics using PromQL-lite (e.g. 'rate(http_requests_total[1m])', 'avg by (service) (http_request_duration_ms)').","inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"from_ms":{"type":"integer"},"to_ms":{"type":"integer"}}}},
    \\{"name":"otelier_correlate","description":"Correlate traces and logs around a unix timestamp (ts ± window_sec), optionally filtered by service.","inputSchema":{"type":"object","required":["ts"],"properties":{"ts":{"type":"integer"},"window_sec":{"type":"integer","default":15},"service":{"type":"string"}}}},
    \\{"name":"otelier_sidecar_status","description":"Return live 3-pillar store stats and edge OTLP forwarder/sampling telemetry.","inputSchema":{"type":"object","properties":{}}},
    \\{"name":"otelier_fleet_anomalies","description":"List stuck, looping, or degraded AI agents detected across the fleet along with their last_trace_id.","inputSchema":{"type":"object","properties":{}}}
    \\]}
;

pub fn serveStdio(allocator: Allocator, io: Io, ctx: Context) !void {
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
            const maybe_resp = try handleJsonRpcLine(allocator, ctx, trimmed);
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

pub fn handleJsonRpcLine(allocator: Allocator, ctx: Context, line: []const u8) !?[]u8 {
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
    const method = cjson.str(obj, "method") orelse return null;
    const id_val = obj.get("id") orelse return null;

    var id_buf: std.ArrayList(u8) = .empty;
    defer id_buf.deinit(allocator);
    try writeIdJson(allocator, &id_buf, id_val);

    if (std.mem.eql(u8, method, "initialize")) {
        return try std.fmt.allocPrint(
            allocator,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"otelier\",\"version\":\"0.1.0\"}}}}}}",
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
        const params = cjson.obj(obj, "params") orelse return try errorResp(allocator, id_buf.items, -32602, "Invalid params");
        const tool_name = cjson.str(params, "name") orelse return try errorResp(allocator, id_buf.items, -32602, "Missing tool name");
        const args = cjson.obj(params, "arguments") orelse std.json.ObjectMap.empty;

        const text = dispatchTool(allocator, ctx, tool_name, args) catch |err| {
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
    ctx: Context,
    name: []const u8,
    args: std.json.ObjectMap,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [256]u8 = undefined;

    if (std.mem.eql(u8, name, "logs_summarize")) {
        const selector = cjson.str(args, "selector") orelse "{}";
        const from_ts = cjson.int(args, "from") orelse std.math.minInt(i64);
        const to_ts = cjson.int(args, "to") orelse std.math.maxInt(i64);

        var res = try logs_mod.agent.summarize(allocator, ctx.logs, selector, from_ts, to_ts);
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
        const selector = cjson.str(args, "selector") orelse "{}";
        const base_from = cjson.int(args, "base_from") orelse return error.MissingBaseFrom;
        const base_to = cjson.int(args, "base_to") orelse return error.MissingBaseTo;
        const target_from = cjson.int(args, "target_from") orelse return error.MissingTargetFrom;
        const target_to = cjson.int(args, "target_to") orelse return error.MissingTargetTo;

        var res = try logs_mod.agent.diff(allocator, ctx.logs, selector, base_from, base_to, target_from, target_to);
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
        const qstr = cjson.str(args, "query") orelse return error.MissingQuery;
        const lang_s = cjson.str(args, "lang") orelse "auto";
        const dialect: logs_mod.query.Dialect = if (std.mem.eql(u8, lang_s, "logql"))
            .logql
        else if (std.mem.eql(u8, lang_s, "logsql"))
            .logsql
        else
            .auto;

        var q = try logs_mod.query.parseWithDialect(allocator, qstr, dialect);
        defer q.deinit(allocator);

        const limit: usize = @intCast(std.math.clamp(cjson.int(args, "limit") orelse 50, 1, 1000));
        var res = try logs_mod.query.execute(allocator, ctx.logs, q, .{
            .start_ts = cjson.int(args, "from") orelse std.math.minInt(i64),
            .end_ts = cjson.int(args, "to") orelse std.math.maxInt(i64),
            .limit = limit,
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
        const selector = cjson.str(args, "selector") orelse return error.MissingSelector;
        const ts = cjson.int(args, "ts") orelse return error.MissingTs;
        const win = cjson.int(args, "window_sec") orelse 10;
        const limit: usize = @intCast(std.math.clamp(cjson.int(args, "limit") orelse 30, 1, 1000));

        var res = try logs_mod.agent.context(allocator, ctx.logs, selector, ts, win, limit);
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
        const qstr = cjson.str(args, "query") orelse "{}";
        var filter = try traces_mod.traceql.parse(qstr);
        filter.limit = @intCast(std.math.clamp(cjson.int(args, "limit") orelse 20, 1, 1000));

        const hits = try ctx.traces.search(allocator, filter);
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
        const hex = cjson.str(args, "trace_id") orelse return error.MissingTraceId;
        const tid = try traces_mod.span.parseHex(16, hex);

        var res = try ctx.traces.getTrace(allocator, tid);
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

        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "Trace {s} ({d} spans, {d:.2}ms):\n",
            .{ hex, res.spans.len, @as(f64, @floatFromInt(total_dur_ns)) / 1e6 },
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
        var lq = try logs_mod.query.parseWithDialect(allocator, lq_str, .logsql);
        defer lq.deinit(allocator);
        const start_sec: i64 = @intCast(@min(min_s / 1_000_000_000, @as(u64, std.math.maxInt(i64))));
        const end_sec: i64 = @intCast(@min(max_e / 1_000_000_000, @as(u64, std.math.maxInt(i64))));
        var logs = try logs_mod.query.execute(allocator, ctx.logs, lq, .{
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

    if (std.mem.eql(u8, name, "metrics_names")) {
        const names = try ctx.metrics.metricNames(allocator);
        defer {
            for (names) |n| allocator.free(n);
            allocator.free(names);
        }
        const st = ctx.metrics.stats();
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "Metrics ({d} names, {d} series, {d} samples, {d:.2}x compression):\n",
            .{ names.len, st.series_count, st.sample_count, st.compressionRatio() },
        ));
        for (names) |n| {
            try out.appendSlice(allocator, "- ");
            try out.appendSlice(allocator, n);
            try out.append(allocator, '\n');
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "metrics_query")) {
        const qstr = cjson.str(args, "query") orelse return error.MissingQuery;
        const from_ms = cjson.int(args, "from_ms") orelse std.math.minInt(i64);
        const to_ms = cjson.int(args, "to_ms") orelse std.math.maxInt(i64);

        const series = try ctx.metrics.query(allocator, qstr, from_ms, to_ms);
        defer {
            for (series) |*s| s.deinit(allocator);
            allocator.free(series);
        }

        if (series.len == 0) {
            try out.appendSlice(allocator, "No metric series matched.\n");
            return out.toOwnedSlice(allocator);
        }

        try out.appendSlice(allocator, "Query '");
        try out.appendSlice(allocator, qstr);
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "' matched {d} series:\n",
            .{series.len},
        ));
        for (series) |s| {
            var min_v: f64 = std.math.inf(f64);
            var max_v: f64 = -std.math.inf(f64);
            var sum_v: f64 = 0;
            for (s.samples) |pt| {
                if (pt.value < min_v) min_v = pt.value;
                if (pt.value > max_v) max_v = pt.value;
                sum_v += pt.value;
            }
            const count = s.samples.len;
            const avg_v: f64 = if (count > 0) sum_v / @as(f64, @floatFromInt(count)) else 0;
            const last_v: f64 = if (count > 0) s.samples[count - 1].value else 0;
            const last_ts: i64 = if (count > 0) s.samples[count - 1].ts_ms else 0;

            try out.appendSlice(allocator, "\n- ");
            try out.appendSlice(allocator, s.metric);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &tmp,
                "\n  pts={d} min={d:.4} avg={d:.4} max={d:.4} last={d:.4} (ts_ms={d})\n",
                .{ count, if (count > 0) min_v else 0, avg_v, if (count > 0) max_v else 0, last_v, last_ts },
            ));
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "otelier_correlate")) {
        const ts_sec = cjson.int(args, "ts") orelse return error.MissingTs;
        const win_sec = cjson.int(args, "window_sec") orelse 15;
        const svc = cjson.str(args, "service");

        const start_s = ts_sec -| win_sec;
        const end_s = ts_sec +| win_sec;
        const start_ns: u64 = if (start_s > 0) @as(u64, @intCast(start_s)) *| 1_000_000_000 else 0;
        const end_ns: u64 = if (end_s > 0) @as(u64, @intCast(end_s)) *| 1_000_000_000 else std.math.maxInt(u64);

        const traces = try ctx.traces.search(allocator, .{
            .service = if (svc) |s| (if (s.len > 0) s else null) else null,
            .start_ns = start_ns,
            .end_ns = end_ns,
            .limit = 20,
        });
        defer {
            for (traces) |h| {
                allocator.free(h.root_service);
                allocator.free(h.root_name);
            }
            allocator.free(traces);
        }

        var matchers_buf: [1]logs_mod.query.LabelMatcher = undefined;
        const matchers: []logs_mod.query.LabelMatcher = if (svc) |s| blk: {
            if (s.len > 0) {
                matchers_buf[0] = .{ .key = "app", .value = s, .op = .eq };
                break :blk matchers_buf[0..1];
            }
            break :blk &.{};
        } else &.{};
        const lq: logs_mod.query.Query = .{
            .label_matchers = matchers,
            .line_filters = &.{},
        };
        var logs = try logs_mod.query.execute(allocator, ctx.logs, lq, .{
            .start_ts = start_s,
            .end_ts = end_s,
            .limit = 30,
        });
        defer logs.deinit(allocator);

        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "Correlation around ts={d} (±{d}s): {d} traces, {d} logs\n",
            .{ ts_sec, win_sec, traces.len, logs.matches.len },
        ));
        if (traces.len > 0) {
            try out.appendSlice(allocator, "\nTraces:\n");
            for (traces) |h| {
                const hex = traces_mod.span.formatHex(16, h.trace_id);
                const status = if (h.has_error) "ERR" else "OK ";
                try out.appendSlice(allocator, "  [");
                try out.appendSlice(allocator, status);
                try out.appendSlice(allocator, "] ");
                try out.appendSlice(allocator, &hex);
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, h.root_service);
                try out.append(allocator, '/');
                try out.appendSlice(allocator, h.root_name);
                try out.appendSlice(allocator, try std.fmt.bufPrint(
                    &tmp,
                    " {d:.2}ms ({d} spans)\n",
                    .{ @as(f64, @floatFromInt(h.duration_ns)) / 1_000_000.0, h.span_count },
                ));
            }
        }
        if (logs.matches.len > 0) {
            try out.appendSlice(allocator, "\nLogs:\n");
            for (logs.matches) |m| {
                try out.appendSlice(allocator, try std.fmt.bufPrint(&tmp, "  {d} ", .{m.ts}));
                try out.appendSlice(allocator, m.stream);
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, m.line);
                try out.append(allocator, '\n');
            }
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "otelier_sidecar_status")) {
        const ls = ctx.logs.stats();
        const ts = ctx.traces.stats();
        const ms = ctx.metrics.stats();
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "otelier sidecar status:\n  logs:    {d} entries ({d} buffered, {d} streams, {d:.2}x)\n",
            .{ ls.flushed_entries, ls.buffered_entries, ls.stream_count, ls.compressionRatio() },
        ));
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "  traces:  {d} traces / {d} spans ({d} buffered, {d:.2}x)\n",
            .{ ts.trace_count, ts.span_count, ts.buffered_spans, ts.compressionRatio() },
        ));
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &tmp,
            "  metrics: {d} series / {d} samples ({d:.2}x)\n",
            .{ ms.series_count, ms.sample_count, ms.compressionRatio() },
        ));
        if (ctx.forwarder) |fwd| {
            const fs = fwd.stats();
            const saved_pct: f64 = if (fs.received > 0)
                (@as(f64, @floatFromInt(fs.sampled_out)) / @as(f64, @floatFromInt(fs.received))) * 100.0
            else
                0.0;
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &tmp,
                "  forwarder: enabled={s} received={d} forwarded={d} sampled_out={d} ({d:.1}% saved) error_bypassed={d} dropped_full={d} send_errors={d} queue={d}\n",
                .{
                    if (fs.enabled) "true" else "false",
                    fs.received,
                    fs.forwarded,
                    fs.sampled_out,
                    saved_pct,
                    fs.error_bypassed,
                    fs.dropped_full,
                    fs.send_errors,
                    fs.queue_depth,
                },
            ));
        } else {
            try out.appendSlice(allocator, "  forwarder: disabled\n");
        }
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, name, "otelier_fleet_anomalies")) {
        if (ctx.fleet) |fl| {
            return try fl.buildAnomaliesText(allocator);
        }
        return try allocator.dupe(u8, "Fleet tracker not active in offline stdio mode.\n");
    }

    return error.UnknownTool;
}

fn writeIdJson(allocator: Allocator, out: *std.ArrayList(u8), v: std.json.Value) !void {
    var nb: [32]u8 = undefined;
    switch (v) {
        .integer => |n| try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{n})),
        .string => |s| try cjson.appendJsonString(allocator, out, s),
        else => try out.appendSlice(allocator, "null"),
    }
}

fn wrapToolResult(allocator: Allocator, id_json: []const u8, text: []const u8, is_error: bool) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"jsonrpc\":\"2.0\",\"id\":");
    try out.appendSlice(allocator, id_json);
    try out.appendSlice(allocator, ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":");
    try cjson.appendJsonString(allocator, &out, text);
    try out.appendSlice(allocator, "}]");
    if (is_error) try out.appendSlice(allocator, ",\"isError\":true");
    try out.appendSlice(allocator, "}}");
    return out.toOwnedSlice(allocator);
}

fn errorResp(allocator: Allocator, id_json: []const u8, code: i32, msg: []const u8) ![]u8 {
    return try std.fmt.allocPrint(
        allocator,
        "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":{d},\"message\":\"{s}\"}}}}",
        .{ id_json, code, msg },
    );
}

test "MCP initialize, tools/list, and logs_summarize" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_mcp_otelier";
    Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    var ls: logs_mod.store.Store = try .open(alloc, io, test_dir ++ "/logs", .{ .max_chunk_entries = 16 });
    defer ls.deinit();
    var ts: traces_mod.store.Store = try .open(alloc, io, test_dir ++ "/traces", .{ .max_block_spans = 16 });
    defer ts.deinit();
    var ms: metrics_mod.store.Store = try .open(alloc, io, test_dir ++ "/metrics", .{});
    defer ms.deinit();

    const api = [_]logs_mod.labels.Label{.{ .key = "app", .value = "api" }};
    try ls.ingest(&api, 1000, "ERROR checkout failed order_id=42");
    try ls.ingest(&api, 1001, "ERROR checkout failed order_id=43");
    try ls.flush();

    const ctx: Context = .{ .logs = &ls, .traces = &ts, .metrics = &ms };

    const init_resp = (try handleJsonRpcLine(
        alloc,
        ctx,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
    )).?;
    defer alloc.free(init_resp);
    try std.testing.expect(std.mem.indexOf(u8, init_resp, "\"name\":\"otelier\"") != null);

    const call_resp = (try handleJsonRpcLine(
        alloc,
        ctx,
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"logs_summarize\",\"arguments\":{\"selector\":\"app:api\"}}}",
    )).?;
    defer alloc.free(call_resp);
    try std.testing.expect(std.mem.indexOf(u8, call_resp, "[2x] ERROR checkout failed <*>") != null);
}
