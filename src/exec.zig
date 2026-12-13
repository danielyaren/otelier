const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const logs_mod = @import("logs");
const traces_mod = @import("traces");

const CapturedLine = struct {
    ts_ns: i64,
    is_stderr: bool,
    text: []u8,
};

const CaptureBuf = struct {
    allocator: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    lines: std.ArrayList(CapturedLine) = .empty,
    total_bytes: usize = 0,
    stdout_lines: usize = 0,
    stderr_lines: usize = 0,
    max_lines: usize = 4096,
    max_bytes: usize = 4 * 1024 * 1024,

    fn deinit(self: *CaptureBuf) void {
        for (self.lines.items) |l| self.allocator.free(l.text);
        self.lines.deinit(self.allocator);
    }

    fn appendLine(self: *CaptureBuf, is_stderr: bool, line: []const u8) void {
        const ts_ns: i64 = @intCast(Io.Timestamp.now(self.io, .real).toNanoseconds());
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (is_stderr) {
            self.stderr_lines += 1;
        } else {
            self.stdout_lines += 1;
        }
        if (self.lines.items.len >= self.max_lines or self.total_bytes + line.len > self.max_bytes) return;
        const copy = self.allocator.dupe(u8, line) catch return;
        self.lines.append(self.allocator, .{
            .ts_ns = ts_ns,
            .is_stderr = is_stderr,
            .text = copy,
        }) catch {
            self.allocator.free(copy);
            return;
        };
        self.total_bytes += copy.len;
    }
};

const PipePumpCtx = struct {
    io: Io,
    src: Io.File,
    dst: Io.File,
    cap: *CaptureBuf,
    is_stderr: bool,
};

fn pumpPipe(ctx: PipePumpCtx) void {
    var rbuf: [8192]u8 = undefined;
    var fr: Io.File.Reader = .initStreaming(ctx.src, ctx.io, &rbuf);
    const reader = &fr.interface;

    var wbuf: [4096]u8 = undefined;
    var fw: Io.File.Writer = .init(ctx.dst, ctx.io, &wbuf);
    const writer = &fw.interface;

    while (true) {
        const maybe_line = reader.takeDelimiter('\n') catch |err| switch (err) {
            error.StreamTooLong => {
                const chunk = reader.buffered();
                if (chunk.len == 0) break;
                writer.writeAll(chunk) catch {};
                writer.flush() catch {};
                const clean = std.mem.trimEnd(u8, chunk, "\r");
                if (clean.len > 0) ctx.cap.appendLine(ctx.is_stderr, clean);
                reader.toss(chunk.len);
                continue;
            },
            else => break,
        };
        const line = maybe_line orelse break;
        const clean = std.mem.trimEnd(u8, line, "\r");
        writer.writeAll(line) catch {};
        writer.writeByte('\n') catch {};
        writer.flush() catch {};
        if (clean.len > 0) {
            ctx.cap.appendLine(ctx.is_stderr, clean);
        }
    }
}

pub fn run(allocator: Allocator, io: Io, args: []const []const u8, out: *Io.Writer) !u8 {
    var endpoint: []const u8 = "http://127.0.0.1:4318";
    var service: []const u8 = "exec";
    var span_name_opt: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        } else if (std.mem.eql(u8, args[i], "--endpoint") and i + 1 < args.len) {
            i += 1;
            endpoint = std.mem.trimEnd(u8, args[i], "/");
        } else if (std.mem.eql(u8, args[i], "--service") and i + 1 < args.len) {
            i += 1;
            service = args[i];
        } else if (std.mem.eql(u8, args[i], "--name") and i + 1 < args.len) {
            i += 1;
            span_name_opt = args[i];
        } else {
            break;
        }
    }

    if (i >= args.len) {
        try out.print(
            \\Usage: otelier exec [--endpoint http://127.0.0.1:4318] [--service exec] [--name <span_name>] [--] <cmd...>
            \\
        , .{});
        try out.flush();
        return 2;
    }

    const cmd_argv = args[i..];
    const span_name = span_name_opt orelse cmd_argv[0];

    var cmd_joined: std.ArrayList(u8) = .empty;
    defer cmd_joined.deinit(allocator);
    for (cmd_argv, 0..) |a, idx| {
        if (idx > 0) try cmd_joined.append(allocator, ' ');
        try cmd_joined.appendSlice(allocator, a);
    }

    const start_ns_i: i64 = @intCast(Io.Timestamp.now(io, .real).toNanoseconds());
    const start_ns: u64 = if (start_ns_i > 0) @intCast(start_ns_i) else 0;

    var tid: traces_mod.span.TraceId = undefined;
    var sid: traces_mod.span.SpanId = undefined;
    io.random(&tid);
    io.random(&sid);
    const tid_hex = traces_mod.span.formatHex(16, tid);
    const sid_hex = traces_mod.span.formatHex(8, sid);

    var child = try std.process.spawn(io, .{
        .argv = cmd_argv,
        .stdout = .pipe,
        .stderr = .pipe,
    });

    var cap: CaptureBuf = .{ .allocator = allocator, .io = io };
    defer cap.deinit();

    var stderr_thread: ?std.Thread = null;
    if (child.stderr) |se| {
        stderr_thread = try std.Thread.spawn(.{}, pumpPipe, .{PipePumpCtx{
            .io = io,
            .src = se,
            .dst = .stderr(),
            .cap = &cap,
            .is_stderr = true,
        }});
    }
    if (child.stdout) |so| {
        pumpPipe(.{
            .io = io,
            .src = so,
            .dst = .stdout(),
            .cap = &cap,
            .is_stderr = false,
        });
    }
    if (stderr_thread) |t| t.join();

    const term = try child.wait(io);
    const exit_code: u8 = switch (term) {
        .exited => |c| c,
        .signal => |s| @truncate(128 +% @intFromEnum(s)),
        else => 1,
    };

    const end_ns_i: i64 = @intCast(Io.Timestamp.now(io, .real).toNanoseconds());
    const end_ns: u64 = if (end_ns_i > start_ns_i) @intCast(end_ns_i) else start_ns + 1_000_000;
    const dur_ms: f64 = @as(f64, @floatFromInt(end_ns - start_ns)) / 1_000_000.0;

    // Ship span, logs, and metrics to otelier endpoint (best-effort)
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    sendTraceSpan(allocator, &client, endpoint, service, span_name, cmd_joined.items, &tid_hex, &sid_hex, start_ns, end_ns, exit_code, cap.stdout_lines, cap.stderr_lines) catch {};
    if (cap.lines.items.len > 0) {
        sendLogs(allocator, &client, endpoint, service, &tid_hex, &sid_hex, cap.lines.items) catch {};
    }
    sendMetrics(allocator, &client, endpoint, service, span_name, end_ns, dur_ms, exit_code, cap.stdout_lines + cap.stderr_lines) catch {};

    if (exit_code != 0) {
        var ebuf: [512]u8 = undefined;
        var efw: Io.File.Writer = .init(.stderr(), io, &ebuf);
        const ew = &efw.interface;
        ew.print(
            "[otelier] exec failed (exit={d}, {d:.1}ms) trace_id={s} -> {s}/api/traces/{s}\n",
            .{ exit_code, dur_ms, &tid_hex, endpoint, &tid_hex },
        ) catch {};
        ew.flush() catch {};
    }

    return exit_code;
}

fn postOtlpJson(allocator: Allocator, client: *std.http.Client, endpoint: []const u8, path: []const u8, body: []const u8) !void {
    const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ endpoint, path });
    defer allocator.free(url);
    _ = try client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = body,
        .headers = .{
            .content_type = .{ .override = "application/json" },
        },
    });
}

fn buildTraceSpanJson(
    allocator: Allocator,
    service: []const u8,
    span_name: []const u8,
    cmd_str: []const u8,
    tid_hex: []const u8,
    sid_hex: []const u8,
    start_ns: u64,
    end_ns: u64,
    exit_code: u8,
    stdout_lines: usize,
    stderr_lines: usize,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var nb: [64]u8 = undefined;

    try out.appendSlice(allocator, "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, service);
    try out.appendSlice(allocator, "}}]},\"scopeSpans\":[{\"spans\":[{\"traceId\":\"");
    try out.appendSlice(allocator, tid_hex);
    try out.appendSlice(allocator, "\",\"spanId\":\"");
    try out.appendSlice(allocator, sid_hex);
    try out.appendSlice(allocator, "\",\"name\":");
    try logs_mod.server.appendJsonString(allocator, &out, span_name);
    try out.appendSlice(allocator, ",\"kind\":1,\"startTimeUnixNano\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{start_ns}));
    try out.appendSlice(allocator, "\",\"endTimeUnixNano\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{end_ns}));
    try out.appendSlice(allocator, "\",\"status\":{\"code\":");
    try out.appendSlice(allocator, if (exit_code == 0) "1" else "2");
    try out.appendSlice(allocator, "},\"attributes\":[{\"key\":\"process.command\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, cmd_str);
    try out.appendSlice(allocator, "}},{\"key\":\"process.exit_code\",\"value\":{\"intValue\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{exit_code}));
    try out.appendSlice(allocator, "\"}},{\"key\":\"process.stdout_lines\",\"value\":{\"intValue\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{stdout_lines}));
    try out.appendSlice(allocator, "\"}},{\"key\":\"process.stderr_lines\",\"value\":{\"intValue\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{stderr_lines}));
    try out.appendSlice(allocator, "\"}}]}]}]}]}");

    return out.toOwnedSlice(allocator);
}

fn sendTraceSpan(
    allocator: Allocator,
    client: *std.http.Client,
    endpoint: []const u8,
    service: []const u8,
    span_name: []const u8,
    cmd_str: []const u8,
    tid_hex: []const u8,
    sid_hex: []const u8,
    start_ns: u64,
    end_ns: u64,
    exit_code: u8,
    stdout_lines: usize,
    stderr_lines: usize,
) !void {
    const body = try buildTraceSpanJson(
        allocator,
        service,
        span_name,
        cmd_str,
        tid_hex,
        sid_hex,
        start_ns,
        end_ns,
        exit_code,
        stdout_lines,
        stderr_lines,
    );
    defer allocator.free(body);
    try postOtlpJson(allocator, client, endpoint, "/v1/traces", body);
}

test "buildTraceSpanJson produces valid JSON" {
    const alloc = std.testing.allocator;
    const json = try buildTraceSpanJson(
        alloc,
        "agent-test",
        "pytest",
        "pytest -q",
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        1_700_000_000_000_000_000,
        1_700_000_000_050_000_000,
        1,
        12,
        3,
    );
    defer alloc.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, json, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
    try std.testing.expect(parsed.value.object.get("resourceSpans") != null);
}

fn sendLogs(
    allocator: Allocator,
    client: *std.http.Client,
    endpoint: []const u8,
    service: []const u8,
    tid_hex: []const u8,
    sid_hex: []const u8,
    lines: []const CapturedLine,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var nb: [64]u8 = undefined;

    try out.appendSlice(allocator, "{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, service);
    try out.appendSlice(allocator, "}}]},\"scopeLogs\":[{\"logRecords\":[");

    for (lines, 0..) |l, idx| {
        if (idx > 0) try out.append(allocator, ',');
        const sev: []const u8 = if (l.is_stderr or std.mem.indexOf(u8, l.text, "ERROR") != null or std.mem.indexOf(u8, l.text, "FATAL") != null)
            "ERROR"
        else if (std.mem.indexOf(u8, l.text, "WARN") != null)
            "WARN"
        else
            "INFO";

        try out.appendSlice(allocator, "{\"timeUnixNano\":\"");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{l.ts_ns}));
        try out.appendSlice(allocator, "\",\"severityText\":\"");
        try out.appendSlice(allocator, sev);
        try out.appendSlice(allocator, "\",\"body\":{\"stringValue\":");
        try logs_mod.server.appendJsonString(allocator, &out, l.text);
        try out.appendSlice(allocator, "},\"traceId\":\"");
        try out.appendSlice(allocator, tid_hex);
        try out.appendSlice(allocator, "\",\"spanId\":\"");
        try out.appendSlice(allocator, sid_hex);
        try out.appendSlice(allocator, "\"}");
    }

    try out.appendSlice(allocator, "]}]}]}");
    try postOtlpJson(allocator, client, endpoint, "/v1/logs", out.items);
}

fn sendMetrics(
    allocator: Allocator,
    client: *std.http.Client,
    endpoint: []const u8,
    service: []const u8,
    span_name: []const u8,
    ts_ns: u64,
    dur_ms: f64,
    exit_code: u8,
    total_lines: usize,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var nb: [512]u8 = undefined;

    try out.appendSlice(allocator, "{\"resourceMetrics\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, service);
    try out.appendSlice(allocator, "}}]},\"scopeMetrics\":[{\"metrics\":[");

    // exec_duration_ms
    try out.appendSlice(allocator, "{\"name\":\"exec_duration_ms\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{ts_ns}));
    try out.appendSlice(allocator, "\",\"asDouble\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d:.3}", .{dur_ms}));
    try out.appendSlice(allocator, ",\"attributes\":[{\"key\":\"command\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, span_name);
    try out.appendSlice(allocator, "}}]}]}},");

    // exec_exit_code
    try out.appendSlice(allocator, "{\"name\":\"exec_exit_code\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{ts_ns}));
    try out.appendSlice(allocator, "\",\"asDouble\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{exit_code}));
    try out.appendSlice(allocator, ",\"attributes\":[{\"key\":\"command\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, span_name);
    try out.appendSlice(allocator, "}}]}]}},");

    // exec_output_lines
    try out.appendSlice(allocator, "{\"name\":\"exec_output_lines\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{ts_ns}));
    try out.appendSlice(allocator, "\",\"asDouble\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{d}", .{total_lines}));
    try out.appendSlice(allocator, ",\"attributes\":[{\"key\":\"command\",\"value\":{\"stringValue\":");
    try logs_mod.server.appendJsonString(allocator, &out, span_name);
    try out.appendSlice(allocator, "}}]}]}}]}]}]}");

    try postOtlpJson(allocator, client, endpoint, "/v1/metrics", out.items);
}
