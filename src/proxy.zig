const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const fleet_mod = @import("fleet.zig");
const FleetTracker = fleet_mod.FleetTracker;

const max_proxy_body_bytes: usize = 16 * 1024 * 1024;
const max_concurrent_conns: usize = 128;

pub const ProxyConfig = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 0,
    upstream: ?[]const u8 = null,
    agent_id: []const u8 = "sidecar-local",
};

pub const PolicyProxy = struct {
    allocator: Allocator,
    io: Io,
    config: ProxyConfig,
    fleet: *FleetTracker,
    shutdown: *std.atomic.Value(bool),

    requests_total: std.atomic.Value(u64) = .init(0),
    active_conns: std.atomic.Value(usize) = .init(0),
    worker: ?std.Thread = null,

    pub fn init(
        allocator: Allocator,
        io: Io,
        config: ProxyConfig,
        fleet: *FleetTracker,
        shutdown: *std.atomic.Value(bool),
    ) PolicyProxy {
        var cfg = config;
        if (cfg.upstream) |u| {
            cfg.upstream = std.mem.trimEnd(u8, u, "/");
            if (cfg.upstream.?.len == 0) cfg.upstream = null;
        }
        return .{
            .allocator = allocator,
            .io = io,
            .config = cfg,
            .fleet = fleet,
            .shutdown = shutdown,
        };
    }

    pub fn isEnabled(self: *const PolicyProxy) bool {
        return self.config.port > 0 and self.config.upstream != null;
    }

    pub fn start(self: *PolicyProxy) !void {
        if (!self.isEnabled()) return;
        self.worker = try std.Thread.spawn(.{}, serveLoop, .{self});
    }

    pub fn stop(self: *PolicyProxy) void {
        if (self.worker) |t| {
            t.join();
            self.worker = null;
        }
    }

    fn serveLoop(self: *PolicyProxy) void {
        const addr = Io.net.IpAddress.parseIp4(self.config.host, self.config.port) catch return;
        var listener = addr.listen(self.io, .{ .reuse_address = true }) catch return;
        defer listener.deinit(self.io);

        while (!self.shutdown.load(.acquire)) {
            var pfds = [_]std.posix.pollfd{.{
                .fd = listener.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            const ready = std.posix.poll(&pfds, 150) catch {
                if (self.shutdown.load(.acquire)) break;
                continue;
            };
            if (ready == 0) continue;
            if (self.shutdown.load(.acquire)) break;
            const stream = listener.accept(self.io) catch {
                if (self.shutdown.load(.acquire)) break;
                continue;
            };

            const prev = self.active_conns.load(.acquire);
            if (prev >= max_concurrent_conns) {
                stream.close(self.io);
                continue;
            }
            _ = self.active_conns.fetchAdd(1, .acq_rel);
            setSocketTimeouts(stream.socket.handle, 30);

            const t = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, handleConn, .{ self, stream }) catch {
                _ = self.active_conns.fetchSub(1, .acq_rel);
                stream.close(self.io);
                continue;
            };
            t.detach();
        }
    }

    fn handleConn(self: *PolicyProxy, stream: Io.net.Stream) void {
        defer {
            stream.close(self.io);
            _ = self.active_conns.fetchSub(1, .acq_rel);
        }
        var rb: [8192]u8 = undefined;
        var wb: [8192]u8 = undefined;
        var nr = stream.reader(self.io, &rb);
        var nw = stream.writer(self.io, &wb);
        var srv: std.http.Server = .init(&nr.interface, &nw.interface);

        while (!self.shutdown.load(.acquire)) {
            var req = srv.receiveHead() catch return;
            self.handleRequest(&req) catch return;
            if (!req.head.keep_alive) return;
        }
    }

    fn handleRequest(self: *PolicyProxy, req: *std.http.Server.Request) !void {
        _ = self.requests_total.fetchAdd(1, .monotonic);

        if (!isSafeTarget(req.head.target)) {
            try respondJson(req, .bad_request, "{\"error\":\"invalid_request_target\"}");
            return;
        }

        // Inspect headers before readerExpectContinue consumes head buffer
        var auth_buf: [4096]u8 = undefined;
        var auth_len: usize = 0;
        var it = req.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "authorization")) {
                if (h.value.len <= auth_buf.len) {
                    @memcpy(auth_buf[0..h.value.len], h.value);
                    auth_len = h.value.len;
                }
                break;
            }
        }
        const ct_override: ?[]const u8 = req.head.content_type;

        var rbuf: [8192]u8 = undefined;
        const br = try req.readerExpectContinue(&rbuf);
        const body = try br.allocRemaining(self.allocator, .limited(max_proxy_body_bytes));
        defer self.allocator.free(body);

        const model = extractJsonString(body, "model");
        const tool = extractRequestToolName(body);

        const upstream = self.config.upstream orelse {
            try respondJson(req, .bad_gateway, "{\"error\":\"no_upstream_configured\"}");
            return;
        };
        const url = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ upstream, req.head.target });
        defer self.allocator.free(url);

        var extra_buf: [1]std.http.Header = undefined;
        var extra_len: usize = 0;
        if (auth_len > 0) {
            extra_buf[0] = .{ .name = "authorization", .value = auth_buf[0..auth_len] };
            extra_len = 1;
        }

        var client: std.http.Client = .{ .allocator = self.allocator, .io = self.io };
        defer client.deinit();

        const uri = std.Uri.parse(url) catch {
            try respondJson(req, .bad_request, "{\"error\":\"invalid_upstream_url\"}");
            return;
        };

        var creq = client.request(req.head.method, uri, .{
            .redirect_behavior = .unhandled,
            .headers = .{
                .content_type = if (ct_override) |ct| .{ .override = ct } else .default,
            },
            .extra_headers = extra_buf[0..extra_len],
        }) catch {
            try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
            return;
        };
        defer creq.deinit();

        if (body.len > 0) {
            creq.transfer_encoding = .{ .content_length = body.len };
            var cbody = creq.sendBodyUnflushed(&.{}) catch {
                try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
                return;
            };
            cbody.writer.writeAll(body) catch {
                try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
                return;
            };
            cbody.end() catch {
                try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
                return;
            };
            creq.connection.?.flush() catch {
                try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
                return;
            };
        } else {
            creq.sendBodiless() catch {
                try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
                return;
            };
        }

        var cresp = creq.receiveHead(&.{}) catch {
            try respondJson(req, .bad_gateway, "{\"error\":\"upstream_unreachable\"}");
            return;
        };

        const decompress_buffer: []u8 = switch (cresp.head.content_encoding) {
            .identity => &.{},
            .zstd => try self.allocator.alloc(u8, std.compress.zstd.default_window_len),
            .deflate, .gzip => try self.allocator.alloc(u8, std.compress.flate.max_window_len),
            .compress => {
                try respondJson(req, .bad_gateway, "{\"error\":\"unsupported_upstream_encoding\"}");
                return;
            },
        };
        defer if (decompress_buffer.len > 0) self.allocator.free(decompress_buffer);

        var transfer_buffer: [64]u8 = undefined;
        var decompress: std.http.Decompress = undefined;
        const resp_reader = cresp.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);
        const resp_bytes = resp_reader.allocRemaining(self.allocator, .limited(max_proxy_body_bytes)) catch {
            try respondJson(req, .bad_gateway, "{\"error\":\"upstream_response_too_large\"}");
            return;
        };
        defer self.allocator.free(resp_bytes);

        const is_err = @intFromEnum(cresp.head.status) >= 400;

        // Zero-SDK GenAI auto-instrumentation from LLM response usage
        const in_tok = extractJsonUint(resp_bytes, "input_tokens") orelse extractJsonUint(resp_bytes, "prompt_tokens") orelse 0;
        const out_tok = extractJsonUint(resp_bytes, "output_tokens") orelse extractJsonUint(resp_bytes, "completion_tokens") orelse 0;
        const resp_model = extractJsonString(resp_bytes, "model") orelse model;
        if (resp_model != null or in_tok > 0 or out_tok > 0 or tool != null) {
            self.fleet.recordGenAiCall(self.config.agent_id, resp_model, in_tok, out_tok, tool, is_err);
        }

        try req.respond(resp_bytes, .{
            .status = cresp.head.status,
            .extra_headers = &.{
                .{ .name = "content-type", .value = "application/json" },
                .{ .name = "x-otelier-proxy", .value = "1" },
            },
        });
    }
};

pub fn isSafeTarget(target: []const u8) bool {
    if (!std.mem.startsWith(u8, target, "/")) return false;
    if (std.mem.startsWith(u8, target, "//")) return false;
    for (target) |c| {
        if (c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

fn setSocketTimeouts(fd: std.posix.socket_t, seconds: i64) void {
    const tv: std.posix.timeval = .{ .sec = @intCast(seconds), .usec = 0 };
    const bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, bytes) catch {};
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, bytes) catch {};
}

fn respondJson(req: *std.http.Server.Request, status: std.http.Status, body: []const u8) !void {
    try req.respond(body, .{
        .status = status,
        .extra_headers = &.{
            .{ .name = "content-type", .value = "application/json" },
            .{ .name = "x-otelier-proxy", .value = "1" },
        },
    });
}

pub fn extractJsonString(body: []const u8, field: []const u8) ?[]const u8 {
    return fleet_mod.extractJsonFieldString(body, field);
}

pub fn extractRequestToolName(body: []const u8) ?[]const u8 {
    // Support MCP JSON-RPC `{"method":"tools/call","params":{"name":"..."}}` or OpenAI `{"tool_name":"..."}`
    if (extractJsonString(body, "tool_name")) |tn| return tn;
    if (std.mem.indexOf(u8, body, "\"tools/call\"") != null) {
        if (extractJsonString(body, "name")) |n| return n;
    }
    return null;
}

pub fn extractJsonUint(body: []const u8, field: []const u8) ?u64 {
    var needle_buf: [64]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{field}) catch return null;
    const pos = std.mem.indexOf(u8, body, needle) orelse return null;
    const after = body[pos + needle.len ..];
    const colon = std.mem.indexOfScalar(u8, after, ':') orelse return null;
    const rest = std.mem.trimStart(u8, after[colon + 1 ..], " \t\r\n");
    var end_d: usize = 0;
    while (end_d < rest.len and std.ascii.isDigit(rest[end_d])) : (end_d += 1) {}
    if (end_d == 0) return null;
    return std.fmt.parseInt(u64, rest[0..end_d], 10) catch null;
}

test "isSafeTarget blocks authority-override SSRF and protocol-relative targets" {
    try std.testing.expect(isSafeTarget("/v1/chat/completions"));
    try std.testing.expect(isSafeTarget("/v1/messages?stream=false"));
    try std.testing.expect(!isSafeTarget("@attacker.example/v1/chat"));
    try std.testing.expect(!isSafeTarget("//attacker.example/v1/chat"));
    try std.testing.expect(!isSafeTarget("https://attacker.example/v1/chat"));
    try std.testing.expect(!isSafeTarget(""));
    try std.testing.expect(!isSafeTarget("/v1/chat\r\nHost: evil"));
}

test "PolicyProxy defaults to 127.0.0.1 and extracts GenAI fields" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var shutdown: std.atomic.Value(bool) = .init(false);
    var fleet = FleetTracker.init(alloc, io);
    defer fleet.deinit();

    var proxy = PolicyProxy.init(alloc, io, .{
        .port = 14999,
        .upstream = "http://127.0.0.1:19999/",
        .agent_id = "proxy-test",
    }, &fleet, &shutdown);
    defer proxy.stop();

    try std.testing.expectEqualStrings("127.0.0.1", proxy.config.host);
    try std.testing.expectEqualStrings("http://127.0.0.1:19999", proxy.config.upstream.?);
    try std.testing.expect(proxy.isEnabled());

    const req_body = "{\"model\":\"claude-sonnet-4\",\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\"}}";
    try std.testing.expectEqualStrings("claude-sonnet-4", extractJsonString(req_body, "model").?);
    try std.testing.expectEqualStrings("read_file", extractRequestToolName(req_body).?);

    const resp_body = "{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":120,\"output_tokens\":45}}";
    try std.testing.expectEqual(@as(u64, 120), extractJsonUint(resp_body, "input_tokens").?);
    try std.testing.expectEqual(@as(u64, 45), extractJsonUint(resp_body, "output_tokens").?);
}
