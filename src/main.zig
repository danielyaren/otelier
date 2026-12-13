const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const logs_mod = @import("logs");
const metrics_mod = @import("metrics");
const traces_mod = @import("traces");
const config_mod = @import("config.zig");
const exec_mod = @import("exec.zig");
const fleet_mod = @import("fleet.zig");
const forwarder_mod = @import("forwarder.zig");
const mcp_mod = @import("mcp.zig");
const proxy_mod = @import("proxy.zig");
const scrub_mod = @import("scrub.zig");
const stores_mod = @import("stores.zig");
const supervisor_mod = @import("supervisor.zig");

const Forwarder = forwarder_mod.Forwarder;
const PolicyProxy = proxy_mod.PolicyProxy;
const Stores = stores_mod.Stores;
const Supervisor = supervisor_mod.Supervisor;

const max_concurrent_conns: usize = 128;

var g_shutdown: std.atomic.Value(bool) = .init(false);

fn handleSignal(_: std.posix.SIG) callconv(.c) void {
    g_shutdown.store(true, .release);
}

fn installSignalHandlers() void {
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = handleSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
}

fn setUmask(mode: u32) u32 {
    if (builtin.os.tag == .macos) {
        return @intCast(std.c.umask(@intCast(mode)));
    } else if (builtin.os.tag == .linux) {
        return @intCast(std.os.linux.syscall1(.umask, mode));
    }
    return 0o022;
}

fn setSocketTimeouts(fd: std.posix.socket_t, seconds: i64) void {
    const tv: std.posix.timeval = .{ .sec = @intCast(seconds), .usec = 0 };
    const bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, bytes) catch {};
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, bytes) catch {};
}

const HttpConfig = struct {
    bind_host: []const u8,
    auth_token: ?[]const u8 = null,
    cors_origin: ?[]const u8 = null,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;
    defer out.flush() catch {};

    if (args.len < 2) {
        try printUsage(out);
        return;
    }

    const cmd = args[1];
    const rest = args[2..];

    if (std.mem.eql(u8, cmd, "sidecar")) {
        try cmdSidecar(gpa, io, init.environ_map, rest, out);
    } else if (std.mem.eql(u8, cmd, "exec")) {
        const code = try exec_mod.run(gpa, io, rest, out);
        if (code != 0) std.process.exit(code);
    } else if (std.mem.eql(u8, cmd, "mcp")) {
        try cmdMcp(gpa, io, rest);
    } else {
        try printUsage(out);
    }
}

fn printUsage(out: *Io.Writer) !void {
    try out.print(
        \\otelier — lightweight AI agent telemetry sidecar, OTLP forwarder, and local MCP flight recorder
        \\
        \\Usage:
        \\  otelier sidecar [--dir ./otelier_data] [--host 127.0.0.1] [--port 4318] [--forward <url>] [--sample-ok 0.1] [-- <cmd...>]
        \\  otelier exec    [--endpoint http://127.0.0.1:4318] [--service exec] [--name <span_name>] [--] <cmd...>
        \\  otelier mcp     [--dir ./otelier_data]
        \\
        \\Sidecar options:
        \\  --config <path>            JSON config file for multi-target OTLP routing & custom headers
        \\  --forward <base_url>       Async OTLP/HTTP upstream forwarder (e.g. http://127.0.0.1:4320)
        \\  --forward-header <k: v>    Repeatable upstream header (or OTELIER_FORWARD_HEADER env var)
        \\  --sample-ok <0.0..1.0>     Sample rate for healthy logs/traces (default: 0.1)
        \\  --no-always-on-error       Disable 100% error bypass when sampling
        \\  --scrub-secrets            Redact API keys / Bearer tokens before storing and forwarding
        \\  --scrub-prefix <p[=rep]>   Repeatable custom secret prefix rule (implies --scrub-secrets)
        \\  --no-scrub-bearer          Disable built-in Bearer token scrubbing
        \\  --no-scrub-aws             Disable built-in AWS AKIA/ASIA key scrubbing
        \\  --no-scrub-defaults        Disable built-in prefix scrubbing (sk-, sk_, ghp_, github_pat_)
        \\  --auth-token <token>       Require Bearer token on HTTP endpoints (or OTELIER_AUTH_TOKEN env var)
        \\  --cors-origin <origin>     Allow cross-origin requests from a specific origin
        \\  --llm-proxy-port <port>    Enable inline LLM/MCP proxy on 127.0.0.1:<port>
        \\  --llm-upstream <url>       Upstream base URL for the inline LLM/MCP proxy
        \\  --max-mb <MiB>             Bounded disk/index cap across stores (default: 32, 0=unlimited)
        \\  --ttl <seconds>            Drop chunks/blocks older than N seconds (default: 1800, 0=unlimited)
        \\
    , .{});
}

fn retentionWatchdog(io: Io, stores: *Stores) void {
    var ticks: u32 = 0;
    while (!g_shutdown.load(.acquire)) {
        io.sleep(.fromMilliseconds(200), .awake) catch break;
        if (g_shutdown.load(.acquire)) break;
        ticks += 1;
        if (ticks >= 10) {
            ticks = 0;
            _ = stores.pruneNow(io);
        }
    }
}

fn cmdSidecar(
    allocator: Allocator,
    io: Io,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
    out: *Io.Writer,
) !void {
    var dir_path: []const u8 = "./otelier_data";
    var host: []const u8 = "127.0.0.1";
    var port: u16 = 4318;
    var max_mb: u64 = 32;
    var ttl_sec: i64 = 1800;
    var fwd_cfg: forwarder_mod.Config = .{
        .sample_ok = 0.1,
        .always_on_error = true,
    };
    var extra_headers_buf: [16]forwarder_mod.HeaderSpec = undefined;
    var extra_headers_len: usize = 0;
    var cli_scrub_prefixes_buf: [16]scrub_mod.PrefixRule = undefined;
    var cli_scrub_prefixes_len: usize = 0;
    var config_path: ?[]const u8 = null;
    var cli_set_sample_ok = false;
    var cli_set_no_always_on_error = false;
    var cli_set_scrub_secrets = false;
    var cli_set_no_scrub_bearer = false;
    var cli_set_no_scrub_aws = false;
    var cli_set_no_scrub_defaults = false;
    var cli_set_max_mb = false;
    var cli_set_ttl = false;
    var auth_token: ?[]const u8 = environ_map.get("OTELIER_AUTH_TOKEN");
    var cors_origin: ?[]const u8 = null;
    var proxy_cfg: proxy_mod.ProxyConfig = .{};
    var child_argv: ?[]const []const u8 = null;

    if (environ_map.get("OTELIER_FORWARD_HEADER")) |env_hdr| {
        if (forwarder_mod.parseHeaderSpec(env_hdr)) |hs| {
            if (extra_headers_len < extra_headers_buf.len) {
                extra_headers_buf[extra_headers_len] = hs;
                extra_headers_len += 1;
            }
        }
    }

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--")) {
            if (i + 1 < args.len) child_argv = args[i + 1 ..];
            break;
        } else if (std.mem.eql(u8, args[i], "--config") and i + 1 < args.len) {
            i += 1;
            config_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            dir_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--host") and i + 1 < args.len) {
            i += 1;
            host = args[i];
        } else if (std.mem.eql(u8, args[i], "--port") and i + 1 < args.len) {
            i += 1;
            port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--forward") and i + 1 < args.len) {
            i += 1;
            fwd_cfg.endpoint = args[i];
        } else if (std.mem.eql(u8, args[i], "--forward-header") and i + 1 < args.len) {
            i += 1;
            if (forwarder_mod.parseHeaderSpec(args[i])) |hs| {
                if (extra_headers_len < extra_headers_buf.len) {
                    extra_headers_buf[extra_headers_len] = hs;
                    extra_headers_len += 1;
                }
            } else {
                return error.InvalidForwardHeader;
            }
        } else if (std.mem.eql(u8, args[i], "--sample-ok") and i + 1 < args.len) {
            i += 1;
            fwd_cfg.sample_ok = try std.fmt.parseFloat(f64, args[i]);
            cli_set_sample_ok = true;
        } else if (std.mem.eql(u8, args[i], "--no-always-on-error")) {
            fwd_cfg.always_on_error = false;
            cli_set_no_always_on_error = true;
        } else if (std.mem.eql(u8, args[i], "--scrub-secrets")) {
            fwd_cfg.scrub_secrets = true;
            cli_set_scrub_secrets = true;
        } else if (std.mem.eql(u8, args[i], "--scrub-prefix") and i + 1 < args.len) {
            i += 1;
            if (scrub_mod.parsePrefixRule(args[i])) |rule| {
                if (cli_scrub_prefixes_len < cli_scrub_prefixes_buf.len) {
                    cli_scrub_prefixes_buf[cli_scrub_prefixes_len] = rule;
                    cli_scrub_prefixes_len += 1;
                    fwd_cfg.scrub_secrets = true;
                    cli_set_scrub_secrets = true;
                }
            }
        } else if (std.mem.eql(u8, args[i], "--no-scrub-bearer")) {
            fwd_cfg.scrub_options.bearer = false;
            cli_set_no_scrub_bearer = true;
        } else if (std.mem.eql(u8, args[i], "--no-scrub-aws")) {
            fwd_cfg.scrub_options.aws = false;
            cli_set_no_scrub_aws = true;
        } else if (std.mem.eql(u8, args[i], "--no-scrub-defaults")) {
            fwd_cfg.scrub_options.defaults = false;
            cli_set_no_scrub_defaults = true;
        } else if (std.mem.eql(u8, args[i], "--auth-token") and i + 1 < args.len) {
            i += 1;
            auth_token = if (args[i].len > 0) args[i] else null;
        } else if (std.mem.eql(u8, args[i], "--cors-origin") and i + 1 < args.len) {
            i += 1;
            cors_origin = if (args[i].len > 0 and forwarder_mod.isValidHeaderNameValue("access-control-allow-origin", args[i])) args[i] else null;
        } else if (std.mem.eql(u8, args[i], "--llm-proxy-port") and i + 1 < args.len) {
            i += 1;
            proxy_cfg.port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--llm-upstream") and i + 1 < args.len) {
            i += 1;
            proxy_cfg.upstream = args[i];
        } else if (std.mem.eql(u8, args[i], "--max-mb") and i + 1 < args.len) {
            i += 1;
            max_mb = try std.fmt.parseInt(u64, args[i], 10);
            cli_set_max_mb = true;
        } else if (std.mem.eql(u8, args[i], "--ttl") and i + 1 < args.len) {
            i += 1;
            ttl_sec = try std.fmt.parseInt(i64, args[i], 10);
            cli_set_ttl = true;
        }
    }

    if (auth_token) |tok| {
        if (tok.len == 0) auth_token = null;
    }

    var file_cfg: ?config_mod.LoadedConfig = null;
    defer if (file_cfg) |*fc| fc.deinit(allocator);
    if (config_path) |cp| {
        const loaded = try config_mod.loadFile(allocator, io, cp);
        if (!cli_set_sample_ok) {
            if (loaded.sample_ok) |v| fwd_cfg.sample_ok = v;
        }
        if (!cli_set_no_always_on_error) {
            if (loaded.always_on_error) |v| fwd_cfg.always_on_error = v;
        }
        if (!cli_set_scrub_secrets) {
            if (loaded.scrub_secrets) |v| fwd_cfg.scrub_secrets = v;
        }
        if (!cli_set_max_mb) {
            if (loaded.max_mb) |v| max_mb = v;
        }
        if (!cli_set_ttl) {
            if (loaded.ttl_sec) |v| ttl_sec = v;
        }
        file_cfg = loaded;
    }

    fwd_cfg.extra_headers = extra_headers_buf[0..extra_headers_len];

    // Restrict runtime data directory/file creation to owner-only (0700 / 0600)
    _ = setUmask(0o077);

    var stores = try Stores.open(allocator, io, dir_path, fwd_cfg);
    stores.max_bytes = max_mb *| 1024 *| 1024;
    stores.ttl_sec = ttl_sec;
    defer stores.deinit();
    if (file_cfg) |*fc| {
        try fc.applyToForwarder(
            allocator,
            &stores.forwarder,
            fwd_cfg.sample_ok,
            fwd_cfg.always_on_error,
            fwd_cfg.scrub_secrets,
        );
    }

    // Merge config file + CLI scrub toggles & custom prefixes
    var merged_rules: std.ArrayList(scrub_mod.PrefixRule) = .empty;
    defer merged_rules.deinit(allocator);
    for (cli_scrub_prefixes_buf[0..cli_scrub_prefixes_len]) |r| {
        try merged_rules.append(allocator, r);
    }
    var scrub_bearer = fwd_cfg.scrub_options.bearer;
    var scrub_aws = fwd_cfg.scrub_options.aws;
    var scrub_defaults = fwd_cfg.scrub_options.defaults;
    if (file_cfg) |*fc| {
        if (fc.scrub.present) {
            if (!cli_set_no_scrub_bearer) scrub_bearer = fc.scrub.bearer;
            if (!cli_set_no_scrub_aws) scrub_aws = fc.scrub.aws;
            if (!cli_set_no_scrub_defaults) scrub_defaults = fc.scrub.defaults;
            for (fc.scrub.prefixes) |r| {
                try merged_rules.append(allocator, .{
                    .prefix = r.prefix,
                    .replacement = r.replacement,
                    .min_len = r.min_len,
                });
            }
        }
    }
    if (fwd_cfg.scrub_secrets or merged_rules.items.len > 0 or (file_cfg != null and file_cfg.?.scrub.present)) {
        stores.forwarder.setScrubOptions(
            fwd_cfg.scrub_secrets,
            scrub_bearer,
            scrub_aws,
            scrub_defaults,
            merged_rules.items,
        );
    }
    if (stores.forwarder.isEnabled()) {
        try stores.forwarder.start();
    }

    g_shutdown.store(false, .release);
    installSignalHandlers();

    // Strip OTELIER_* environment variables before spawning supervised agent child
    var child_env: std.process.Environ.Map = .init(allocator);
    defer child_env.deinit();
    for (environ_map.keys(), environ_map.values()) |k, v| {
        if (std.mem.startsWith(u8, k, "OTELIER_")) continue;
        try child_env.put(k, v);
    }

    var supervisor = Supervisor.init(io, child_argv, &child_env);
    if (supervisor.isSupervised()) {
        const prev_umask = setUmask(0o022);
        defer _ = setUmask(prev_umask);
        try supervisor.start();
    }

    // Keep proxy_cfg.host at 127.0.0.1 regardless of main listener --host
    var policy_proxy = PolicyProxy.init(allocator, io, proxy_cfg, &stores.fleet, &g_shutdown);
    try policy_proxy.start();

    var watchdog: ?std.Thread = null;
    if (stores.max_bytes > 0 or stores.ttl_sec > 0) {
        watchdog = std.Thread.spawn(.{}, retentionWatchdog, .{ io, &stores }) catch null;
    }
    defer {
        g_shutdown.store(true, .release);
        policy_proxy.stop();
        supervisor.stop();
        if (watchdog) |w| w.join();
    }

    const http_cfg: HttpConfig = .{
        .bind_host = host,
        .auth_token = auth_token,
        .cors_origin = cors_origin,
    };

    const addr = try Io.net.IpAddress.parseIp4(host, port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    try out.print("otelier sidecar listening on http://{s}:{d} (data: {s})\n", .{
        host,
        port,
        dir_path,
    });
    if (!isLoopbackBindHost(host) and auth_token == null) {
        try out.print("  WARNING: bound to non-loopback address without --auth-token / OTELIER_AUTH_TOKEN\n", .{});
    }
    try out.print("  OTLP:    POST /v1/logs, /v1/traces, /v1/metrics\n", .{});
    try out.print("  MCP:     POST http://{s}:{d}/mcp  (JSON-RPC 2.0)\n", .{ host, port });
    if (max_mb > 0 or ttl_sec > 0) {
        try out.print("  Retain:  max_mb={d} ttl={d}s\n", .{ max_mb, ttl_sec });
    }
    if (stores.forwarder.config.endpoint) |ep| {
        const tc = stores.forwarder.targetCount();
        try out.print("  Forward: {s} ({d} target{s}, sample_ok={d:.2}, always_on_error={s}, scrub={s})\n", .{
            ep,
            tc,
            if (tc == 1) "" else "s",
            stores.forwarder.config.sample_ok,
            if (stores.forwarder.config.always_on_error) "true" else "false",
            if (stores.forwarder.config.scrub_secrets) "true" else "false",
        });
    }
    try out.flush();

    var active_conns: std.atomic.Value(usize) = .init(0);

    while (!g_shutdown.load(.acquire)) {
        var pfds = [_]std.posix.pollfd{.{
            .fd = listener.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&pfds, 150) catch {
            if (g_shutdown.load(.acquire)) break;
            continue;
        };
        if (ready == 0) continue;
        if (g_shutdown.load(.acquire)) break;
        const stream = listener.accept(io) catch {
            if (g_shutdown.load(.acquire)) break;
            continue;
        };

        if (active_conns.load(.acquire) >= max_concurrent_conns) {
            stream.close(io);
            continue;
        }
        _ = active_conns.fetchAdd(1, .acq_rel);
        setSocketTimeouts(stream.socket.handle, 30);

        const t = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, handleConn, .{ allocator, io, &stores, http_cfg, &active_conns, stream }) catch {
            _ = active_conns.fetchSub(1, .acq_rel);
            stream.close(io);
            continue;
        };
        t.detach();
    }

    stores.flushAll(io);
}

fn handleConn(
    allocator: Allocator,
    io: Io,
    stores: *Stores,
    http_cfg: HttpConfig,
    active_conns: *std.atomic.Value(usize),
    stream: Io.net.Stream,
) void {
    defer {
        stream.close(io);
        _ = active_conns.fetchSub(1, .acq_rel);
    }
    var rb: [8192]u8 = undefined;
    var wb: [8192]u8 = undefined;
    var nr = stream.reader(io, &rb);
    var nw = stream.writer(io, &wb);
    var srv: std.http.Server = .init(&nr.interface, &nw.interface);

    while (!g_shutdown.load(.acquire)) {
        var req = srv.receiveHead() catch return;
        routeRequest(allocator, io, stores, http_cfg, &req) catch return;
        if (!req.head.keep_alive) return;
    }
}

fn getHeaderValue(req: *const std.http.Server.Request, name: []const u8) ?[]const u8 {
    var it = req.iterateHeaders();
    while (it.next()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

fn isLoopbackBindHost(host: []const u8) bool {
    return std.mem.eql(u8, host, "127.0.0.1") or
        std.ascii.eqlIgnoreCase(host, "localhost") or
        std.mem.eql(u8, host, "::1");
}

pub fn isValidLoopbackHostHeader(host_hdr: []const u8) bool {
    const trimmed = std.mem.trim(u8, host_hdr, " \t");
    if (trimmed.len == 0) return false;
    var hostname = trimmed;
    if (trimmed[0] == '[') {
        const close = std.mem.indexOfScalar(u8, trimmed, ']') orelse return false;
        hostname = trimmed[0 .. close + 1];
        return std.mem.eql(u8, hostname, "[::1]");
    }
    if (std.mem.indexOfScalar(u8, trimmed, ':')) |colon| {
        if (std.mem.indexOfScalarPos(u8, trimmed, colon + 1, ':') != null) return false;
        hostname = trimmed[0..colon];
    }
    return std.mem.eql(u8, hostname, "127.0.0.1") or std.ascii.eqlIgnoreCase(hostname, "localhost");
}

pub fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| {
        diff |= x ^ y;
    }
    return diff == 0;
}

fn isAuthorized(req: *const std.http.Server.Request, expected_token: []const u8) bool {
    const auth = getHeaderValue(req, "authorization") orelse return false;
    const trimmed = std.mem.trim(u8, auth, " \t");
    if (trimmed.len < 7) return false;
    if (!std.ascii.eqlIgnoreCase(trimmed[0..7], "Bearer ")) return false;
    const presented = std.mem.trim(u8, trimmed[7..], " \t");
    return constantTimeEql(presented, expected_token);
}

fn routeRequest(
    allocator: Allocator,
    io: Io,
    stores: *Stores,
    http_cfg: HttpConfig,
    req: *std.http.Server.Request,
) !void {
    if (isLoopbackBindHost(http_cfg.bind_host)) {
        if (getHeaderValue(req, "host")) |h| {
            if (!isValidLoopbackHostHeader(h)) {
                try respondJson(req, .forbidden, "{\"error\":\"Invalid Host header\"}", http_cfg.cors_origin);
                return;
            }
        }
    }

    if (req.head.method == .OPTIONS) {
        if (http_cfg.cors_origin) |origin| {
            try req.respond("", .{
                .status = .no_content,
                .extra_headers = &.{
                    .{ .name = "access-control-allow-origin", .value = origin },
                    .{ .name = "access-control-allow-methods", .value = "GET, POST, OPTIONS" },
                    .{ .name = "access-control-allow-headers", .value = "content-type, content-encoding, authorization" },
                },
            });
        } else {
            try req.respond("", .{ .status = .no_content });
        }
        return;
    }

    const target = req.head.target;
    const q_pos = std.mem.indexOfScalar(u8, target, '?');
    const path = if (q_pos) |idx| target[0..idx] else target;
    const raw_query = if (q_pos) |idx| target[idx + 1 ..] else "";

    if (std.mem.eql(u8, path, "/healthz") or std.mem.eql(u8, path, "/readyz")) {
        try respondJson(req, .ok, "{\"status\":\"ok\",\"service\":\"otelier\"}", http_cfg.cors_origin);
        return;
    }

    if (http_cfg.auth_token) |tok| {
        if (!isAuthorized(req, tok)) {
            try respondJson(req, .unauthorized, "{\"error\":\"Unauthorized\"}", http_cfg.cors_origin);
            return;
        }
    }

    if (std.mem.eql(u8, path, "/mcp") and req.head.method == .POST) {
        var buf: [8192]u8 = undefined;
        const br = try req.readerExpectContinue(&buf);
        const body = try br.allocRemaining(allocator, .limited(4 * 1024 * 1024));
        defer allocator.free(body);

        stores.logs_mu.lockUncancelable(io);
        defer stores.logs_mu.unlock(io);
        stores.traces_mu.lockUncancelable(io);
        defer stores.traces_mu.unlock(io);
        stores.metrics_mu.lockUncancelable(io);
        defer stores.metrics_mu.unlock(io);

        const maybe_resp = try mcp_mod.handleJsonRpcLine(allocator, .{
            .logs = &stores.logs,
            .traces = &stores.traces,
            .metrics = &stores.metrics,
            .forwarder = &stores.forwarder,
            .fleet = &stores.fleet,
        }, std.mem.trim(u8, body, " \t\r\n"));
        if (maybe_resp) |resp| {
            defer allocator.free(resp);
            try respondJson(req, .ok, resp, http_cfg.cors_origin);
        } else {
            try req.respond("", .{ .status = .accepted });
        }
        return;
    }

    if (std.mem.eql(u8, path, "/api/sidecar/status")) {
        const body = try buildSidecarStatusJson(allocator, io, stores);
        defer allocator.free(body);
        try respondJson(req, .ok, body, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/fleet")) {
        const body = try stores.fleet.buildFleetJson(allocator);
        defer allocator.free(body);
        try respondJson(req, .ok, body, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/correlate")) {
        stores.logs_mu.lockUncancelable(io);
        defer stores.logs_mu.unlock(io);
        stores.traces_mu.lockUncancelable(io);
        defer stores.traces_mu.unlock(io);
        const body = buildCorrelateJson(allocator, stores, raw_query) catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/prune") and req.head.method == .POST) {
        const pruned = stores.pruneNow(io);
        var pb: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&pb, "{{\"pruned\":{d}}}", .{pruned}) catch "{}";
        try respondJson(req, .ok, msg, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/flush") and req.head.method == .POST) {
        stores.logs_mu.lockUncancelable(io);
        defer stores.logs_mu.unlock(io);
        stores.traces_mu.lockUncancelable(io);
        defer stores.traces_mu.unlock(io);
        stores.metrics_mu.lockUncancelable(io);
        defer stores.metrics_mu.unlock(io);
        try stores.logs.flush();
        try stores.traces.flush();
        try stores.metrics.flush();
        try respondJson(req, .ok, "{\"flushed\":true}", http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/v1/metrics") and req.head.method == .POST) {
        const raw_ct = req.head.content_type orelse "application/json";
        const ct_is_proto = std.mem.indexOf(u8, raw_ct, "protobuf") != null;
        const body = logs_mod.server.readRequestBodyDecoded(allocator, req, 32 * 1024 * 1024) catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"Decode error: {s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        defer allocator.free(body);
        const is_proto = ct_is_proto or (body.len > 0 and body[0] != '{' and body[0] != ' ');

        const scrubbed_opt: ?[]u8 = if (stores.forwarder.config.scrub_secrets) blk: {
            const res = if (is_proto)
                scrub_mod.scrubProtobufAllocWithOptions(allocator, .metrics, body, stores.forwarder.config.scrub_options)
            else
                scrub_mod.scrubAllocWithOptions(allocator, body, stores.forwarder.config.scrub_options);
            break :blk res catch |err| {
                var eb: [128]u8 = undefined;
                const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
                try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
                return;
            };
        } else null;
        defer if (scrubbed_opt) |sb| allocator.free(sb);
        const eff_body = scrubbed_opt orelse body;

        const n = blk: {
            stores.metrics_mu.lockUncancelable(io);
            defer stores.metrics_mu.unlock(io);
            break :blk (if (is_proto)
                metrics_mod.otlp_proto.ingestOtlpMetricsProto(allocator, io, &stores.metrics, eff_body)
            else
                metrics_mod.otlp.ingestOtlpJson(allocator, io, &stores.metrics, eff_body));
        } catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        const sampled_out = stores.forwarder.enqueuePreScrubbed(.metrics, if (is_proto) "application/x-protobuf" else "application/json", eff_body, false);
        stores.fleet.recordIngest(.metrics, eff_body, is_proto, n, false, sampled_out);
        var okb: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&okb, "{{\"partialSuccess\":{{}},\"ingested\":{d}}}", .{n}) catch "{}";
        try respondJson(req, .ok, msg, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/v1/logs") and req.head.method == .POST) {
        const raw_ct = req.head.content_type orelse "application/json";
        const ct_is_proto = std.mem.indexOf(u8, raw_ct, "protobuf") != null;
        const body = logs_mod.server.readRequestBodyDecoded(allocator, req, 32 * 1024 * 1024) catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"Decode error: {s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        defer allocator.free(body);
        const is_proto = ct_is_proto or (body.len > 0 and body[0] != '{' and body[0] != ' ');

        const scrubbed_opt: ?[]u8 = if (stores.forwarder.config.scrub_secrets) blk: {
            const res = if (is_proto)
                scrub_mod.scrubProtobufAllocWithOptions(allocator, .logs, body, stores.forwarder.config.scrub_options)
            else
                scrub_mod.scrubAllocWithOptions(allocator, body, stores.forwarder.config.scrub_options);
            break :blk res catch |err| {
                var eb: [128]u8 = undefined;
                const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"OTLP logs error: {s}\"}}", .{@errorName(err)}) catch "{}";
                try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
                return;
            };
        } else null;
        defer if (scrubbed_opt) |sb| allocator.free(sb);
        const eff_body = scrubbed_opt orelse body;

        const log_res = blk: {
            stores.logs_mu.lockUncancelable(io);
            defer stores.logs_mu.unlock(io);
            if (is_proto) {
                break :blk logs_mod.otlp_proto.ingestOtlpLogsProtoDetailed(allocator, io, &stores.logs, eff_body);
            }
            const c = logs_mod.server.ingestOtlpLogsBody(allocator, io, &stores.logs, eff_body, false) catch |err| break :blk err;
            break :blk logs_mod.otlp_proto.IngestResult{ .count = c, .has_error = forwarder_mod.detectLogError(eff_body) };
        } catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"OTLP logs error: {s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        const count = log_res.count;
        const has_err = log_res.has_error;
        const sampled_out = stores.forwarder.enqueuePreScrubbed(.logs, if (is_proto) "application/x-protobuf" else "application/json", eff_body, has_err);
        stores.fleet.recordIngest(.logs, eff_body, is_proto, count, has_err, sampled_out);
        var okb: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&okb, "{{\"partialSuccess\":{{}},\"ingested\":{d}}}", .{count}) catch "{}";
        try respondJson(req, .ok, msg, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/v1/traces") and req.head.method == .POST) {
        const raw_ct = req.head.content_type orelse "application/json";
        const ct_is_proto = std.mem.indexOf(u8, raw_ct, "protobuf") != null;
        const body = logs_mod.server.readRequestBodyDecoded(allocator, req, 32 * 1024 * 1024) catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"Decode error: {s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        defer allocator.free(body);
        const is_proto = ct_is_proto or (body.len > 0 and body[0] != '{' and body[0] != ' ');

        const scrubbed_opt: ?[]u8 = if (stores.forwarder.config.scrub_secrets) blk: {
            const res = if (is_proto)
                scrub_mod.scrubProtobufAllocWithOptions(allocator, .traces, body, stores.forwarder.config.scrub_options)
            else
                scrub_mod.scrubAllocWithOptions(allocator, body, stores.forwarder.config.scrub_options);
            break :blk res catch |err| {
                var eb: [128]u8 = undefined;
                const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
                try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
                return;
            };
        } else null;
        defer if (scrubbed_opt) |sb| allocator.free(sb);
        const eff_body = scrubbed_opt orelse body;

        const trace_res = blk: {
            stores.traces_mu.lockUncancelable(io);
            defer stores.traces_mu.unlock(io);
            if (is_proto) {
                break :blk traces_mod.otlp_proto.ingestOtlpProtoDetailed(allocator, &stores.traces, eff_body);
            }
            const c = traces_mod.otlp.ingestOtlpJson(allocator, &stores.traces, eff_body) catch |err| break :blk err;
            break :blk traces_mod.otlp_proto.IngestResult{ .count = c, .has_error = forwarder_mod.detectTraceError(eff_body) };
        } catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        const count = trace_res.count;
        const has_err = trace_res.has_error;
        const sampled_out = stores.forwarder.enqueuePreScrubbed(.traces, if (is_proto) "application/x-protobuf" else "application/json", eff_body, has_err);
        stores.fleet.recordIngest(.traces, eff_body, is_proto, count, has_err, sampled_out);
        var okb: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&okb, "{{\"partialSuccess\":{{}},\"ingestedSpans\":{d}}}", .{count}) catch "{}";
        try respondJson(req, .ok, msg, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/metrics/names")) {
        const body = blk: {
            stores.metrics_mu.lockUncancelable(io);
            defer stores.metrics_mu.unlock(io);
            break :blk try metrics_mod.otlp.buildNamesJson(allocator, &stores.metrics);
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/metrics/stats")) {
        const body = blk: {
            stores.metrics_mu.lockUncancelable(io);
            defer stores.metrics_mu.unlock(io);
            break :blk try metrics_mod.otlp.buildStatsJson(allocator, &stores.metrics);
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/api/metrics/query")) {
        const q_raw = getParam(raw_query, "q") orelse "";
        const q_dec = try logs_mod.server.percentDecodeAlloc(allocator, q_raw);
        defer allocator.free(q_dec);
        const start_ms = if (getParam(raw_query, "from")) |s| std.fmt.parseInt(i64, s, 10) catch std.math.minInt(i64) else std.math.minInt(i64);
        const end_ms = if (getParam(raw_query, "to")) |s| std.fmt.parseInt(i64, s, 10) catch std.math.maxInt(i64) else std.math.maxInt(i64);

        const body = blk: {
            stores.metrics_mu.lockUncancelable(io);
            defer stores.metrics_mu.unlock(io);
            break :blk metrics_mod.otlp.buildQueryJson(allocator, &stores.metrics, q_dec, start_ms, end_ms);
        } catch |err| {
            var eb: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{}";
            try respondJson(req, .bad_request, msg, http_cfg.cors_origin);
            return;
        };
        defer allocator.free(body);
        try respondJson(req, .ok, body, http_cfg.cors_origin);
        return;
    }

    if (std.mem.eql(u8, path, "/v1/traces") or
        std.mem.eql(u8, path, "/api/search") or
        std.mem.startsWith(u8, path, "/api/traces"))
    {
        stores.traces_mu.lockUncancelable(io);
        defer stores.traces_mu.unlock(io);
        try traces_mod.otlp.handleRequest(allocator, &stores.traces, req);
        return;
    }

    stores.logs_mu.lockUncancelable(io);
    defer stores.logs_mu.unlock(io);
    try logs_mod.server.handleRequest(allocator, io, &stores.logs, req);
}

fn buildSidecarStatusJson(allocator: Allocator, io: Io, stores: *Stores) ![]u8 {
    stores.logs_mu.lockUncancelable(io);
    const ls = stores.logs.stats();
    stores.logs_mu.unlock(io);

    stores.traces_mu.lockUncancelable(io);
    const ts = stores.traces.stats();
    stores.traces_mu.unlock(io);

    stores.metrics_mu.lockUncancelable(io);
    const ms = stores.metrics.stats();
    stores.metrics_mu.unlock(io);

    const fs = stores.forwarder.stats();
    const saved_pct: f64 = if (fs.received > 0)
        (@as(f64, @floatFromInt(fs.sampled_out)) / @as(f64, @floatFromInt(fs.received))) * 100.0
    else
        0.0;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var nb: [512]u8 = undefined;

    try out.appendSlice(allocator, try std.fmt.bufPrint(
        &nb,
        "{{\"mode\":\"sidecar\",\"logs\":{{\"entries\":{d},\"buffered\":{d},\"streams\":{d},\"compression\":{d:.2}}},\"traces\":{{\"traces\":{d},\"spans\":{d},\"buffered\":{d},\"compression\":{d:.2}}},\"metrics\":{{\"series\":{d},\"samples\":{d},\"compression\":{d:.2}}},\"forwarder\":{{\"enabled\":{s},\"endpoint\":",
        .{
            ls.flushed_entries,
            ls.buffered_entries,
            ls.stream_count,
            ls.compressionRatio(),
            ts.trace_count,
            ts.span_count,
            ts.buffered_spans,
            ts.compressionRatio(),
            ms.series_count,
            ms.sample_count,
            ms.compressionRatio(),
            if (fs.enabled) "true" else "false",
        },
    ));
    if (stores.forwarder.config.endpoint) |ep| {
        try logs_mod.server.appendJsonString(allocator, &out, ep);
    } else {
        try out.appendSlice(allocator, "null");
    }
    try out.appendSlice(allocator, try std.fmt.bufPrint(
        &nb,
        ",\"sample_ok\":{d:.3},\"always_on_error\":{s},\"received\":{d},\"forwarded\":{d},\"sampled_out\":{d},\"saved_pct\":{d:.1},\"error_bypassed\":{d},\"dropped_full\":{d},\"send_errors\":{d},\"bytes_received\":{d},\"bytes_forwarded\":{d},\"queue_depth\":{d}}}}}",
        .{
            stores.forwarder.config.sample_ok,
            if (stores.forwarder.config.always_on_error) "true" else "false",
            fs.received,
            fs.forwarded,
            fs.sampled_out,
            saved_pct,
            fs.error_bypassed,
            fs.dropped_full,
            fs.send_errors,
            fs.bytes_received,
            fs.bytes_forwarded,
            fs.queue_depth,
        },
    ));
    return out.toOwnedSlice(allocator);
}

fn buildCorrelateJson(allocator: Allocator, stores: *const Stores, raw_query: []const u8) ![]u8 {
    const ts_sec = try std.fmt.parseInt(i64, getParam(raw_query, "ts") orelse return error.MissingTs, 10);
    const win_sec = if (getParam(raw_query, "window")) |w| std.fmt.parseInt(i64, w, 10) catch 15 else 15;
    const svc_raw = getParam(raw_query, "service");
    var svc_decoded: ?[]u8 = null;
    defer if (svc_decoded) |sd| allocator.free(sd);
    if (svc_raw) |s| {
        if (s.len > 0) svc_decoded = try logs_mod.server.percentDecodeAlloc(allocator, s);
    }
    const svc: ?[]const u8 = svc_decoded;

    const start_s = ts_sec -| win_sec;
    const end_s = ts_sec +| win_sec;
    const start_ns: u64 = if (start_s > 0) @as(u64, @intCast(start_s)) *| 1_000_000_000 else 0;
    const end_ns: u64 = if (end_s > 0) @as(u64, @intCast(end_s)) *| 1_000_000_000 else std.math.maxInt(u64);

    const traces = try stores.traces.search(allocator, .{
        .service = svc,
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
        matchers_buf[0] = .{ .key = "app", .value = s, .op = .eq };
        break :blk matchers_buf[0..1];
    } else &.{};
    const lq: logs_mod.query.Query = .{
        .label_matchers = matchers,
        .line_filters = &.{},
    };
    var logs = try logs_mod.query.execute(allocator, &stores.logs, lq, .{
        .start_ts = start_s,
        .end_ts = end_s,
        .limit = 30,
    });
    defer logs.deinit(allocator);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var nb: [256]u8 = undefined;

    try out.appendSlice(allocator, "{\"traces\":[");
    for (traces, 0..) |h, i| {
        if (i > 0) try out.append(allocator, ',');
        const hex = traces_mod.span.formatHex(16, h.trace_id);
        try out.appendSlice(allocator, "{\"traceId\":\"");
        try out.appendSlice(allocator, &hex);
        try out.appendSlice(allocator, "\",\"rootService\":");
        try logs_mod.server.appendJsonString(allocator, &out, h.root_service);
        try out.appendSlice(allocator, ",\"rootName\":");
        try logs_mod.server.appendJsonString(allocator, &out, h.root_name);
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &nb,
            ",\"startNs\":{d},\"durationNs\":{d},\"spanCount\":{d},\"hasError\":{s}}}",
            .{ h.start_ns, h.duration_ns, h.span_count, if (h.has_error) "true" else "false" },
        ));
    }
    try out.appendSlice(allocator, "],\"logs\":[");
    for (logs.matches, 0..) |m, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nb, "{{\"ts\":{d},\"stream\":", .{m.ts}));
        try logs_mod.server.appendJsonString(allocator, &out, m.stream);
        try out.appendSlice(allocator, ",\"line\":");
        try logs_mod.server.appendJsonString(allocator, &out, m.line);
        try out.append(allocator, '}');
    }
    try out.appendSlice(allocator, "]}");
    return out.toOwnedSlice(allocator);
}

fn respondJson(
    req: *std.http.Server.Request,
    status: std.http.Status,
    body: []const u8,
    cors_origin: ?[]const u8,
) !void {
    if (cors_origin) |origin| {
        try req.respond(body, .{
            .status = status,
            .extra_headers = &.{
                .{ .name = "content-type", .value = "application/json; charset=utf-8" },
                .{ .name = "access-control-allow-origin", .value = origin },
            },
        });
    } else {
        try req.respond(body, .{
            .status = status,
            .extra_headers = &.{
                .{ .name = "content-type", .value = "application/json; charset=utf-8" },
            },
        });
    }
}

fn getParam(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (std.mem.indexOfScalar(u8, pair, '=')) |eq| {
            if (std.mem.eql(u8, pair[0..eq], name)) return pair[eq + 1 ..];
        }
    }
    return null;
}

fn cmdMcp(allocator: Allocator, io: Io, args: []const []const u8) !void {
    var dir_path: []const u8 = "./otelier_data";
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            i += 1;
            dir_path = args[i];
        }
    }
    _ = setUmask(0o077);
    var stores = try Stores.open(allocator, io, dir_path, .{});
    defer stores.deinit();
    try mcp_mod.serveStdio(allocator, io, .{
        .logs = &stores.logs,
        .traces = &stores.traces,
        .metrics = &stores.metrics,
    });
}

test "Host header validation and constant-time token comparison" {
    try std.testing.expect(isValidLoopbackHostHeader("127.0.0.1:4318"));
    try std.testing.expect(isValidLoopbackHostHeader("localhost:4318"));
    try std.testing.expect(isValidLoopbackHostHeader("LOCALHOST"));
    try std.testing.expect(isValidLoopbackHostHeader("[::1]:4318"));
    try std.testing.expect(!isValidLoopbackHostHeader("evil.example:4318"));
    try std.testing.expect(!isValidLoopbackHostHeader("127.0.0.1.evil.example"));
    try std.testing.expect(!isValidLoopbackHostHeader(""));

    try std.testing.expect(constantTimeEql("secret-token", "secret-token"));
    try std.testing.expect(!constantTimeEql("secret-token", "secret-tokeN"));
    try std.testing.expect(!constantTimeEql("secret-token", "short"));
}

test {
    _ = config_mod;
    _ = exec_mod;
    _ = fleet_mod;
    _ = forwarder_mod;
    _ = mcp_mod;
    _ = proxy_mod;
    _ = scrub_mod;
    _ = stores_mod;
    _ = supervisor_mod;
}
