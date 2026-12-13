const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const scrub_mod = @import("scrub.zig");

pub const Signal = enum {
    logs,
    traces,
    metrics,

    pub fn path(self: Signal) []const u8 {
        return switch (self) {
            .logs => "/v1/logs",
            .traces => "/v1/traces",
            .metrics => "/v1/metrics",
        };
    }
};

pub const HeaderSpec = struct {
    name: []const u8,
    value: []const u8,
};

pub const OwnedHeader = struct {
    name: []u8,
    value: []u8,

    pub fn deinit(self: OwnedHeader, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.value);
    }
};

fn isHeaderTokenChar(c: u8) bool {
    if ((c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9')) return true;
    return switch (c) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

pub fn isValidHeaderNameValue(name: []const u8, value: []const u8) bool {
    if (name.len == 0 or value.len == 0) return false;
    for (name) |c| {
        if (!isHeaderTokenChar(c)) return false;
    }
    for (value) |c| {
        if (c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

/// Parses `"Header-Name: value"` into a `HeaderSpec`.
/// If no `:` is present, treats the string as an `authorization` header value
/// for backwards compatibility (e.g. `"Bearer ..."`).
pub fn parseHeaderSpec(raw: []const u8) ?HeaderSpec {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;
    if (std.mem.indexOfScalar(u8, trimmed, ':')) |colon| {
        const name = std.mem.trim(u8, trimmed[0..colon], " \t");
        const val = std.mem.trim(u8, trimmed[colon + 1 ..], " \t");
        if (!isValidHeaderNameValue(name, val)) return null;
        return .{ .name = name, .value = val };
    }
    if (!isValidHeaderNameValue("authorization", trimmed)) return null;
    return .{ .name = "authorization", .value = trimmed };
}

pub const Config = struct {
    endpoint: ?[]const u8 = null,
    auth_header: ?[]const u8 = null,
    extra_headers: []const HeaderSpec = &.{},
    sample_ok: f64 = 1.0,
    always_on_error: bool = true,
    scrub_secrets: bool = false,
    scrub_options: scrub_mod.ScrubOptions = .{},
    forward_logs: bool = true,
    forward_traces: bool = true,
    forward_metrics: bool = true,
    max_queue: usize = 256,
    max_queue_bytes: usize = 16 * 1024 * 1024,
};

pub const Stats = struct {
    enabled: bool = false,
    received: u64 = 0,
    forwarded: u64 = 0,
    sampled_out: u64 = 0,
    error_bypassed: u64 = 0,
    dropped_full: u64 = 0,
    send_errors: u64 = 0,
    bytes_received: u64 = 0,
    bytes_forwarded: u64 = 0,
    queue_depth: usize = 0,
};

pub const TargetSpec = struct {
    url: []const u8,
    auth_header: ?[]const u8 = null,
    headers: []const HeaderSpec = &.{},
    forward_logs: bool = true,
    forward_traces: bool = true,
    forward_metrics: bool = true,
    on_error_only: bool = false,
};

const OwnedTarget = struct {
    url: []u8,
    auth_header: ?[]u8 = null,
    headers: []OwnedHeader = &.{},
    forward_logs: bool = true,
    forward_traces: bool = true,
    forward_metrics: bool = true,
    on_error_only: bool = false,

    fn matchesSignal(self: OwnedTarget, signal: Signal) bool {
        return switch (signal) {
            .logs => self.forward_logs,
            .traces => self.forward_traces,
            .metrics => self.forward_metrics,
        };
    }

    fn matches(self: OwnedTarget, signal: Signal, has_error: bool) bool {
        if (!self.matchesSignal(signal)) return false;
        if (self.on_error_only and !has_error) return false;
        return true;
    }

    fn deinit(self: OwnedTarget, allocator: Allocator) void {
        allocator.free(self.url);
        if (self.auth_header) |ah| allocator.free(ah);
        for (self.headers) |h| h.deinit(allocator);
        if (self.headers.len > 0) allocator.free(self.headers);
    }
};

const Job = struct {
    signal: Signal,
    content_type: []u8,
    body: []u8,
    has_error: bool = false,
};

pub const Forwarder = struct {
    allocator: Allocator,
    io: Io,
    config: Config,

    mu: Io.Mutex = .init,
    cond: Io.Condition = .init,
    queue: std.ArrayList(Job) = .empty,
    queue_bytes: usize = 0,
    stopping: bool = false,
    worker: ?std.Thread = null,
    prng: std.Random.DefaultPrng,
    endpoint_owned: ?[]u8 = null,
    auth_header_owned: ?[]u8 = null,
    scrub_prefixes_owned: []scrub_mod.OwnedPrefixRule = &.{},
    scrub_prefix_views: []scrub_mod.PrefixRule = &.{},
    targets: std.ArrayList(OwnedTarget) = .empty,

    received: u64 = 0,
    forwarded: u64 = 0,
    sampled_out: u64 = 0,
    error_bypassed: u64 = 0,
    dropped_full: u64 = 0,
    send_errors: u64 = 0,
    bytes_received: u64 = 0,
    bytes_forwarded: u64 = 0,

    pub fn init(allocator: Allocator, io: Io, config: Config) Forwarder {
        var cfg = config;
        if (cfg.endpoint) |ep| {
            cfg.endpoint = std.mem.trimEnd(u8, ep, "/");
            if (cfg.endpoint.?.len == 0) cfg.endpoint = null;
        }
        cfg.sample_ok = std.math.clamp(cfg.sample_ok, 0.0, 1.0);
        const ns_u96: u96 = @bitCast(Io.Timestamp.now(io, .real).toNanoseconds());
        const seed: u64 = @truncate(ns_u96 ^ (ns_u96 >> 32) ^ 0x07e1_f00d_51de_ca45);
        return .{
            .allocator = allocator,
            .io = io,
            .config = cfg,
            .prng = .init(seed),
        };
    }

    pub fn start(self: *Forwarder) !void {
        if (self.worker != null) return;
        self.worker = try std.Thread.spawn(.{}, workerLoop, .{self});
    }

    pub fn configureTargets(
        self: *Forwarder,
        sample_ok: f64,
        always_on_error: bool,
        scrub_secrets: bool,
        specs: []const TargetSpec,
    ) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.config.sample_ok = std.math.clamp(sample_ok, 0.0, 1.0);
        self.config.always_on_error = always_on_error;
        self.config.scrub_secrets = scrub_secrets;

        if (specs.len > 0) {
            var next_targets: std.ArrayList(OwnedTarget) = .empty;
            for (specs) |sp| {
                const ep = std.mem.trimEnd(u8, sp.url, "/");
                if (ep.len == 0) continue;
                const url_copy = self.allocator.dupe(u8, ep) catch continue;
                const auth_copy: ?[]u8 = if (sp.auth_header) |ah|
                    (if (isValidHeaderNameValue("authorization", ah)) (self.allocator.dupe(u8, ah) catch null) else null)
                else
                    null;
                var hdrs: std.ArrayList(OwnedHeader) = .empty;
                for (sp.headers) |h| {
                    if (!isValidHeaderNameValue(h.name, h.value)) continue;
                    const nk = self.allocator.dupe(u8, h.name) catch continue;
                    const nv = self.allocator.dupe(u8, h.value) catch {
                        self.allocator.free(nk);
                        continue;
                    };
                    hdrs.append(self.allocator, .{ .name = nk, .value = nv }) catch {
                        self.allocator.free(nk);
                        self.allocator.free(nv);
                    };
                }
                const owned_hdrs: []OwnedHeader = hdrs.toOwnedSlice(self.allocator) catch blk: {
                    for (hdrs.items) |h| h.deinit(self.allocator);
                    hdrs.deinit(self.allocator);
                    break :blk &.{};
                };
                next_targets.append(self.allocator, .{
                    .url = url_copy,
                    .auth_header = auth_copy,
                    .headers = owned_hdrs,
                    .forward_logs = sp.forward_logs,
                    .forward_traces = sp.forward_traces,
                    .forward_metrics = sp.forward_metrics,
                    .on_error_only = sp.on_error_only,
                }) catch {
                    self.allocator.free(url_copy);
                    if (auth_copy) |a| self.allocator.free(a);
                    for (owned_hdrs) |h| h.deinit(self.allocator);
                    if (owned_hdrs.len > 0) self.allocator.free(owned_hdrs);
                };
            }
            if (next_targets.items.len > 0) {
                for (self.targets.items) |t| t.deinit(self.allocator);
                self.targets.deinit(self.allocator);
                self.targets = next_targets;

                // Mirror primary target onto config.endpoint / auth_header for status introspection
                if (self.allocator.dupe(u8, self.targets.items[0].url)) |copy| {
                    if (self.endpoint_owned) |old| self.allocator.free(old);
                    self.endpoint_owned = copy;
                    self.config.endpoint = copy;
                } else |_| {}
                if (self.targets.items[0].auth_header) |ah| {
                    if (self.allocator.dupe(u8, ah)) |copy| {
                        if (self.auth_header_owned) |old| self.allocator.free(old);
                        self.auth_header_owned = copy;
                        self.config.auth_header = copy;
                    } else |_| {}
                } else {
                    if (self.auth_header_owned) |old| {
                        self.allocator.free(old);
                        self.auth_header_owned = null;
                    }
                    self.config.auth_header = null;
                }
            } else {
                next_targets.deinit(self.allocator);
            }
        }
    }

    pub fn setScrubOptions(
        self: *Forwarder,
        enabled: bool,
        bearer: bool,
        aws: bool,
        defaults: bool,
        rules: []const scrub_mod.PrefixRule,
    ) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        self.config.scrub_secrets = enabled;
        self.config.scrub_options.bearer = bearer;
        self.config.scrub_options.aws = aws;
        self.config.scrub_options.defaults = defaults;

        for (self.scrub_prefixes_owned) |r| r.deinit(self.allocator);
        if (self.scrub_prefixes_owned.len > 0) self.allocator.free(self.scrub_prefixes_owned);
        if (self.scrub_prefix_views.len > 0) self.allocator.free(self.scrub_prefix_views);
        self.scrub_prefixes_owned = &.{};
        self.scrub_prefix_views = &.{};
        self.config.scrub_options.custom_prefixes = &.{};

        if (rules.len == 0) return;

        var owned_list: std.ArrayList(scrub_mod.OwnedPrefixRule) = .empty;
        for (rules) |r| {
            if (r.prefix.len == 0) continue;
            const p = self.allocator.dupe(u8, r.prefix) catch continue;
            const rep = self.allocator.dupe(u8, r.replacement) catch {
                self.allocator.free(p);
                continue;
            };
            owned_list.append(self.allocator, .{
                .prefix = p,
                .replacement = rep,
                .min_len = r.min_len,
            }) catch {
                self.allocator.free(p);
                self.allocator.free(rep);
            };
        }
        const owned_slice: []scrub_mod.OwnedPrefixRule = owned_list.toOwnedSlice(self.allocator) catch {
            for (owned_list.items) |r| r.deinit(self.allocator);
            owned_list.deinit(self.allocator);
            return;
        };
        const views = self.allocator.alloc(scrub_mod.PrefixRule, owned_slice.len) catch {
            for (owned_slice) |r| r.deinit(self.allocator);
            self.allocator.free(owned_slice);
            return;
        };
        for (owned_slice, 0..) |r, idx| {
            views[idx] = .{
                .prefix = r.prefix,
                .replacement = r.replacement,
                .min_len = r.min_len,
            };
        }
        self.scrub_prefixes_owned = owned_slice;
        self.scrub_prefix_views = views;
        self.config.scrub_options.custom_prefixes = views;
    }

    pub fn targetCount(self: *Forwarder) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.targets.items.len > 0) return self.targets.items.len;
        return if (self.config.endpoint != null) 1 else 0;
    }

    pub fn stop(self: *Forwarder) void {
        if (self.worker) |t| {
            self.mu.lockUncancelable(self.io);
            self.stopping = true;
            self.cond.broadcast(self.io);
            self.mu.unlock(self.io);
            t.join();
            self.worker = null;
        }
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.queue.items) |job| {
            self.allocator.free(job.content_type);
            self.allocator.free(job.body);
        }
        self.queue.deinit(self.allocator);
        self.queue = .empty;
        self.queue_bytes = 0;
        if (self.endpoint_owned) |ep| {
            self.allocator.free(ep);
            self.endpoint_owned = null;
        }
        if (self.auth_header_owned) |ah| {
            self.allocator.free(ah);
            self.auth_header_owned = null;
        }
        for (self.scrub_prefixes_owned) |r| r.deinit(self.allocator);
        if (self.scrub_prefixes_owned.len > 0) self.allocator.free(self.scrub_prefixes_owned);
        if (self.scrub_prefix_views.len > 0) self.allocator.free(self.scrub_prefix_views);
        self.scrub_prefixes_owned = &.{};
        self.scrub_prefix_views = &.{};
        self.config.scrub_options.custom_prefixes = &.{};
        for (self.targets.items) |t| t.deinit(self.allocator);
        self.targets.deinit(self.allocator);
        self.targets = .empty;
    }

    pub fn isEnabled(self: *const Forwarder) bool {
        return self.targets.items.len > 0 or self.config.endpoint != null;
    }

    fn hasMatchingTargetLocked(self: *const Forwarder, signal: Signal, has_error: bool) bool {
        if (self.targets.items.len > 0) {
            for (self.targets.items) |t| {
                if (t.matches(signal, has_error)) return true;
            }
            return false;
        }
        if (self.config.endpoint == null) return false;
        return switch (signal) {
            .logs => self.config.forward_logs,
            .traces => self.config.forward_traces,
            .metrics => self.config.forward_metrics,
        };
    }

    /// Returns `true` if sampled out by tail sampling, `false` otherwise.
    pub fn enqueue(
        self: *Forwarder,
        signal: Signal,
        content_type: []const u8,
        body: []const u8,
        has_error: bool,
    ) bool {
        return self.enqueueWithScrub(signal, content_type, body, has_error, false);
    }

    /// Enqueues a payload already scrubbed by the caller (e.g. pre-ingest scrubbing in main.zig).
    pub fn enqueuePreScrubbed(
        self: *Forwarder,
        signal: Signal,
        content_type: []const u8,
        body: []const u8,
        has_error: bool,
    ) bool {
        return self.enqueueWithScrub(signal, content_type, body, has_error, true);
    }

    fn enqueueWithScrub(
        self: *Forwarder,
        signal: Signal,
        content_type: []const u8,
        body: []const u8,
        has_error: bool,
        pre_scrubbed: bool,
    ) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        if (self.targets.items.len == 0 and self.config.endpoint == null) return false;
        if (!self.hasMatchingTargetLocked(signal, has_error)) return false;

        self.received += 1;
        self.bytes_received += body.len;

        const effective_sample_ok = self.config.sample_ok;

        // Tail-sampling / on-error bypass for logs and traces; metrics always forward
        if (signal != .metrics) {
            if (has_error and self.config.always_on_error) {
                if (effective_sample_ok < 1.0) {
                    self.error_bypassed += 1;
                }
            } else if (effective_sample_ok < 1.0) {
                const r = self.prng.random().float(f64);
                if (r >= effective_sample_ok) {
                    self.sampled_out += 1;
                    return true;
                }
            }
        }

        if (self.queue.items.len >= self.config.max_queue or
            self.queue_bytes + body.len > self.config.max_queue_bytes)
        {
            self.dropped_full += 1;
            return false;
        }

        const ct_copy = self.allocator.dupe(u8, content_type) catch {
            self.dropped_full += 1;
            return false;
        };
        const is_proto = std.mem.indexOf(u8, content_type, "protobuf") != null;
        const body_copy = (if (self.config.scrub_secrets and !pre_scrubbed) blk: {
            if (is_proto) {
                const proto_sig: scrub_mod.Signal = switch (signal) {
                    .logs => .logs,
                    .traces => .traces,
                    .metrics => .metrics,
                };
                break :blk scrub_mod.scrubProtobufAllocWithOptions(self.allocator, proto_sig, body, self.config.scrub_options);
            }
            break :blk scrub_mod.scrubAllocWithOptions(self.allocator, body, self.config.scrub_options);
        } else self.allocator.dupe(u8, body)) catch {
            self.allocator.free(ct_copy);
            self.dropped_full += 1;
            return false;
        };
        self.queue.append(self.allocator, .{
            .signal = signal,
            .content_type = ct_copy,
            .body = body_copy,
            .has_error = has_error,
        }) catch {
            self.allocator.free(ct_copy);
            self.allocator.free(body_copy);
            self.dropped_full += 1;
            return false;
        };
        self.queue_bytes += body_copy.len;
        self.cond.signal(self.io);
        return false;
    }

    pub fn stats(self: *Forwarder) Stats {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return .{
            .enabled = self.targets.items.len > 0 or self.config.endpoint != null,
            .received = self.received,
            .forwarded = self.forwarded,
            .sampled_out = self.sampled_out,
            .error_bypassed = self.error_bypassed,
            .dropped_full = self.dropped_full,
            .send_errors = self.send_errors,
            .bytes_received = self.bytes_received,
            .bytes_forwarded = self.bytes_forwarded,
            .queue_depth = self.queue.items.len,
        };
    }

    fn workerLoop(self: *Forwarder) void {
        var client: std.http.Client = .{
            .allocator = self.allocator,
            .io = self.io,
        };
        defer client.deinit();

        while (true) {
            const job: Job = blk: {
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                while (self.queue.items.len == 0 and !self.stopping) {
                    self.cond.waitUncancelable(self.io, &self.mu);
                }
                if (self.queue.items.len == 0 and self.stopping) return;
                const j = self.queue.orderedRemove(0);
                self.queue_bytes -= j.body.len;
                break :blk j;
            };
            defer {
                self.allocator.free(job.content_type);
                self.allocator.free(job.body);
            }

            const ok = self.sendJob(&client, job);
            self.mu.lockUncancelable(self.io);
            if (ok) {
                self.forwarded += 1;
                self.bytes_forwarded += job.body.len;
            } else {
                self.send_errors += 1;
            }
            self.mu.unlock(self.io);
        }
    }

    fn sendToEndpoint(
        self: *Forwarder,
        client: *std.http.Client,
        base: []const u8,
        auth_header: ?[]const u8,
        headers: []const OwnedHeader,
        job: Job,
    ) bool {
        const url = std.fmt.allocPrint(self.allocator, "{s}{s}", .{ base, job.signal.path() }) catch return false;
        defer self.allocator.free(url);

        var extra_buf: [16]std.http.Header = undefined;
        var extra_len: usize = 0;
        if (auth_header) |ah| {
            extra_buf[extra_len] = .{ .name = "authorization", .value = ah };
            extra_len += 1;
        }
        for (headers) |h| {
            if (extra_len >= extra_buf.len) break;
            extra_buf[extra_len] = .{ .name = h.name, .value = h.value };
            extra_len += 1;
        }

        var attempt: u8 = 0;
        while (attempt < 2) : (attempt += 1) {
            const res = client.fetch(.{
                .location = .{ .url = url },
                .method = .POST,
                .payload = job.body,
                .headers = .{
                    .content_type = .{ .override = job.content_type },
                },
                .extra_headers = extra_buf[0..extra_len],
            }) catch continue;
            if (@intFromEnum(res.status) >= 200 and @intFromEnum(res.status) < 300) return true;
        }
        return false;
    }

    fn cloneHeaders(allocator: Allocator, src: anytype) []OwnedHeader {
        if (src.len == 0) return &.{};
        var list: std.ArrayList(OwnedHeader) = .empty;
        for (src) |h| {
            const nk = allocator.dupe(u8, h.name) catch continue;
            const nv = allocator.dupe(u8, h.value) catch {
                allocator.free(nk);
                continue;
            };
            list.append(allocator, .{ .name = nk, .value = nv }) catch {
                allocator.free(nk);
                allocator.free(nv);
            };
        }
        return list.toOwnedSlice(allocator) catch blk: {
            for (list.items) |h| h.deinit(allocator);
            list.deinit(allocator);
            break :blk &.{};
        };
    }

    fn sendJob(self: *Forwarder, client: *std.http.Client, job: Job) bool {
        const TargetSnap = struct { url: []u8, auth: ?[]u8, headers: []OwnedHeader };
        var snaps: std.ArrayList(TargetSnap) = .empty;
        defer {
            for (snaps.items) |s| {
                self.allocator.free(s.url);
                if (s.auth) |a| self.allocator.free(a);
                for (s.headers) |h| h.deinit(self.allocator);
                if (s.headers.len > 0) self.allocator.free(s.headers);
            }
            snaps.deinit(self.allocator);
        }

        self.mu.lockUncancelable(self.io);
        if (self.targets.items.len > 0) {
            for (self.targets.items) |t| {
                if (!t.matches(job.signal, job.has_error)) continue;
                const u = self.allocator.dupe(u8, t.url) catch continue;
                const a: ?[]u8 = if (t.auth_header) |ah| (self.allocator.dupe(u8, ah) catch null) else null;
                const hdrs = cloneHeaders(self.allocator, t.headers);
                snaps.append(self.allocator, .{ .url = u, .auth = a, .headers = hdrs }) catch {
                    self.allocator.free(u);
                    if (a) |aa| self.allocator.free(aa);
                    for (hdrs) |h| h.deinit(self.allocator);
                    if (hdrs.len > 0) self.allocator.free(hdrs);
                };
            }
        } else if (self.config.endpoint) |ep| {
            if (self.allocator.dupe(u8, ep)) |u| {
                const a: ?[]u8 = if (self.config.auth_header) |ah| (self.allocator.dupe(u8, ah) catch null) else null;
                const hdrs = cloneHeaders(self.allocator, self.config.extra_headers);
                snaps.append(self.allocator, .{ .url = u, .auth = a, .headers = hdrs }) catch {
                    self.allocator.free(u);
                    if (a) |aa| self.allocator.free(aa);
                    for (hdrs) |h| h.deinit(self.allocator);
                    if (hdrs.len > 0) self.allocator.free(hdrs);
                };
            } else |_| {}
        }
        self.mu.unlock(self.io);

        if (snaps.items.len == 0) return false;
        var all_ok = true;
        for (snaps.items) |s| {
            if (!self.sendToEndpoint(client, s.url, s.auth, s.headers, job)) {
                all_ok = false;
            }
        }
        return all_ok;
    }
};

pub fn detectLogError(body: []const u8) bool {
    if (std.mem.indexOf(u8, body, "ERROR") != null) return true;
    if (std.mem.indexOf(u8, body, "FATAL") != null) return true;
    if (std.mem.indexOf(u8, body, "\"severityText\":\"error\"") != null) return true;
    if (std.mem.indexOf(u8, body, "\"severityNumber\":17") != null) return true;
    if (std.mem.indexOf(u8, body, "\"severityNumber\":18") != null) return true;
    if (std.mem.indexOf(u8, body, "\"severityNumber\":19") != null) return true;
    if (std.mem.indexOf(u8, body, "\"severityNumber\":20") != null) return true;
    if (std.mem.indexOf(u8, body, "\"severityNumber\":21") != null) return true;
    return false;
}

pub fn detectTraceError(body: []const u8) bool {
    if (std.mem.indexOf(u8, body, "STATUS_CODE_ERROR") != null) return true;
    if (std.mem.indexOf(u8, body, "\"code\":2") != null) return true;
    if (std.mem.indexOf(u8, body, "\"code\": 2") != null) return true;
    return false;
}

test "forwarder tail-sampling keeps errors and samples healthy" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var fwd = Forwarder.init(alloc, io, .{
        .endpoint = "http://127.0.0.1:19999",
        .sample_ok = 0.0,
        .always_on_error = true,
        .max_queue = 8,
    });
    defer fwd.stop();

    // Healthy trace should be sampled out when sample_ok = 0.0
    try std.testing.expect(fwd.enqueue(.traces, "application/json", "{\"resourceSpans\":[]}", false));
    // Error trace should bypass sampling
    try std.testing.expect(!fwd.enqueue(.traces, "application/json", "{\"resourceSpans\":[{\"status\":{\"code\":2}}]}", true));
    // Metrics always bypass trace/log sampling
    try std.testing.expect(!fwd.enqueue(.metrics, "application/json", "{\"resourceMetrics\":[]}", false));

    const st = fwd.stats();
    try std.testing.expectEqual(@as(u64, 3), st.received);
    try std.testing.expectEqual(@as(u64, 1), st.sampled_out);
    try std.testing.expectEqual(@as(u64, 1), st.error_bypassed);
    try std.testing.expectEqual(@as(usize, 2), st.queue_depth);
}

test "forwarder drops cleanly when queue is full" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var fwd = Forwarder.init(alloc, io, .{
        .endpoint = "http://127.0.0.1:19999",
        .sample_ok = 1.0,
        .max_queue = 2,
    });
    defer fwd.stop();

    _ = fwd.enqueue(.logs, "application/json", "a", false);
    _ = fwd.enqueue(.logs, "application/json", "b", false);
    _ = fwd.enqueue(.logs, "application/json", "c", false);

    const st = fwd.stats();
    try std.testing.expectEqual(@as(usize, 2), st.queue_depth);
    try std.testing.expectEqual(@as(u64, 1), st.dropped_full);
}

test "error detection helpers" {
    try std.testing.expect(detectLogError("{\"body\":{\"stringValue\":\"ERROR timeout\"}}"));
    try std.testing.expect(!detectLogError("{\"body\":{\"stringValue\":\"INFO ok\"}}"));
    try std.testing.expect(detectTraceError("{\"status\":{\"code\":2}}"));
    try std.testing.expect(detectTraceError("{\"status\":{\"code\":\"STATUS_CODE_ERROR\"}}"));
    try std.testing.expect(!detectTraceError("{\"status\":{\"code\":1}}"));
}

test "forwarder multi-target routing filters by signal and on_error_only" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var fwd = Forwarder.init(alloc, io, .{ .sample_ok = 1.0, .max_queue = 8 });
    defer fwd.stop();

    const specs = [_]TargetSpec{
        .{
            .url = "http://127.0.0.1:19991",
            .auth_header = "Bearer err_only_key",
            .forward_logs = false,
            .forward_traces = true,
            .forward_metrics = false,
            .on_error_only = true,
        },
    };
    fwd.configureTargets(1.0, true, false, &specs);
    try std.testing.expectEqual(@as(usize, 1), fwd.targetCount());

    // Healthy trace does not match on_error_only target
    _ = fwd.enqueue(.traces, "application/json", "{\"resourceSpans\":[]}", false);
    // Error log does not match traces-only target
    _ = fwd.enqueue(.logs, "application/json", "{\"resourceLogs\":[]}", true);
    // Error trace DOES match
    _ = fwd.enqueue(.traces, "application/json", "{\"resourceSpans\":[{\"status\":{\"code\":2}}]}", true);

    const st = fwd.stats();
    try std.testing.expectEqual(@as(u64, 1), st.received);
    try std.testing.expectEqual(@as(usize, 1), st.queue_depth);
}

test "parseHeaderSpec and isValidHeaderNameValue handle key:value, legacy bearer, and reject CRLF" {
    const h1 = parseHeaderSpec("X-API-Key: local_secret_123").?;
    try std.testing.expectEqualStrings("X-API-Key", h1.name);
    try std.testing.expectEqualStrings("local_secret_123", h1.value);

    const h2 = parseHeaderSpec("X-Scope-OrgID: tenant:sub").?;
    try std.testing.expectEqualStrings("X-Scope-OrgID", h2.name);
    try std.testing.expectEqualStrings("tenant:sub", h2.value);

    const h3 = parseHeaderSpec("Bearer legacy_token").?;
    try std.testing.expectEqualStrings("authorization", h3.name);
    try std.testing.expectEqualStrings("Bearer legacy_token", h3.value);

    try std.testing.expect(parseHeaderSpec("   ") == null);
    try std.testing.expect(parseHeaderSpec(":empty_name") == null);
    try std.testing.expect(parseHeaderSpec("Bad Name: val") == null);
    try std.testing.expect(!isValidHeaderNameValue("X-Test", "val\r\nInjected: 1"));
    try std.testing.expect(!isValidHeaderNameValue("X-Test\n", "val"));
    try std.testing.expect(!isValidHeaderNameValue("X-Test", "val\x00"));
}

test "forwarder preserves custom headers on targets" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var fwd = Forwarder.init(alloc, io, .{ .sample_ok = 1.0, .max_queue = 8 });
    defer fwd.stop();

    const hdrs = [_]HeaderSpec{
        .{ .name = "X-Scope-OrgID", .value = "agents" },
        .{ .name = "X-Custom", .value = "v1" },
    };
    const specs = [_]TargetSpec{
        .{
            .url = "http://127.0.0.1:19992",
            .headers = &hdrs,
        },
    };
    fwd.configureTargets(1.0, true, false, &specs);
    try std.testing.expectEqual(@as(usize, 1), fwd.targetCount());
    try std.testing.expectEqual(@as(usize, 2), fwd.targets.items[0].headers.len);
    try std.testing.expectEqualStrings("X-Scope-OrgID", fwd.targets.items[0].headers[0].name);
    try std.testing.expectEqualStrings("agents", fwd.targets.items[0].headers[0].value);
}

test "forwarder enqueue scrubs both JSON and Protobuf payloads" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var fwd = Forwarder.init(alloc, io, .{
        .endpoint = "http://127.0.0.1:19999",
        .sample_ok = 1.0,
        .scrub_secrets = true,
        .max_queue = 8,
    });
    defer fwd.stop();

    // LogsData -> ResourceLogs(1) -> ScopeLogs(2) -> LogRecord(2) -> body AnyValue(5) -> string_value(1)
    const proto_payload = "\x0a\x23\x12\x21\x12\x1f\x2a\x1d\x0a\x1b" ++ "secret sk-proj-1234567890ab";
    _ = fwd.enqueue(.logs, "application/x-protobuf", proto_payload, false);

    try std.testing.expectEqual(@as(usize, 1), fwd.queue.items.len);
    const queued = fwd.queue.items[0].body;
    try std.testing.expect(std.mem.indexOf(u8, queued, "sk-proj-1234567890ab") == null);
    try std.testing.expect(std.mem.indexOf(u8, queued, "[REDACTED_KEY]") != null);
}
