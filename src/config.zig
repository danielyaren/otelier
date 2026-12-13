const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const forwarder_mod = @import("forwarder.zig");
const scrub_mod = @import("scrub.zig");
const HeaderSpec = forwarder_mod.HeaderSpec;
const TargetSpec = forwarder_mod.TargetSpec;

pub const ScrubConfig = struct {
    present: bool = false,
    enabled: ?bool = null,
    bearer: bool = true,
    aws: bool = true,
    defaults: bool = true,
    prefixes: []scrub_mod.OwnedPrefixRule = &.{},

    pub fn deinit(self: *ScrubConfig, allocator: Allocator) void {
        for (self.prefixes) |p| p.deinit(allocator);
        if (self.prefixes.len > 0) allocator.free(self.prefixes);
        self.prefixes = &.{};
    }
};

pub const LoadedTarget = struct {
    url: []u8,
    auth_header: ?[]u8 = null,
    headers: []forwarder_mod.OwnedHeader = &.{},
    forward_logs: bool = true,
    forward_traces: bool = true,
    forward_metrics: bool = true,
    on_error_only: bool = false,

    pub fn deinit(self: LoadedTarget, allocator: Allocator) void {
        allocator.free(self.url);
        if (self.auth_header) |a| allocator.free(a);
        for (self.headers) |h| h.deinit(allocator);
        if (self.headers.len > 0) allocator.free(self.headers);
    }
};

pub const LoadedConfig = struct {
    sample_ok: ?f64 = null,
    always_on_error: ?bool = null,
    scrub_secrets: ?bool = null,
    scrub: ScrubConfig = .{},
    max_mb: ?u64 = null,
    ttl_sec: ?i64 = null,
    targets: []LoadedTarget = &.{},

    pub fn deinit(self: *LoadedConfig, allocator: Allocator) void {
        self.scrub.deinit(allocator);
        for (self.targets) |t| t.deinit(allocator);
        if (self.targets.len > 0) allocator.free(self.targets);
        self.targets = &.{};
    }

    pub fn applyToForwarder(
        self: *const LoadedConfig,
        allocator: Allocator,
        fwd: *forwarder_mod.Forwarder,
        fallback_sample_ok: f64,
        fallback_always_on_error: bool,
        fallback_scrub_secrets: bool,
    ) !void {
        if (self.targets.len == 0) return;

        var specs: std.ArrayList(TargetSpec) = .empty;
        defer {
            for (specs.items) |sp| {
                if (sp.headers.len > 0) allocator.free(sp.headers);
            }
            specs.deinit(allocator);
        }

        for (self.targets) |t| {
            var hs: []HeaderSpec = &.{};
            if (t.headers.len > 0) {
                const buf = try allocator.alloc(HeaderSpec, t.headers.len);
                for (t.headers, 0..) |h, idx| {
                    buf[idx] = .{ .name = h.name, .value = h.value };
                }
                hs = buf;
            }
            try specs.append(allocator, .{
                .url = t.url,
                .auth_header = t.auth_header,
                .headers = hs,
                .forward_logs = t.forward_logs,
                .forward_traces = t.forward_traces,
                .forward_metrics = t.forward_metrics,
                .on_error_only = t.on_error_only,
            });
        }

        fwd.configureTargets(
            self.sample_ok orelse fallback_sample_ok,
            self.always_on_error orelse fallback_always_on_error,
            self.scrub_secrets orelse fallback_scrub_secrets,
            specs.items,
        );
    }
};

pub fn loadFile(allocator: Allocator, io: Io, path: []const u8) !LoadedConfig {
    const raw = try Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
    defer allocator.free(raw);
    return try parseJson(allocator, raw);
}

pub fn parseJson(allocator: Allocator, raw: []const u8) !LoadedConfig {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidConfig;
    const root = parsed.value.object;

    var cfg: LoadedConfig = .{};
    errdefer cfg.deinit(allocator);

    if (root.get("sample_ok")) |v| {
        cfg.sample_ok = switch (v) {
            .float => |f| f,
            .integer => |n| @floatFromInt(n),
            else => null,
        };
    }
    if (root.get("always_on_error")) |v| {
        if (v == .bool) cfg.always_on_error = v.bool;
    }
    if (root.get("scrub_secrets")) |v| {
        if (v == .bool) cfg.scrub_secrets = v.bool;
    }
    if (root.get("scrub")) |sv| {
        if (sv == .object) {
            const sobj = sv.object;
            cfg.scrub.present = true;
            if (sobj.get("enabled")) |v| {
                if (v == .bool) cfg.scrub.enabled = v.bool;
            }
            if (sobj.get("bearer")) |v| {
                if (v == .bool) cfg.scrub.bearer = v.bool;
            }
            if (sobj.get("aws")) |v| {
                if (v == .bool) cfg.scrub.aws = v.bool;
            }
            if (sobj.get("defaults")) |v| {
                if (v == .bool) cfg.scrub.defaults = v.bool;
            }
            if (sobj.get("prefixes")) |pv| {
                if (pv == .array) {
                    var rules: std.ArrayList(scrub_mod.OwnedPrefixRule) = .empty;
                    errdefer {
                        for (rules.items) |r| r.deinit(allocator);
                        rules.deinit(allocator);
                    }
                    for (pv.array.items) |item| {
                        if (item == .string and item.string.len > 0) {
                            const p = try allocator.dupe(u8, item.string);
                            errdefer allocator.free(p);
                            const rep = try allocator.dupe(u8, "[REDACTED]");
                            try rules.append(allocator, .{ .prefix = p, .replacement = rep, .min_len = 12 });
                        } else if (item == .object) {
                            const robj = item.object;
                            const pval = robj.get("prefix") orelse continue;
                            if (pval != .string or pval.string.len == 0) continue;
                            const rep_str = if (robj.get("replacement")) |rv|
                                (if (rv == .string and rv.string.len > 0) rv.string else "[REDACTED]")
                            else
                                "[REDACTED]";
                            const min_len: usize = if (robj.get("min_len")) |mv|
                                (if (mv == .integer and mv.integer >= 1) @intCast(mv.integer) else 12)
                            else
                                12;
                            const p = try allocator.dupe(u8, pval.string);
                            errdefer allocator.free(p);
                            const rep = try allocator.dupe(u8, rep_str);
                            try rules.append(allocator, .{ .prefix = p, .replacement = rep, .min_len = min_len });
                        }
                    }
                    cfg.scrub.prefixes = try rules.toOwnedSlice(allocator);
                }
            }
            if (cfg.scrub_secrets == null) {
                cfg.scrub_secrets = cfg.scrub.enabled orelse true;
            }
        }
    }
    if (root.get("max_mb")) |v| {
        if (v == .integer and v.integer >= 0) cfg.max_mb = @intCast(v.integer);
    }
    if (root.get("ttl")) |v| {
        if (v == .integer and v.integer >= 0) cfg.ttl_sec = v.integer;
    }

    if (root.get("targets")) |tv| {
        if (tv != .array) return error.InvalidConfig;
        var targets: std.ArrayList(LoadedTarget) = .empty;
        errdefer {
            for (targets.items) |t| t.deinit(allocator);
            targets.deinit(allocator);
        }

        for (tv.array.items) |item| {
            if (item != .object) continue;
            const obj = item.object;
            const url_val = obj.get("url") orelse continue;
            if (url_val != .string or url_val.string.len == 0) continue;

            var lt: LoadedTarget = .{
                .url = try allocator.dupe(u8, url_val.string),
            };
            errdefer lt.deinit(allocator);

            if (obj.get("auth_header")) |av| {
                if (av == .string and av.string.len > 0) {
                    lt.auth_header = try allocator.dupe(u8, av.string);
                }
            }
            if (obj.get("on_error_only")) |ov| {
                if (ov == .bool) lt.on_error_only = ov.bool;
            }
            if (obj.get("signals")) |sv| {
                if (sv == .array) {
                    lt.forward_logs = false;
                    lt.forward_traces = false;
                    lt.forward_metrics = false;
                    for (sv.array.items) |sig| {
                        if (sig != .string) continue;
                        if (std.mem.eql(u8, sig.string, "logs")) lt.forward_logs = true;
                        if (std.mem.eql(u8, sig.string, "traces")) lt.forward_traces = true;
                        if (std.mem.eql(u8, sig.string, "metrics")) lt.forward_metrics = true;
                    }
                }
            }
            if (obj.get("headers")) |hv| {
                if (hv == .object) {
                    var hdrs: std.ArrayList(forwarder_mod.OwnedHeader) = .empty;
                    errdefer {
                        for (hdrs.items) |h| h.deinit(allocator);
                        hdrs.deinit(allocator);
                    }
                    var it = hv.object.iterator();
                    while (it.next()) |entry| {
                        if (entry.value_ptr.* != .string) continue;
                        const k = entry.key_ptr.*;
                        const v = entry.value_ptr.*.string;
                        if (k.len == 0 or v.len == 0) continue;
                        if (!forwarder_mod.isValidHeaderNameValue(k, v)) continue;
                        const nk = try allocator.dupe(u8, k);
                        errdefer allocator.free(nk);
                        const nv = try allocator.dupe(u8, v);
                        try hdrs.append(allocator, .{ .name = nk, .value = nv });
                    }
                    lt.headers = try hdrs.toOwnedSlice(allocator);
                }
            }

            try targets.append(allocator, lt);
        }

        cfg.targets = try targets.toOwnedSlice(allocator);
    }

    return cfg;
}

test "parseJson loads multi-target config with custom headers and signals" {
    const alloc = std.testing.allocator;
    const raw =
        \\{
        \\  "sample_ok": 0.05,
        \\  "always_on_error": true,
        \\  "scrub_secrets": true,
        \\  "max_mb": 64,
        \\  "ttl": 3600,
        \\  "targets": [
        \\    {
        \\      "url": "https://otlp-gateway.grafana.net/otlp",
        \\      "headers": {
        \\        "Authorization": "Basic cmVwbGFjZV9tZQ==",
        \\        "X-Scope-OrgID": "agents"
        \\      },
        \\      "signals": ["traces", "logs"]
        \\    },
        \\    {
        \\      "url": "http://127.0.0.1:4320",
        \\      "headers": {
        \\        "Authorization": "Bearer local_test_key"
        \\      },
        \\      "signals": ["logs"],
        \\      "on_error_only": true
        \\    }
        \\  ]
        \\}
    ;

    var cfg = try parseJson(alloc, raw);
    defer cfg.deinit(alloc);

    try std.testing.expectEqual(@as(?f64, 0.05), cfg.sample_ok);
    try std.testing.expectEqual(@as(?bool, true), cfg.scrub_secrets);
    try std.testing.expectEqual(@as(?u64, 64), cfg.max_mb);
    try std.testing.expectEqual(@as(?i64, 3600), cfg.ttl_sec);
    try std.testing.expectEqual(@as(usize, 2), cfg.targets.len);

    try std.testing.expectEqualStrings("https://otlp-gateway.grafana.net/otlp", cfg.targets[0].url);
    try std.testing.expect(cfg.targets[0].forward_traces);
    try std.testing.expect(cfg.targets[0].forward_logs);
    try std.testing.expect(!cfg.targets[0].forward_metrics);
    try std.testing.expectEqual(@as(usize, 2), cfg.targets[0].headers.len);

    try std.testing.expectEqualStrings("http://127.0.0.1:4320", cfg.targets[1].url);
    try std.testing.expect(cfg.targets[1].on_error_only);
    try std.testing.expect(cfg.targets[1].forward_logs);
    try std.testing.expect(!cfg.targets[1].forward_traces);
    try std.testing.expectEqual(@as(usize, 1), cfg.targets[1].headers.len);
}

test "parseJson loads scrub toggles and custom prefixes" {
    const alloc = std.testing.allocator;
    const raw =
        \\{
        \\  "scrub": {
        \\    "enabled": true,
        \\    "bearer": false,
        \\    "aws": true,
        \\    "defaults": false,
        \\    "prefixes": [
        \\      { "prefix": "xoxb-", "replacement": "[REDACTED_SLACK]", "min_len": 8 },
        \\      "pk_live_"
        \\    ]
        \\  }
        \\}
    ;

    var cfg = try parseJson(alloc, raw);
    defer cfg.deinit(alloc);

    try std.testing.expect(cfg.scrub.present);
    try std.testing.expectEqual(@as(?bool, true), cfg.scrub_secrets);
    try std.testing.expect(!cfg.scrub.bearer);
    try std.testing.expect(cfg.scrub.aws);
    try std.testing.expect(!cfg.scrub.defaults);
    try std.testing.expectEqual(@as(usize, 2), cfg.scrub.prefixes.len);
    try std.testing.expectEqualStrings("xoxb-", cfg.scrub.prefixes[0].prefix);
    try std.testing.expectEqualStrings("[REDACTED_SLACK]", cfg.scrub.prefixes[0].replacement);
    try std.testing.expectEqual(@as(usize, 8), cfg.scrub.prefixes[0].min_len);
    try std.testing.expectEqualStrings("pk_live_", cfg.scrub.prefixes[1].prefix);
    try std.testing.expectEqualStrings("[REDACTED]", cfg.scrub.prefixes[1].replacement);
}
