const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Label = store_mod.Label;

pub fn ingestOtlpJson(allocator: Allocator, io: Io, store: *Store, body: []const u8) !usize {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidOtlpPayload;
    const rm_val = parsed.value.object.get("resourceMetrics") orelse return error.MissingResourceMetrics;
    if (rm_val != .array) return error.InvalidOtlpPayload;
    const res_metrics = rm_val.array;

    var lbls: std.ArrayList(Label) = .empty;
    defer lbls.deinit(allocator);
    var ingested: usize = 0;

    for (res_metrics.items) |rm_item| {
        if (rm_item != .object) continue;
        const rm = rm_item.object;
        const service_name = extractServiceName(rm);

        for (jsonArr(rm, "scopeMetrics") orelse continue) |sm_val| {
            if (sm_val != .object) continue;
            for (jsonArr(sm_val.object, "metrics") orelse continue) |m_val| {
                if (m_val != .object) continue;
                const mobj = m_val.object;
                const name = jsonStr(mobj, "name") orelse continue;

                const dps = blk: {
                    if (jsonObj(mobj, "gauge")) |g| break :blk jsonArr(g, "dataPoints");
                    if (jsonObj(mobj, "sum")) |s| break :blk jsonArr(s, "dataPoints");
                    break :blk null;
                } orelse continue;

                for (dps) |dp_val| {
                    if (dp_val != .object) continue;
                    const dp = dp_val.object;
                    const ts_ms = parseTsMs(io, dp.get("timeUnixNano"));
                    const val = parseNumber(dp.get("asDouble") orelse dp.get("asInt"));

                    lbls.clearRetainingCapacity();
                    try lbls.append(allocator, .{ .key = "service", .value = service_name });
                    for (jsonArr(dp, "attributes") orelse &.{}) |av| {
                        if (av != .object) continue;
                        const k = jsonStr(av.object, "key") orelse continue;
                        const vv = jsonObj(av.object, "value") orelse continue;
                        if (jsonStr(vv, "stringValue")) |sv| {
                            try lbls.append(allocator, .{ .key = k, .value = sv });
                        }
                    }
                    try store.ingest(name, lbls.items, ts_ms, val);
                    ingested += 1;
                }
            }
        }
    }
    return ingested;
}

fn jsonObj(obj: std.json.ObjectMap, key: []const u8) ?std.json.ObjectMap {
    const v = obj.get(key) orelse return null;
    return if (v == .object) v.object else null;
}

fn jsonArr(obj: std.json.ObjectMap, key: []const u8) ?[]const std.json.Value {
    const v = obj.get(key) orelse return null;
    return if (v == .array) v.array.items else null;
}

fn jsonStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

fn extractServiceName(parent: std.json.ObjectMap) []const u8 {
    const res = jsonObj(parent, "resource") orelse return "unknown";
    const attrs = jsonArr(res, "attributes") orelse return "unknown";
    for (attrs) |item| {
        if (item != .object) continue;
        const key = jsonStr(item.object, "key") orelse continue;
        if (!std.mem.eql(u8, key, "service.name")) continue;
        const val = jsonObj(item.object, "value") orelse continue;
        if (jsonStr(val, "stringValue")) |sv| return sv;
    }
    return "unknown";
}

fn parseTsMs(io: Io, val: ?std.json.Value) i64 {
    const v = val orelse return Io.Timestamp.now(io, .real).toMilliseconds();
    return switch (v) {
        .string => |s| blk: {
            const n = std.fmt.parseInt(i64, s, 10) catch break :blk Io.Timestamp.now(io, .real).toMilliseconds();
            break :blk if (n > 1_000_000_000_000_000) @divTrunc(n, 1_000_000) else n;
        },
        .integer => |n| if (n > 1_000_000_000_000_000) @divTrunc(n, 1_000_000) else n,
        else => Io.Timestamp.now(io, .real).toMilliseconds(),
    };
}

fn parseNumber(val: ?std.json.Value) f64 {
    const v = val orelse return 0;
    return switch (v) {
        .float => |f| f,
        .integer => |n| @floatFromInt(n),
        .string => |s| std.fmt.parseFloat(f64, s) catch 0,
        else => 0,
    };
}

pub fn buildQueryJson(allocator: Allocator, store: *Store, expr: []const u8, start_ms: i64, end_ms: i64) ![]u8 {
    const series = try store.query(allocator, expr, start_ms, end_ms);
    defer {
        for (series) |*s| s.deinit(allocator);
        allocator.free(series);
    }

    var total_samples: usize = 0;
    for (series) |s| total_samples += s.samples.len;

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.ensureTotalCapacity(allocator, total_samples * 28 + series.len * 64 + 64);

    try buf.appendSlice(allocator, "{\"series\":[");
    for (series, 0..) |s, i| {
        if (i > 0) try buf.append(allocator, ',');
        try buf.appendSlice(allocator, "{\"metric\":");
        try appendJsonString(allocator, &buf, s.metric);
        try buf.appendSlice(allocator, ",\"samples\":[");
        for (s.samples, 0..) |pt, j| {
            if (j > 0) try buf.append(allocator, ',');
            try buf.append(allocator, '[');
            try appendInt(allocator, &buf, pt.ts_ms);
            try buf.append(allocator, ',');
            try appendFloat4(allocator, &buf, pt.value);
            try buf.append(allocator, ']');
        }
        try buf.appendSlice(allocator, "]}");
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
}

fn appendInt(allocator: Allocator, buf: *std.ArrayList(u8), val: i64) !void {
    var v: u64 = undefined;
    if (val < 0) {
        try buf.append(allocator, '-');
        v = @intCast(-%val);
    } else {
        v = @intCast(val);
    }
    var tmp: [20]u8 = undefined;
    var n: usize = 0;
    if (v == 0) {
        try buf.append(allocator, '0');
        return;
    }
    while (v > 0) : (v /= 10) {
        tmp[n] = @intCast('0' + (v % 10));
        n += 1;
    }
    while (n > 0) {
        n -= 1;
        try buf.append(allocator, tmp[n]);
    }
}

fn appendFloat4(allocator: Allocator, buf: *std.ArrayList(u8), val: f64) !void {
    if (!std.math.isFinite(val)) {
        try buf.append(allocator, '0');
        return;
    }
    if (@abs(val) >= 1e12) {
        var nb: [64]u8 = undefined;
        const s = std.fmt.bufPrint(&nb, "{d:.4}", .{val}) catch "0";
        try buf.appendSlice(allocator, s);
        return;
    }
    const scaled: i64 = @intFromFloat(@round(val * 10000.0));
    var abs_s: u64 = undefined;
    if (scaled < 0) {
        try buf.append(allocator, '-');
        abs_s = @intCast(-%scaled);
    } else {
        abs_s = @intCast(scaled);
    }
    const whole: i64 = @intCast(abs_s / 10000);
    const frac: u64 = abs_s % 10000;
    try appendInt(allocator, buf, whole);
    if (frac != 0) {
        try buf.append(allocator, '.');
        var d: [4]u8 = .{
            @intCast('0' + (frac / 1000) % 10),
            @intCast('0' + (frac / 100) % 10),
            @intCast('0' + (frac / 10) % 10),
            @intCast('0' + frac % 10),
        };
        var end: usize = 4;
        while (end > 0 and d[end - 1] == '0') end -= 1;
        try buf.appendSlice(allocator, d[0..end]);
    }
}

pub fn buildNamesJson(allocator: Allocator, store: *const Store) ![]u8 {
    const names = try store.metricNames(allocator);
    defer {
        for (names) |n| allocator.free(n);
        allocator.free(names);
    }
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"names\":[");
    for (names, 0..) |n, i| {
        if (i > 0) try buf.append(allocator, ',');
        try appendJsonString(allocator, &buf, n);
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
}

pub fn buildStatsJson(allocator: Allocator, store: *const Store) ![]u8 {
    const st = store.stats();
    return std.fmt.allocPrint(
        allocator,
        "{{\"series\":{d},\"chunks\":{d},\"samples\":{d},\"raw_bytes\":{d},\"encoded_bytes\":{d},\"compression_ratio\":{d:.2}}}",
        .{ st.series_count, st.chunk_count, st.sample_count, st.total_raw_bytes, st.total_encoded_bytes, st.compressionRatio() },
    );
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
