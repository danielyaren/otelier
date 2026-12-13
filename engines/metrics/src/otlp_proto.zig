const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const common = @import("common");
const proto = common.proto;
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Label = store_mod.Label;

pub fn ingestOtlpMetricsProto(allocator: Allocator, io: Io, store: *Store, body: []const u8) !usize {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var pos: usize = 0;
    var ingested: usize = 0;
    while (pos < body.len) {
        const tag = try proto.readTag(body, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            ingested += try parseResourceMetrics(aa, io, store, try proto.readLenSlice(body, &pos));
        } else {
            try proto.skipField(body, &pos, tag.wire);
        }
    }
    return ingested;
}

fn parseResourceMetrics(aa: Allocator, io: Io, store: *Store, data: []const u8) !usize {
    var pos: usize = 0;
    var service_name: []const u8 = "unknown";
    var scopes: std.ArrayList([]const u8) = .empty;

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            if (try proto.extractServiceName(aa, try proto.readLenSlice(data, &pos))) |svc| {
                service_name = svc;
            }
        } else if (tag.field == 2 and tag.wire == .len) {
            try scopes.append(aa, try proto.readLenSlice(data, &pos));
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }

    var ingested: usize = 0;
    for (scopes.items) |sm| {
        ingested += try parseScopeMetrics(aa, io, store, service_name, sm);
    }
    return ingested;
}

fn parseScopeMetrics(aa: Allocator, io: Io, store: *Store, service_name: []const u8, data: []const u8) !usize {
    var pos: usize = 0;
    var ingested: usize = 0;
    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 2 and tag.wire == .len) {
            ingested += try parseMetric(aa, io, store, service_name, try proto.readLenSlice(data, &pos));
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }
    return ingested;
}

fn parseMetric(aa: Allocator, io: Io, store: *Store, service_name: []const u8, data: []const u8) !usize {
    var pos: usize = 0;
    var name: []const u8 = "unnamed";
    var num_dps: std.ArrayList([]const u8) = .empty;
    var hist_dps: std.ArrayList([]const u8) = .empty;

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        switch (tag.field) {
            1 => if (tag.wire == .len) {
                name = try proto.readLenSlice(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            5, 7 => if (tag.wire == .len) {
                try collectField1(aa, try proto.readLenSlice(data, &pos), &num_dps);
            } else try proto.skipField(data, &pos, tag.wire),
            9 => if (tag.wire == .len) {
                try collectField1(aa, try proto.readLenSlice(data, &pos), &hist_dps);
            } else try proto.skipField(data, &pos, tag.wire),
            else => try proto.skipField(data, &pos, tag.wire),
        }
    }

    var ingested: usize = 0;
    for (num_dps.items) |dp| {
        try parseNumberDataPoint(aa, io, store, service_name, name, dp);
        ingested += 1;
    }
    for (hist_dps.items) |dp| {
        try parseHistogramDataPoint(aa, io, store, service_name, name, dp);
        ingested += 1;
    }
    return ingested;
}

fn collectField1(aa: Allocator, data: []const u8, out: *std.ArrayList([]const u8)) !void {
    var pos: usize = 0;
    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            try out.append(aa, try proto.readLenSlice(data, &pos));
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }
}

fn parseNumberDataPoint(
    aa: Allocator,
    io: Io,
    store: *Store,
    service_name: []const u8,
    name: []const u8,
    data: []const u8,
) !void {
    var pos: usize = 0;
    var ts_ns: u64 = 0;
    var val: f64 = 0;
    var lbls: std.ArrayList(Label) = .empty;
    try lbls.append(aa, .{ .key = "service", .value = service_name });

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        switch (tag.field) {
            3 => if (tag.wire == .fixed64) {
                ts_ns = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            4 => if (tag.wire == .fixed64) {
                val = @bitCast(try proto.readFixed64(data, &pos));
            } else try proto.skipField(data, &pos, tag.wire),
            6 => if (tag.wire == .fixed64) {
                const n: i64 = @bitCast(try proto.readFixed64(data, &pos));
                val = @floatFromInt(n);
            } else try proto.skipField(data, &pos, tag.wire),
            7 => if (tag.wire == .len) {
                const kv = try proto.parseKeyValue(aa, try proto.readLenSlice(data, &pos));
                if (kv.key != null and kv.val != null) {
                    try lbls.append(aa, .{ .key = kv.key.?, .value = kv.val.? });
                }
            } else try proto.skipField(data, &pos, tag.wire),
            else => try proto.skipField(data, &pos, tag.wire),
        }
    }

    const ts_ms: i64 = if (ts_ns > 0) @intCast(ts_ns / 1_000_000) else Io.Timestamp.now(io, .real).toMilliseconds();
    try store.ingest(name, lbls.items, ts_ms, val);
}

fn parseHistogramDataPoint(
    aa: Allocator,
    io: Io,
    store: *Store,
    service_name: []const u8,
    name: []const u8,
    data: []const u8,
) !void {
    var pos: usize = 0;
    var ts_ns: u64 = 0;
    var count: u64 = 0;
    var sum: f64 = 0;
    var has_sum = false;
    var lbls: std.ArrayList(Label) = .empty;
    try lbls.append(aa, .{ .key = "service", .value = service_name });

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        switch (tag.field) {
            3 => if (tag.wire == .fixed64) {
                ts_ns = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            4 => if (tag.wire == .fixed64) {
                count = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            5 => if (tag.wire == .fixed64) {
                sum = @bitCast(try proto.readFixed64(data, &pos));
                has_sum = true;
            } else try proto.skipField(data, &pos, tag.wire),
            9 => if (tag.wire == .len) {
                const kv = try proto.parseKeyValue(aa, try proto.readLenSlice(data, &pos));
                if (kv.key != null and kv.val != null) {
                    try lbls.append(aa, .{ .key = kv.key.?, .value = kv.val.? });
                }
            } else try proto.skipField(data, &pos, tag.wire),
            else => try proto.skipField(data, &pos, tag.wire),
        }
    }

    const ts_ms: i64 = if (ts_ns > 0) @intCast(ts_ns / 1_000_000) else Io.Timestamp.now(io, .real).toMilliseconds();
    const avg = if (has_sum and count > 0) sum / @as(f64, @floatFromInt(count)) else @as(f64, @floatFromInt(count));
    try store.ingest(name, lbls.items, ts_ms, avg);
}
