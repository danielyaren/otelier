const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Label = store_mod.Label;

const WireType = enum(u3) {
    varint = 0,
    fixed64 = 1,
    len = 2,
    start_group = 3,
    end_group = 4,
    fixed32 = 5,
    _,
};

pub fn ingestOtlpMetricsProto(allocator: Allocator, io: Io, store: *Store, body: []const u8) !usize {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var pos: usize = 0;
    var ingested: usize = 0;
    while (pos < body.len) {
        const tag = try readTag(body, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            ingested += try parseResourceMetrics(aa, io, store, try readLenSlice(body, &pos));
        } else {
            try skipField(body, &pos, tag.wire);
        }
    }
    return ingested;
}

fn parseResourceMetrics(aa: Allocator, io: Io, store: *Store, data: []const u8) !usize {
    var pos: usize = 0;
    var service_name: []const u8 = "unknown";
    var scopes: std.ArrayList([]const u8) = .empty;

    while (pos < data.len) {
        const tag = try readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            if (try extractServiceName(aa, try readLenSlice(data, &pos))) |svc| {
                service_name = svc;
            }
        } else if (tag.field == 2 and tag.wire == .len) {
            try scopes.append(aa, try readLenSlice(data, &pos));
        } else {
            try skipField(data, &pos, tag.wire);
        }
    }

    var ingested: usize = 0;
    for (scopes.items) |sm| {
        ingested += try parseScopeMetrics(aa, io, store, service_name, sm);
    }
    return ingested;
}

fn extractServiceName(aa: Allocator, data: []const u8) !?[]const u8 {
    var pos: usize = 0;
    while (pos < data.len) {
        const tag = try readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            const kv = try parseKeyValue(aa, try readLenSlice(data, &pos));
            if (kv.key != null and kv.val != null and std.mem.eql(u8, kv.key.?, "service.name")) {
                return kv.val.?;
            }
        } else {
            try skipField(data, &pos, tag.wire);
        }
    }
    return null;
}

fn parseScopeMetrics(aa: Allocator, io: Io, store: *Store, service_name: []const u8, data: []const u8) !usize {
    var pos: usize = 0;
    var ingested: usize = 0;
    while (pos < data.len) {
        const tag = try readTag(data, &pos);
        if (tag.field == 2 and tag.wire == .len) {
            ingested += try parseMetric(aa, io, store, service_name, try readLenSlice(data, &pos));
        } else {
            try skipField(data, &pos, tag.wire);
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
        const tag = try readTag(data, &pos);
        switch (tag.field) {
            1 => if (tag.wire == .len) {
                name = try readLenSlice(data, &pos);
            } else try skipField(data, &pos, tag.wire),
            5, 7 => if (tag.wire == .len) {
                try collectField1(aa, try readLenSlice(data, &pos), &num_dps);
            } else try skipField(data, &pos, tag.wire),
            9 => if (tag.wire == .len) {
                try collectField1(aa, try readLenSlice(data, &pos), &hist_dps);
            } else try skipField(data, &pos, tag.wire),
            else => try skipField(data, &pos, tag.wire),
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
        const tag = try readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            try out.append(aa, try readLenSlice(data, &pos));
        } else {
            try skipField(data, &pos, tag.wire);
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
        const tag = try readTag(data, &pos);
        switch (tag.field) {
            3 => if (tag.wire == .fixed64) {
                ts_ns = try readFixed64(data, &pos);
            } else try skipField(data, &pos, tag.wire),
            4 => if (tag.wire == .fixed64) {
                val = @bitCast(try readFixed64(data, &pos));
            } else try skipField(data, &pos, tag.wire),
            6 => if (tag.wire == .fixed64) {
                const n: i64 = @bitCast(try readFixed64(data, &pos));
                val = @floatFromInt(n);
            } else try skipField(data, &pos, tag.wire),
            7 => if (tag.wire == .len) {
                const kv = try parseKeyValue(aa, try readLenSlice(data, &pos));
                if (kv.key != null and kv.val != null) {
                    try lbls.append(aa, .{ .key = kv.key.?, .value = kv.val.? });
                }
            } else try skipField(data, &pos, tag.wire),
            else => try skipField(data, &pos, tag.wire),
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
        const tag = try readTag(data, &pos);
        switch (tag.field) {
            3 => if (tag.wire == .fixed64) {
                ts_ns = try readFixed64(data, &pos);
            } else try skipField(data, &pos, tag.wire),
            4 => if (tag.wire == .fixed64) {
                count = try readFixed64(data, &pos);
            } else try skipField(data, &pos, tag.wire),
            5 => if (tag.wire == .fixed64) {
                sum = @bitCast(try readFixed64(data, &pos));
                has_sum = true;
            } else try skipField(data, &pos, tag.wire),
            9 => if (tag.wire == .len) {
                const kv = try parseKeyValue(aa, try readLenSlice(data, &pos));
                if (kv.key != null and kv.val != null) {
                    try lbls.append(aa, .{ .key = kv.key.?, .value = kv.val.? });
                }
            } else try skipField(data, &pos, tag.wire),
            else => try skipField(data, &pos, tag.wire),
        }
    }

    const ts_ms: i64 = if (ts_ns > 0) @intCast(ts_ns / 1_000_000) else Io.Timestamp.now(io, .real).toMilliseconds();
    const avg = if (has_sum and count > 0) sum / @as(f64, @floatFromInt(count)) else @as(f64, @floatFromInt(count));
    try store.ingest(name, lbls.items, ts_ms, avg);
}

fn parseKeyValue(aa: Allocator, data: []const u8) !struct { key: ?[]const u8, val: ?[]const u8 } {
    var pos: usize = 0;
    var k: ?[]const u8 = null;
    var v: ?[]const u8 = null;
    while (pos < data.len) {
        const tag = try readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            k = try readLenSlice(data, &pos);
        } else if (tag.field == 2 and tag.wire == .len) {
            v = try parseAnyValue(aa, try readLenSlice(data, &pos));
        } else {
            try skipField(data, &pos, tag.wire);
        }
    }
    return .{ .key = k, .val = v };
}

fn parseAnyValue(aa: Allocator, data: []const u8) !?[]const u8 {
    var pos: usize = 0;
    while (pos < data.len) {
        const tag = try readTag(data, &pos);
        switch (tag.field) {
            1 => if (tag.wire == .len) return try readLenSlice(data, &pos) else try skipField(data, &pos, tag.wire),
            2 => if (tag.wire == .varint) return if ((try readVarint(data, &pos)) != 0) "true" else "false" else try skipField(data, &pos, tag.wire),
            3 => if (tag.wire == .varint) {
                const n: i64 = @bitCast(try readVarint(data, &pos));
                return try std.fmt.allocPrint(aa, "{d}", .{n});
            } else try skipField(data, &pos, tag.wire),
            else => try skipField(data, &pos, tag.wire),
        }
    }
    return null;
}

const Tag = struct { field: u32, wire: WireType };

fn readTag(data: []const u8, pos: *usize) !Tag {
    const raw = try readVarint(data, pos);
    if ((raw >> 3) > std.math.maxInt(u32)) return error.CorruptProtobuf;
    return .{ .field = @intCast(raw >> 3), .wire = @fromBackingInt(@as(u3, @truncate(raw & 7))) };
}

fn readVarint(data: []const u8, pos: *usize) !u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= data.len) return error.UnexpectedEof;
        const b = data[pos.*];
        pos.* += 1;
        result |= @as(u64, b & 0x7F) << shift;
        if ((b & 0x80) == 0) return result;
        if (shift >= 63) return error.CorruptProtobuf;
        shift += 7;
    }
}

fn readFixed64(data: []const u8, pos: *usize) !u64 {
    if (8 > data.len - pos.*) return error.UnexpectedEof;
    const val = std.mem.readInt(u64, data[pos.*..][0..8], .little);
    pos.* += 8;
    return val;
}

fn readLenSlice(data: []const u8, pos: *usize) ![]const u8 {
    const raw_len = try readVarint(data, pos);
    if (raw_len > std.math.maxInt(usize)) return error.UnexpectedEof;
    const len: usize = @intCast(raw_len);
    if (len > data.len - pos.*) return error.UnexpectedEof;
    const s = data[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

fn skipField(data: []const u8, pos: *usize, wire: WireType) !void {
    switch (wire) {
        .varint => _ = try readVarint(data, pos),
        .fixed64 => {
            if (8 > data.len - pos.*) return error.UnexpectedEof;
            pos.* += 8;
        },
        .len => _ = try readLenSlice(data, pos),
        .fixed32 => {
            if (4 > data.len - pos.*) return error.UnexpectedEof;
            pos.* += 4;
        },
        else => return error.UnsupportedWireType,
    }
}
