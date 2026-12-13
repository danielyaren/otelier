const std = @import("std");
const Allocator = std.mem.Allocator;

pub const WireType = enum(u3) {
    varint = 0,
    fixed64 = 1,
    len = 2,
    start_group = 3,
    end_group = 4,
    fixed32 = 5,
    _,
};

pub const Tag = struct {
    field: u32,
    wire: WireType,
};

pub const KeyValue = struct {
    key: ?[]const u8,
    val: ?[]const u8,
};

pub fn readTag(data: []const u8, pos: *usize) !Tag {
    const raw = try readVarint(data, pos);
    const field_raw = raw >> 3;
    if (field_raw > std.math.maxInt(u32)) return error.CorruptProtobuf;
    return .{
        .field = @intCast(field_raw),
        .wire = @fromBackingInt(@intCast(@as(u3, @truncate(raw & 7)))),
    };
}

pub fn readVarint(data: []const u8, pos: *usize) !u64 {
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

pub fn readFixed64(data: []const u8, pos: *usize) !u64 {
    if (8 > data.len - pos.*) return error.UnexpectedEof;
    const val = std.mem.readInt(u64, data[pos.*..][0..8], .little);
    pos.* += 8;
    return val;
}

pub fn readLenSlice(data: []const u8, pos: *usize) ![]const u8 {
    const raw_len = try readVarint(data, pos);
    if (raw_len > std.math.maxInt(usize)) return error.UnexpectedEof;
    const len: usize = @intCast(raw_len);
    if (len > data.len - pos.*) return error.UnexpectedEof;
    const s = data[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

pub fn skipField(data: []const u8, pos: *usize, wire: WireType) !void {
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

pub fn parseKeyValue(aa: Allocator, data: []const u8) !KeyValue {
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

pub fn parseAnyValue(aa: Allocator, data: []const u8) !?[]const u8 {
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
            4 => if (tag.wire == .fixed64) {
                const f: f64 = @bitCast(try readFixed64(data, &pos));
                return try std.fmt.allocPrint(aa, "{d:.3}", .{f});
            } else try skipField(data, &pos, tag.wire),
            else => try skipField(data, &pos, tag.wire),
        }
    }
    return null;
}

pub fn extractServiceName(aa: Allocator, data: []const u8) !?[]const u8 {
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
