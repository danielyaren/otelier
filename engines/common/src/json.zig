const std = @import("std");
const Allocator = std.mem.Allocator;

pub fn obj(map: std.json.ObjectMap, key: []const u8) ?std.json.ObjectMap {
    const v = map.get(key) orelse return null;
    return if (v == .object) v.object else null;
}

pub fn arr(map: std.json.ObjectMap, key: []const u8) ?[]const std.json.Value {
    const v = map.get(key) orelse return null;
    return if (v == .array) v.array.items else null;
}

pub fn str(map: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = map.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

pub fn int(map: std.json.ObjectMap, key: []const u8) ?i64 {
    const v = map.get(key) orelse return null;
    return if (v == .integer) v.integer else null;
}

pub fn extractServiceName(parent: std.json.ObjectMap) []const u8 {
    const res = obj(parent, "resource") orelse return "unknown";
    const attrs = arr(res, "attributes") orelse return "unknown";
    for (attrs) |item| {
        if (item != .object) continue;
        const key = str(item.object, "key") orelse continue;
        if (!std.mem.eql(u8, key, "service.name")) continue;
        const val = obj(item.object, "value") orelse continue;
        if (str(val, "stringValue")) |sv| return sv;
    }
    return "unknown";
}

pub fn appendJsonString(
    allocator: Allocator,
    buf: *std.ArrayList(u8),
    s: []const u8,
) !void {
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

test "appendJsonString escapes quotes, slashes, and control characters" {
    const alloc = std.testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(alloc);
    try appendJsonString(alloc, &buf, "a\"b\\c\nd\x01");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\nd\\u0001\"", buf.items);
}
