const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const common = @import("common");
const proto = common.proto;
const labels_mod = @import("labels.zig");
const store_mod = @import("store.zig");

const Store = store_mod.Store;

pub const IngestResult = struct {
    count: usize,
    has_error: bool,
};

pub fn ingestOtlpLogsProto(allocator: Allocator, io: Io, store: *Store, body: []const u8) !usize {
    return (try ingestOtlpLogsProtoDetailed(allocator, io, store, body)).count;
}

pub fn ingestOtlpLogsProtoDetailed(allocator: Allocator, io: Io, store: *Store, body: []const u8) !IngestResult {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var pos: usize = 0;
    var ingested: usize = 0;
    var has_error = false;
    while (pos < body.len) {
        const tag = try proto.readTag(body, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            const rl_bytes = try proto.readLenSlice(body, &pos);
            ingested += try parseResourceLogs(aa, io, store, rl_bytes, &has_error);
        } else {
            try proto.skipField(body, &pos, tag.wire);
        }
    }
    try store.flushWal();
    return .{ .count = ingested, .has_error = has_error };
}

fn parseResourceLogs(aa: Allocator, io: Io, store: *Store, data: []const u8, has_error: *bool) !usize {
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
    for (scopes.items) |sl| {
        ingested += try parseScopeLogs(aa, io, store, service_name, sl, has_error);
    }
    return ingested;
}

fn parseScopeLogs(aa: Allocator, io: Io, store: *Store, service_name: []const u8, data: []const u8, has_error: *bool) !usize {
    var pos: usize = 0;
    var ingested: usize = 0;
    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 2 and tag.wire == .len) {
            try parseLogRecord(aa, io, store, service_name, try proto.readLenSlice(data, &pos), has_error);
            ingested += 1;
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }
    return ingested;
}

fn parseLogRecord(aa: Allocator, io: Io, store: *Store, service_name: []const u8, data: []const u8, has_error: *bool) !void {
    var pos: usize = 0;
    var ts_ns: u64 = 0;
    var sev_num: u64 = 0;
    var severity: []const u8 = "";
    var body_str: []const u8 = "";
    var trace_id: []const u8 = &.{};
    var span_id: []const u8 = &.{};

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        switch (tag.field) {
            1 => if (tag.wire == .fixed64) {
                ts_ns = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            2 => if (tag.wire == .varint) {
                sev_num = try proto.readVarint(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            3 => if (tag.wire == .len) {
                severity = try proto.readLenSlice(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            5 => if (tag.wire == .len) {
                body_str = (try proto.parseAnyValue(aa, try proto.readLenSlice(data, &pos))) orelse "";
            } else try proto.skipField(data, &pos, tag.wire),
            9 => if (tag.wire == .len) {
                trace_id = try proto.readLenSlice(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            10 => if (tag.wire == .len) {
                span_id = try proto.readLenSlice(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            11 => if (tag.wire == .fixed64 and ts_ns == 0) {
                ts_ns = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            else => try proto.skipField(data, &pos, tag.wire),
        }
    }

    if (sev_num >= 17 or
        std.mem.indexOf(u8, severity, "ERROR") != null or
        std.mem.indexOf(u8, severity, "FATAL") != null or
        std.mem.indexOf(u8, body_str, "ERROR") != null or
        std.mem.indexOf(u8, body_str, "FATAL") != null)
    {
        has_error.* = true;
    }

    const ts_sec: i64 = if (ts_ns > 0) @intCast(ts_ns / 1_000_000_000) else Io.Timestamp.now(io, .real).toSeconds();

    var line: std.ArrayList(u8) = .empty;
    if (severity.len > 0) {
        try line.appendSlice(aa, severity);
        try line.append(aa, ' ');
    }
    try line.appendSlice(aa, body_str);
    if (trace_id.len == 16) {
        const hex = formatHex(16, trace_id[0..16].*);
        try line.appendSlice(aa, " trace_id=");
        try line.appendSlice(aa, &hex);
    }
    if (span_id.len == 8) {
        const hex = formatHex(8, span_id[0..8].*);
        try line.appendSlice(aa, " span_id=");
        try line.appendSlice(aa, &hex);
    }

    const lbls = [_]labels_mod.Label{
        .{ .key = "app", .value = service_name },
        .{ .key = "source", .value = "otlp" },
    };
    try store.ingest(&lbls, ts_sec, line.items);
}

fn formatHex(comptime N: usize, bytes: [N]u8) [N * 2]u8 {
    const alphabet = "0123456789abcdef";
    var out: [N * 2]u8 = undefined;
    for (bytes, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 0x0F];
    }
    return out;
}
