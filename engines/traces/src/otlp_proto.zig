const std = @import("std");
const Allocator = std.mem.Allocator;

const common = @import("common");
const proto = common.proto;
const span_mod = @import("span.zig");
const store_mod = @import("store.zig");

const Attr = span_mod.Attr;
const Store = store_mod.Store;

pub const IngestResult = struct {
    count: usize,
    has_error: bool,
};

pub fn ingestOtlpProto(allocator: Allocator, store: *Store, body: []const u8) !usize {
    return (try ingestOtlpProtoDetailed(allocator, store, body)).count;
}

pub fn ingestOtlpProtoDetailed(allocator: Allocator, store: *Store, body: []const u8) !IngestResult {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var pos: usize = 0;
    var ingested: usize = 0;
    var has_error = false;

    while (pos < body.len) {
        const tag = try proto.readTag(body, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            const rs_bytes = try proto.readLenSlice(body, &pos);
            ingested += try parseResourceSpans(aa, store, rs_bytes, &has_error);
        } else {
            try proto.skipField(body, &pos, tag.wire);
        }
    }
    return .{ .count = ingested, .has_error = has_error };
}

fn parseResourceSpans(aa: Allocator, store: *Store, data: []const u8, has_error: *bool) !usize {
    var pos: usize = 0;
    var service_name: []const u8 = "unknown";
    var scope_slices: std.ArrayList([]const u8) = .empty;

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 1 and tag.wire == .len) {
            if (try proto.extractServiceName(aa, try proto.readLenSlice(data, &pos))) |svc| {
                service_name = svc;
            }
        } else if (tag.field == 2 and tag.wire == .len) {
            try scope_slices.append(aa, try proto.readLenSlice(data, &pos));
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }

    var ingested: usize = 0;
    for (scope_slices.items) |ss| {
        ingested += try parseScopeSpans(aa, store, service_name, ss, has_error);
    }
    return ingested;
}

fn parseScopeSpans(aa: Allocator, store: *Store, service_name: []const u8, data: []const u8, has_error: *bool) !usize {
    var pos: usize = 0;
    var ingested: usize = 0;
    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 2 and tag.wire == .len) {
            const sp_bytes = try proto.readLenSlice(data, &pos);
            try parseAndIngestSpan(aa, store, service_name, sp_bytes, has_error);
            ingested += 1;
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }
    return ingested;
}

fn parseAndIngestSpan(aa: Allocator, store: *Store, service_name: []const u8, data: []const u8, has_error: *bool) !void {
    var pos: usize = 0;
    var tid: span_mod.TraceId = @splat(0);
    var sid: span_mod.SpanId = @splat(0);
    var pid: span_mod.SpanId = span_mod.empty_span_id;
    var name: []const u8 = "unnamed";
    var kind: span_mod.SpanKind = .unspecified;
    var status: span_mod.StatusCode = .unset;
    var start_ns: u64 = 0;
    var end_ns: u64 = 0;
    var attrs: std.ArrayList(Attr) = .empty;

    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        switch (tag.field) {
            1 => if (tag.wire == .len) {
                const s = try proto.readLenSlice(data, &pos);
                if (s.len == 16) tid = s[0..16].*;
            } else try proto.skipField(data, &pos, tag.wire),
            2 => if (tag.wire == .len) {
                const s = try proto.readLenSlice(data, &pos);
                if (s.len == 8) sid = s[0..8].*;
            } else try proto.skipField(data, &pos, tag.wire),
            4 => if (tag.wire == .len) {
                const s = try proto.readLenSlice(data, &pos);
                if (s.len == 8) pid = s[0..8].*;
            } else try proto.skipField(data, &pos, tag.wire),
            5 => if (tag.wire == .len) {
                name = try proto.readLenSlice(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            6 => if (tag.wire == .varint) {
                const v = try proto.readVarint(data, &pos);
                if (v <= 5) kind = @fromBackingInt(@intCast(@as(u8, @intCast(v))));
            } else try proto.skipField(data, &pos, tag.wire),
            7 => if (tag.wire == .fixed64) {
                start_ns = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            8 => if (tag.wire == .fixed64) {
                end_ns = try proto.readFixed64(data, &pos);
            } else try proto.skipField(data, &pos, tag.wire),
            9 => if (tag.wire == .len) {
                const kv = try proto.parseKeyValue(aa, try proto.readLenSlice(data, &pos));
                if (kv.key != null and kv.val != null) {
                    try attrs.append(aa, .{ .key = kv.key.?, .value = kv.val.? });
                }
            } else try proto.skipField(data, &pos, tag.wire),
            15 => if (tag.wire == .len) {
                const st_bytes = try proto.readLenSlice(data, &pos);
                status = try parseStatus(st_bytes);
                if (status == .err) has_error.* = true;
            } else try proto.skipField(data, &pos, tag.wire),
            else => try proto.skipField(data, &pos, tag.wire),
        }
    }

    try store.ingestSpan(.{
        .trace_id = tid,
        .span_id = sid,
        .parent_span_id = pid,
        .service = service_name,
        .name = name,
        .kind = kind,
        .status = status,
        .start_ns = start_ns,
        .end_ns = end_ns,
        .attrs = attrs.items,
    });
}

fn parseStatus(data: []const u8) !span_mod.StatusCode {
    var pos: usize = 0;
    while (pos < data.len) {
        const tag = try proto.readTag(data, &pos);
        if (tag.field == 3 and tag.wire == .varint) {
            const v = try proto.readVarint(data, &pos);
            if (v <= 2) return @fromBackingInt(@intCast(@as(u8, @intCast(v))));
        } else {
            try proto.skipField(data, &pos, tag.wire);
        }
    }
    return .unset;
}

fn appendProtoVarint(allocator: Allocator, out: *std.ArrayList(u8), value: u64) !void {
    var v = value;
    while (true) {
        var b: u8 = @intCast(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        try out.append(allocator, b);
        if (v == 0) break;
    }
}

fn appendProtoLen(allocator: Allocator, out: *std.ArrayList(u8), field: u32, payload: []const u8) !void {
    try appendProtoVarint(allocator, out, (@as(u64, field) << 3) | 2);
    try appendProtoVarint(allocator, out, payload.len);
    try out.appendSlice(allocator, payload);
}

test "OTLP Protobuf wire decoding round-trip" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_traces_proto";
    std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    var store: Store = try .open(alloc, io, test_dir, .{ .max_block_spans = 16 });
    defer store.deinit();

    const tid = try span_mod.parseHex(16, "0123456789abcdef0123456789abcdef");
    const sid = try span_mod.parseHex(8, "1122334455667788");

    var av: std.ArrayList(u8) = .empty;
    defer av.deinit(alloc);
    try appendProtoLen(alloc, &av, 1, "billing");

    var kv: std.ArrayList(u8) = .empty;
    defer kv.deinit(alloc);
    try appendProtoLen(alloc, &kv, 1, "service.name");
    try appendProtoLen(alloc, &kv, 2, av.items);

    var res_msg: std.ArrayList(u8) = .empty;
    defer res_msg.deinit(alloc);
    try appendProtoLen(alloc, &res_msg, 1, kv.items);

    var st_msg: std.ArrayList(u8) = .empty;
    defer st_msg.deinit(alloc);
    try appendProtoVarint(alloc, &st_msg, (3 << 3) | 0);
    try appendProtoVarint(alloc, &st_msg, 2);

    var sp_msg: std.ArrayList(u8) = .empty;
    defer sp_msg.deinit(alloc);
    try appendProtoLen(alloc, &sp_msg, 1, &tid);
    try appendProtoLen(alloc, &sp_msg, 2, &sid);
    try appendProtoLen(alloc, &sp_msg, 5, "POST /charge");
    try appendProtoVarint(alloc, &sp_msg, (6 << 3) | 0);
    try appendProtoVarint(alloc, &sp_msg, 2);
    try appendProtoVarint(alloc, &sp_msg, (7 << 3) | 1);
    var t_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &t_buf, 1_000_000_000, .little);
    try sp_msg.appendSlice(alloc, &t_buf);
    try appendProtoVarint(alloc, &sp_msg, (8 << 3) | 1);
    std.mem.writeInt(u64, &t_buf, 1_025_000_000, .little);
    try sp_msg.appendSlice(alloc, &t_buf);
    try appendProtoLen(alloc, &sp_msg, 15, st_msg.items);

    var ss_msg: std.ArrayList(u8) = .empty;
    defer ss_msg.deinit(alloc);
    try appendProtoLen(alloc, &ss_msg, 2, sp_msg.items);

    var rs_msg: std.ArrayList(u8) = .empty;
    defer rs_msg.deinit(alloc);
    try appendProtoLen(alloc, &rs_msg, 1, res_msg.items);
    try appendProtoLen(alloc, &rs_msg, 2, ss_msg.items);

    var req_msg: std.ArrayList(u8) = .empty;
    defer req_msg.deinit(alloc);
    try appendProtoLen(alloc, &req_msg, 1, rs_msg.items);

    const n = try ingestOtlpProto(alloc, &store, req_msg.items);
    try std.testing.expectEqual(@as(usize, 1), n);
    try store.flush();

    var res = try store.getTrace(alloc, tid);
    defer res.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), res.spans.len);
    try std.testing.expectEqualStrings("billing", res.spans[0].service);
    try std.testing.expectEqualStrings("POST /charge", res.spans[0].name);
    try std.testing.expectEqual(span_mod.StatusCode.err, res.spans[0].status);
    try std.testing.expectEqual(@as(u64, 25_000_000), res.spans[0].durationNs());
}
