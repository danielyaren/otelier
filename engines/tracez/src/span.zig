const std = @import("std");
const Allocator = std.mem.Allocator;

pub const TraceId = [16]u8;
pub const SpanId = [8]u8;
pub const empty_span_id: SpanId = @splat(0);

pub const SpanKind = enum(u8) {
    unspecified = 0,
    internal = 1,
    server = 2,
    client = 3,
    producer = 4,
    consumer = 5,
};

pub const StatusCode = enum(u8) {
    unset = 0,
    ok = 1,
    err = 2,
};

pub const Attr = struct {
    key: []const u8,
    value: []const u8,
};

pub const Span = struct {
    trace_id: TraceId,
    span_id: SpanId,
    parent_span_id: SpanId = empty_span_id,
    service: []const u8,
    name: []const u8,
    kind: SpanKind = .internal,
    status: StatusCode = .unset,
    start_ns: u64,
    end_ns: u64,
    attrs: []const Attr = &.{},

    pub fn durationNs(self: Span) u64 {
        return if (self.end_ns >= self.start_ns) self.end_ns - self.start_ns else 0;
    }

    pub fn isRoot(self: Span) bool {
        return std.mem.eql(u8, &self.parent_span_id, &empty_span_id);
    }

    pub fn clone(self: Span, allocator: Allocator) !Span {
        const svc = try allocator.dupe(u8, self.service);
        errdefer allocator.free(svc);
        const nm = try allocator.dupe(u8, self.name);
        errdefer allocator.free(nm);

        const attrs = try allocator.alloc(Attr, self.attrs.len);
        var init_n: usize = 0;
        errdefer {
            for (attrs[0..init_n]) |a| {
                allocator.free(a.key);
                allocator.free(a.value);
            }
            allocator.free(attrs);
        }
        for (self.attrs, 0..) |a, i| {
            const k = try allocator.dupe(u8, a.key);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, a.value);
            attrs[i] = .{ .key = k, .value = v };
            init_n += 1;
        }

        return .{
            .trace_id = self.trace_id,
            .span_id = self.span_id,
            .parent_span_id = self.parent_span_id,
            .service = svc,
            .name = nm,
            .kind = self.kind,
            .status = self.status,
            .start_ns = self.start_ns,
            .end_ns = self.end_ns,
            .attrs = attrs,
        };
    }

    pub fn deinit(self: *const Span, allocator: Allocator) void {
        allocator.free(self.service);
        allocator.free(self.name);
        for (self.attrs) |a| {
            allocator.free(a.key);
            allocator.free(a.value);
        }
        if (self.attrs.len > 0) allocator.free(self.attrs);
    }
};

pub fn orderTraceId(a: TraceId, b: TraceId) std.math.Order {
    return std.mem.order(u8, &a, &b);
}

pub fn formatHex(comptime N: usize, bytes: [N]u8) [N * 2]u8 {
    const alphabet = "0123456789abcdef";
    var out: [N * 2]u8 = undefined;
    for (bytes, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 0x0F];
    }
    return out;
}

pub fn parseHex(comptime N: usize, hex: []const u8) ![N]u8 {
    if (hex.len != N * 2) return error.InvalidHexLength;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = hexNibble(hex[i * 2]) orelse return error.InvalidHexChar;
        const lo = hexNibble(hex[i * 2 + 1]) orelse return error.InvalidHexChar;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn hexNibble(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

pub const BloomFilter = struct {
    bits: []u8,

    pub fn init(allocator: Allocator, expected_items: usize) !BloomFilter {
        const bit_count = @max(@as(usize, 128), expected_items * 10);
        const byte_count = (bit_count + 7) / 8;
        const bits = try allocator.alloc(u8, byte_count);
        @memset(bits, 0);
        return .{ .bits = bits };
    }

    pub fn deinit(self: *BloomFilter, allocator: Allocator) void {
        allocator.free(self.bits);
    }

    pub fn add(self: *BloomFilter, tid: TraceId) void {
        addToBytes(self.bits, tid);
    }

    pub fn mayContain(self: *const BloomFilter, tid: TraceId) bool {
        return mayContainBytes(self.bits, tid);
    }

    pub fn addToBytes(bits: []u8, tid: TraceId) void {
        if (bits.len == 0) return;
        const m: u64 = @intCast(bits.len * 8);
        const h1 = std.mem.readInt(u64, tid[0..8], .little);
        const h2 = std.mem.readInt(u64, tid[8..16], .little) ^ 0x9e3779b97f4a7c15;
        inline for (0..3) |k| {
            const idx: usize = @intCast((h1 +% (@as(u64, k) *% h2)) % m);
            bits[idx >> 3] |= @as(u8, 1) << @intCast(idx & 7);
        }
    }

    pub fn mayContainBytes(bits: []const u8, tid: TraceId) bool {
        if (bits.len == 0) return true;
        const m: u64 = @intCast(bits.len * 8);
        const h1 = std.mem.readInt(u64, tid[0..8], .little);
        const h2 = std.mem.readInt(u64, tid[8..16], .little) ^ 0x9e3779b97f4a7c15;
        inline for (0..3) |k| {
            const idx: usize = @intCast((h1 +% (@as(u64, k) *% h2)) % m);
            if ((bits[idx >> 3] & (@as(u8, 1) << @intCast(idx & 7))) == 0) return false;
        }
        return true;
    }
};

test "TraceId hex round-trip and BloomFilter" {
    const alloc = std.testing.allocator;
    const tid = try parseHex(16, "0123456789abcdef0123456789abcdef");
    const hex = formatHex(16, tid);
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", &hex);

    var bloom: BloomFilter = try .init(alloc, 100);
    defer bloom.deinit(alloc);

    bloom.add(tid);
    try std.testing.expect(bloom.mayContain(tid));

    const other = try parseHex(16, "ffffffffffffffff0000000000000000");
    try std.testing.expect(!bloom.mayContain(other));
}
