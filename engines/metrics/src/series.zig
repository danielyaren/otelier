const std = @import("std");
const flate = std.compress.flate;
const Allocator = std.mem.Allocator;

pub const SeriesId = u32;

pub const Label = struct {
    key: []const u8,
    value: []const u8,
};

pub const Sample = struct {
    ts_ms: i64,
    value: f64,
};

pub const SeriesKey = struct {
    name: []u8,
    labels: []Label,
    canonical: []u8,

    pub fn init(allocator: Allocator, name: []const u8, input_labels: []const Label) !SeriesKey {
        const owned_name = try allocator.dupe(u8, name);
        errdefer allocator.free(owned_name);

        const owned = try allocator.alloc(Label, input_labels.len);
        var init_n: usize = 0;
        errdefer {
            for (owned[0..init_n]) |l| {
                allocator.free(l.key);
                allocator.free(l.value);
            }
            allocator.free(owned);
        }
        for (input_labels, 0..) |l, i| {
            const k = try allocator.dupe(u8, l.key);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, l.value);
            owned[i] = .{ .key = k, .value = v };
            init_n += 1;
        }
        std.mem.sort(Label, owned, {}, struct {
            fn lessThan(_: void, a: Label, b: Label) bool {
                const o = std.mem.order(u8, a.key, b.key);
                if (o != .eq) return o == .lt;
                return std.mem.order(u8, a.value, b.value) == .lt;
            }
        }.lessThan);

        const canonical = try formatCanonical(allocator, owned_name, owned);
        return .{ .name = owned_name, .labels = owned, .canonical = canonical };
    }

    pub fn deinit(self: *SeriesKey, allocator: Allocator) void {
        allocator.free(self.name);
        for (self.labels) |l| {
            allocator.free(l.key);
            allocator.free(l.value);
        }
        allocator.free(self.labels);
        allocator.free(self.canonical);
    }

    pub fn get(self: *const SeriesKey, key: []const u8) ?[]const u8 {
        for (self.labels) |l| {
            if (std.mem.eql(u8, l.key, key)) return l.value;
        }
        return null;
    }
};

pub fn formatCanonical(allocator: Allocator, name: []const u8, sorted: []const Label) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, name);
    try buf.append(allocator, '{');
    for (sorted, 0..) |l, i| {
        if (i > 0) try buf.appendSlice(allocator, ", ");
        try buf.appendSlice(allocator, l.key);
        try buf.appendSlice(allocator, "=\"");
        try buf.appendSlice(allocator, l.value);
        try buf.append(allocator, '"');
    }
    try buf.append(allocator, '}');
    return buf.toOwnedSlice(allocator);
}

pub const MAGIC = "MZB1";
pub const HEADER_SIZE: usize = 40;

pub const BlockHeader = struct {
    sample_count: u32,
    min_ts_ms: i64,
    max_ts_ms: i64,
    raw_bytes: u64,
    reserved: u64,
};

pub const MutableSeriesChunk = struct {
    samples: std.ArrayList(Sample) = .empty,
    min_ts_ms: i64 = std.math.maxInt(i64),
    max_ts_ms: i64 = std.math.minInt(i64),

    pub fn deinit(self: *MutableSeriesChunk, allocator: Allocator) void {
        self.samples.deinit(allocator);
    }

    pub fn append(self: *MutableSeriesChunk, allocator: Allocator, ts_ms: i64, value: f64) !void {
        try self.samples.append(allocator, .{ .ts_ms = ts_ms, .value = value });
        if (ts_ms < self.min_ts_ms) self.min_ts_ms = ts_ms;
        if (ts_ms > self.max_ts_ms) self.max_ts_ms = ts_ms;
    }

    pub fn len(self: *const MutableSeriesChunk) usize {
        return self.samples.items.len;
    }

    pub fn encode(self: *MutableSeriesChunk, allocator: Allocator) ![]u8 {
        if (self.samples.items.len == 0) return error.EmptyChunk;

        std.mem.sort(Sample, self.samples.items, {}, struct {
            fn lessThan(_: void, a: Sample, b: Sample) bool {
                return a.ts_ms < b.ts_ms;
            }
        }.lessThan);

        const min_ts = self.samples.items[0].ts_ms;
        const max_ts = self.samples.items[self.samples.items.len - 1].ts_ms;
        const raw_bytes: u64 = self.samples.items.len * 16;

        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const aa = arena.allocator();

        var plain: std.ArrayList(u8) = .empty;
        var prev_ts: i64 = min_ts;
        for (self.samples.items) |s| {
            const delta: u64 = @intCast(s.ts_ms - prev_ts);
            try appendVarint(aa, &plain, delta);
            prev_ts = s.ts_ms;
        }

        var prev_bits: u64 = 0;
        for (self.samples.items) |s| {
            const bits: u64 = @bitCast(s.value);
            const xored = bits ^ prev_bits;
            try appendVarint(aa, &plain, xored);
            prev_bits = bits;
        }

        var aw: std.Io.Writer.Allocating = .init(aa);
        try aw.ensureUnusedCapacity(64);
        const win_buf = try aa.alloc(u8, flate.max_window_len);
        var comp = try flate.Compress.init(&aw.writer, win_buf, .raw, .fastest);
        try comp.writer.writeAll(plain.items);
        try comp.finish();
        const compressed = try aw.toOwnedSlice();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(allocator, HEADER_SIZE + compressed.len);
        try out.appendSlice(allocator, MAGIC);
        try appendIntLE(u32, allocator, &out, @intCast(self.samples.items.len));
        try appendIntLE(i64, allocator, &out, min_ts);
        try appendIntLE(i64, allocator, &out, max_ts);
        try appendIntLE(u64, allocator, &out, raw_bytes);
        try appendIntLE(u64, allocator, &out, 0);
        try out.appendSlice(allocator, compressed);
        return out.toOwnedSlice(allocator);
    }
};

pub fn readHeader(bytes: []const u8) !BlockHeader {
    if (bytes.len < HEADER_SIZE) return error.CorruptChunk;
    if (!std.mem.eql(u8, bytes[0..4], MAGIC)) return error.InvalidMagic;
    return .{
        .sample_count = std.mem.readInt(u32, bytes[4..8], .little),
        .min_ts_ms = std.mem.readInt(i64, bytes[8..16], .little),
        .max_ts_ms = std.mem.readInt(i64, bytes[16..24], .little),
        .raw_bytes = std.mem.readInt(u64, bytes[24..32], .little),
        .reserved = std.mem.readInt(u64, bytes[32..40], .little),
    };
}

pub fn decodeSamples(allocator: Allocator, bytes: []const u8) ![]Sample {
    if (bytes.len < 40) return error.CorruptChunk;
    const hdr = try readHeader(bytes);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var fixed_r: std.Io.Reader = .fixed(bytes[40..]);
    var decomp: flate.Decompress = .init(&fixed_r, .raw, &.{});
    const plain = try decomp.reader.allocRemaining(aa, .limited(32 * 1024 * 1024));

    var pos: usize = 0;
    const samples = try allocator.alloc(Sample, hdr.sample_count);
    errdefer allocator.free(samples);

    var cur_ts = hdr.min_ts_ms;
    for (0..hdr.sample_count) |i| {
        const d = try readVarint(plain, &pos);
        cur_ts += @intCast(d);
        samples[i].ts_ms = cur_ts;
    }

    var prev_bits: u64 = 0;
    for (0..hdr.sample_count) |i| {
        const x = try readVarint(plain, &pos);
        const bits = prev_bits ^ x;
        samples[i].value = @bitCast(bits);
        prev_bits = bits;
    }
    return samples;
}

fn appendIntLE(comptime T: type, allocator: Allocator, list: *std.ArrayList(u8), val: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, val, .little);
    try list.appendSlice(allocator, &buf);
}

fn appendVarint(allocator: Allocator, list: *std.ArrayList(u8), value: u64) !void {
    var v = value;
    while (true) {
        var b: u8 = @intCast(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        try list.append(allocator, b);
        if (v == 0) break;
    }
}

fn readVarint(bytes: []const u8, pos: *usize) !u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= bytes.len) return error.CorruptChunk;
        const b = bytes[pos.*];
        pos.* += 1;
        result |= @as(u64, b & 0x7F) << shift;
        if ((b & 0x80) == 0) return result;
        if (shift >= 63) return error.CorruptChunk;
        shift += 7;
    }
}

test "MZB1 delta + XOR float round-trip" {
    const alloc = std.testing.allocator;
    var ch: MutableSeriesChunk = .{};
    defer ch.deinit(alloc);

    for (0..64) |i| {
        const ts: i64 = 1_733_400_000_000 + @as(i64, @intCast(i * 15_000));
        const val: f64 = 42.0 + @as(f64, @floatFromInt(i % 5)) * 0.5;
        try ch.append(alloc, ts, val);
    }

    const encoded = try ch.encode(alloc);
    defer alloc.free(encoded);
    try std.testing.expect(encoded.len < 64 * 16);

    const decoded = try decodeSamples(alloc, encoded);
    defer alloc.free(decoded);
    try std.testing.expectEqual(@as(usize, 64), decoded.len);
    try std.testing.expectEqual(@as(f64, 42.0), decoded[0].value);
    try std.testing.expectEqual(@as(f64, 43.5), decoded[3].value);
}
