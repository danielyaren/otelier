const std = @import("std");
const flate = std.compress.flate;
const Allocator = std.mem.Allocator;
const span_mod = @import("span.zig");

const Span = span_mod.Span;
const Attr = span_mod.Attr;
const TraceId = span_mod.TraceId;
const BloomFilter = span_mod.BloomFilter;

pub const MAGIC = "TZB2";
pub const HEADER_SIZE: usize = 52;
pub const INDEX_ENTRY_SIZE: usize = 32;
pub const TRACES_PER_PAGE: usize = 64;

pub const BlockHeader = struct {
    trace_count: u32,
    span_count: u32,
    min_ts_ns: u64,
    max_ts_ns: u64,
    raw_bytes: u64,
    bloom_len: u32,
    index_len: u32,
    dict_len: u32,
    page_count: u32,
};

pub const TraceIndexEntry = struct {
    trace_id: TraceId,
    page_offset: u32,
    span_count: u16,
    has_error: bool,
    duration_ns: u64,
};

pub const IndexMatch = struct {
    trace_idx: usize,
    entry: TraceIndexEntry,
};

pub const TraceSummary = struct {
    trace_id: TraceId,
    root_service: []u8,
    root_name: []u8,
    start_ns: u64,
    duration_ns: u64,
    span_count: u16,
    has_error: bool,
};

pub const MutableBlock = struct {
    spans: std.ArrayList(Span) = .empty,
    min_ts_ns: u64 = std.math.maxInt(u64),
    max_ts_ns: u64 = 0,
    raw_bytes: u64 = 0,

    pub fn deinit(self: *MutableBlock, allocator: Allocator) void {
        for (self.spans.items) |*s| s.deinit(allocator);
        self.spans.deinit(allocator);
    }

    pub fn append(self: *MutableBlock, allocator: Allocator, s: Span) !void {
        const owned = try s.clone(allocator);
        errdefer owned.deinit(allocator);
        try self.spans.append(allocator, owned);
        if (owned.start_ns < self.min_ts_ns) self.min_ts_ns = owned.start_ns;
        if (owned.end_ns > self.max_ts_ns) self.max_ts_ns = owned.end_ns;
        var bytes: u64 = 16 + 8 + 8 + 8 + 8 + 2 + owned.service.len + owned.name.len;
        for (owned.attrs) |a| bytes += a.key.len + a.value.len;
        self.raw_bytes += bytes;
    }

    pub fn len(self: *const MutableBlock) usize {
        return self.spans.items.len;
    }

    pub fn encode(self: *MutableBlock, allocator: Allocator) ![]u8 {
        if (self.spans.items.len == 0) return error.EmptyBlock;

        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const aa = arena.allocator();

        std.mem.sort(Span, self.spans.items, {}, struct {
            fn lessThan(_: void, a: Span, b: Span) bool {
                const ord = span_mod.orderTraceId(a.trace_id, b.trace_id);
                if (ord != .eq) return ord == .lt;
                return a.start_ns < b.start_ns;
            }
        }.lessThan);

        var trace_count: usize = 0;
        {
            var i: usize = 0;
            while (i < self.spans.items.len) {
                const tid = self.spans.items[i].trace_id;
                trace_count += 1;
                i += 1;
                while (i < self.spans.items.len and std.mem.eql(u8, &self.spans.items[i].trace_id, &tid)) {
                    i += 1;
                }
            }
        }

        const page_count = (trace_count + TRACES_PER_PAGE - 1) / TRACES_PER_PAGE;
        var bloom: BloomFilter = try .init(aa, trace_count);

        var dict_map: std.StringHashMapUnmanaged(u32) = .empty;
        var dict_list: std.ArrayList([]const u8) = .empty;

        var index_buf: std.ArrayList(u8) = .empty;
        try index_buf.ensureTotalCapacity(aa, trace_count * INDEX_ENTRY_SIZE);

        var page_table: std.ArrayList(u32) = .empty;
        try page_table.ensureTotalCapacity(aa, page_count + 1);
        var compressed_pages: std.ArrayList(u8) = .empty;
        var page_plain: std.ArrayList(u8) = .empty;

        const block_min_ts = self.min_ts_ns;
        const win_buf = try aa.alloc(u8, flate.max_window_len);

        var i: usize = 0;
        var t_idx: usize = 0;
        while (i < self.spans.items.len) {
            const start_i = i;
            const tid = self.spans.items[start_i].trace_id;
            var t_min_start: u64 = self.spans.items[start_i].start_ns;
            var t_max_end: u64 = self.spans.items[start_i].end_ns;
            var has_error = self.spans.items[start_i].status == .err;
            i += 1;
            while (i < self.spans.items.len and std.mem.eql(u8, &self.spans.items[i].trace_id, &tid)) {
                const sp = self.spans.items[i];
                if (sp.start_ns < t_min_start) t_min_start = sp.start_ns;
                if (sp.end_ns > t_max_end) t_max_end = sp.end_ns;
                if (sp.status == .err) has_error = true;
                i += 1;
            }
            const trace_spans = self.spans.items[start_i..i];
            const page_offset: u32 = @intCast(page_plain.items.len);
            const t_dur: u64 = if (t_max_end >= t_min_start) t_max_end - t_min_start else 0;

            bloom.add(tid);

            try index_buf.appendSlice(aa, &tid);
            try appendIntLE(u32, aa, &index_buf, page_offset);
            try appendIntLE(u16, aa, &index_buf, @intCast(trace_spans.len));
            try index_buf.append(aa, if (has_error) 1 else 0);
            try index_buf.append(aa, 0);
            try appendIntLE(u64, aa, &index_buf, t_dur);

            try appendVarint(aa, &page_plain, t_min_start - block_min_ts);
            for (trace_spans) |sp| {
                try page_plain.appendSlice(aa, &sp.span_id);
                try page_plain.appendSlice(aa, &sp.parent_span_id);
                try appendVarint(aa, &page_plain, try intern(aa, &dict_map, &dict_list, sp.service));
                try appendVarint(aa, &page_plain, try intern(aa, &dict_map, &dict_list, sp.name));
                try page_plain.append(aa, @backingInt(sp.kind));
                try page_plain.append(aa, @backingInt(sp.status));
                try appendVarint(aa, &page_plain, sp.start_ns - t_min_start);
                try appendVarint(aa, &page_plain, sp.durationNs());
                try appendVarint(aa, &page_plain, sp.attrs.len);
                for (sp.attrs) |a| {
                    try appendVarint(aa, &page_plain, try intern(aa, &dict_map, &dict_list, a.key));
                    try appendVarint(aa, &page_plain, try intern(aa, &dict_map, &dict_list, a.value));
                }
            }

            t_idx += 1;
            if (t_idx % TRACES_PER_PAGE == 0 or i == self.spans.items.len) {
                try page_table.append(aa, @intCast(compressed_pages.items.len));
                const comp = try deflateCompressWithBuf(aa, page_plain.items, win_buf);
                try compressed_pages.appendSlice(aa, comp);
                page_plain.clearRetainingCapacity();
            }
        }
        try page_table.append(aa, @intCast(compressed_pages.items.len));

        var dict_buf: std.ArrayList(u8) = .empty;
        try appendIntLE(u32, aa, &dict_buf, @intCast(dict_list.items.len));
        for (dict_list.items) |s| {
            try appendVarint(aa, &dict_buf, s.len);
            try dict_buf.appendSlice(aa, s);
        }

        const page_table_bytes = page_table.items.len * 4;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(
            allocator,
            HEADER_SIZE + bloom.bits.len + index_buf.items.len + dict_buf.items.len + page_table_bytes + compressed_pages.items.len,
        );

        try out.appendSlice(allocator, MAGIC);
        try appendIntLE(u32, allocator, &out, @intCast(trace_count));
        try appendIntLE(u32, allocator, &out, @intCast(self.spans.items.len));
        try appendIntLE(u64, allocator, &out, self.min_ts_ns);
        try appendIntLE(u64, allocator, &out, self.max_ts_ns);
        try appendIntLE(u64, allocator, &out, self.raw_bytes);
        try appendIntLE(u32, allocator, &out, @intCast(bloom.bits.len));
        try appendIntLE(u32, allocator, &out, @intCast(index_buf.items.len));
        try appendIntLE(u32, allocator, &out, @intCast(dict_buf.items.len));
        try appendIntLE(u32, allocator, &out, @intCast(page_count));
        try out.appendSlice(allocator, bloom.bits);
        try out.appendSlice(allocator, index_buf.items);
        try out.appendSlice(allocator, dict_buf.items);
        for (page_table.items) |poff| {
            try appendIntLE(u32, allocator, &out, poff);
        }
        try out.appendSlice(allocator, compressed_pages.items);

        return out.toOwnedSlice(allocator);
    }
};

fn intern(
    allocator: Allocator,
    map: *std.StringHashMapUnmanaged(u32),
    list: *std.ArrayList([]const u8),
    s: []const u8,
) !u32 {
    if (map.get(s)) |id| return id;
    const id: u32 = @intCast(list.items.len);
    try list.append(allocator, s);
    try map.put(allocator, s, id);
    return id;
}

pub fn readHeader(bytes: []const u8) !BlockHeader {
    if (bytes.len < HEADER_SIZE) return error.CorruptBlock;
    if (!std.mem.eql(u8, bytes[0..4], MAGIC)) return error.InvalidMagic;
    return .{
        .trace_count = std.mem.readInt(u32, bytes[4..8], .little),
        .span_count = std.mem.readInt(u32, bytes[8..12], .little),
        .min_ts_ns = std.mem.readInt(u64, bytes[12..20], .little),
        .max_ts_ns = std.mem.readInt(u64, bytes[20..28], .little),
        .raw_bytes = std.mem.readInt(u64, bytes[28..36], .little),
        .bloom_len = std.mem.readInt(u32, bytes[36..40], .little),
        .index_len = std.mem.readInt(u32, bytes[40..44], .little),
        .dict_len = std.mem.readInt(u32, bytes[44..48], .little),
        .page_count = std.mem.readInt(u32, bytes[48..52], .little),
    };
}

pub fn bloomSlice(bytes: []const u8, hdr: BlockHeader) ![]const u8 {
    const end = HEADER_SIZE + hdr.bloom_len;
    if (end > bytes.len) return error.CorruptBlock;
    return bytes[HEADER_SIZE..end];
}

pub fn findTraceIndex(bytes: []const u8, hdr: BlockHeader, target_id: TraceId) !?IndexMatch {
    const idx_start = HEADER_SIZE + hdr.bloom_len;
    const idx_end = idx_start + hdr.index_len;
    if (idx_end > bytes.len or hdr.index_len != hdr.trace_count * INDEX_ENTRY_SIZE) {
        return error.CorruptBlock;
    }

    var lo: usize = 0;
    var hi: usize = hdr.trace_count;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const off = idx_start + mid * INDEX_ENTRY_SIZE;
        const ord = std.mem.order(u8, bytes[off..][0..16], &target_id);
        switch (ord) {
            .eq => return .{
                .trace_idx = mid,
                .entry = readIndexEntry(bytes[off..][0..INDEX_ENTRY_SIZE]),
            },
            .lt => lo = mid + 1,
            .gt => hi = mid,
        }
    }
    return null;
}

fn readIndexEntry(entry: *const [INDEX_ENTRY_SIZE]u8) TraceIndexEntry {
    return .{
        .trace_id = entry[0..16].*,
        .page_offset = std.mem.readInt(u32, entry[16..20], .little),
        .span_count = std.mem.readInt(u16, entry[20..22], .little),
        .has_error = entry[22] != 0,
        .duration_ns = std.mem.readInt(u64, entry[24..32], .little),
    };
}

fn pageSlice(bytes: []const u8, hdr: BlockHeader, page_idx: usize) ![]const u8 {
    const pt_start = HEADER_SIZE + hdr.bloom_len + hdr.index_len + hdr.dict_len;
    const pages_start = pt_start + (hdr.page_count + 1) * 4;
    if (page_idx >= hdr.page_count or pages_start > bytes.len) return error.CorruptBlock;

    const p_start = std.mem.readInt(u32, bytes[pt_start + page_idx * 4 ..][0..4], .little);
    const p_end = std.mem.readInt(u32, bytes[pt_start + (page_idx + 1) * 4 ..][0..4], .little);
    if (pages_start + p_end > bytes.len or p_start > p_end) return error.CorruptBlock;
    return bytes[pages_start + p_start .. pages_start + p_end];
}

pub fn lookupTrace(allocator: Allocator, bytes: []const u8, target_id: TraceId) !?[]Span {
    const hdr = try readHeader(bytes);
    const bloom = try bloomSlice(bytes, hdr);
    if (!BloomFilter.mayContainBytes(bloom, target_id)) return null;

    const match = (try findTraceIndex(bytes, hdr, target_id)) orelse return null;

    var sa_arena: std.heap.ArenaAllocator = .init(allocator);
    defer sa_arena.deinit();
    const sa = sa_arena.allocator();

    const dict_start = HEADER_SIZE + hdr.bloom_len + hdr.index_len;
    if (hdr.dict_len > bytes.len - dict_start) return error.CorruptBlock;
    const dict = try decodeDict(sa, bytes[dict_start .. dict_start + hdr.dict_len]);

    const page_idx = match.trace_idx / TRACES_PER_PAGE;
    const comp_page = try pageSlice(bytes, hdr, page_idx);
    const page_body = try deflateDecompressAlloc(sa, comp_page);

    return try decodeTraceAtOffset(allocator, page_body, dict, hdr.min_ts_ns, match.entry);
}

pub const SearchFilter = struct {
    service: ?[]const u8 = null,
    name: ?[]const u8 = null,
    min_duration_ns: u64 = 0,
    start_ns: u64 = 0,
    end_ns: u64 = std.math.maxInt(u64),
    only_errors: bool = false,
    limit: usize = 50,
};

pub fn searchTraces(
    allocator: Allocator,
    bytes: []const u8,
    filter: SearchFilter,
    out: *std.ArrayList(TraceSummary),
) !void {
    const hdr = try readHeader(bytes);
    if (hdr.max_ts_ns < filter.start_ns or hdr.min_ts_ns > filter.end_ns) return;
    const idx_start = HEADER_SIZE + hdr.bloom_len;
    const dict_start = idx_start + hdr.index_len;
    if (dict_start + hdr.dict_len > bytes.len) return error.CorruptBlock;

    var sa_arena: std.heap.ArenaAllocator = .init(allocator);
    defer sa_arena.deinit();
    const sa = sa_arena.allocator();

    const dict = try decodeDict(sa, bytes[dict_start .. dict_start + hdr.dict_len]);
    if (filter.service) |svc| {
        if (!dictContains(dict, svc)) return;
    }
    if (filter.name) |nm| {
        if (!dictContains(dict, nm)) return;
    }

    var cached_page_idx: ?usize = null;
    var cached_page_body: []const u8 = &.{};

    for (0..hdr.trace_count) |t_idx| {
        if (out.items.len >= filter.limit) break;
        const off = idx_start + t_idx * INDEX_ENTRY_SIZE;
        const entry = readIndexEntry(bytes[off..][0..INDEX_ENTRY_SIZE]);
        if (filter.only_errors and !entry.has_error) continue;
        if (entry.duration_ns < filter.min_duration_ns) continue;

        const pidx = t_idx / TRACES_PER_PAGE;
        if (cached_page_idx == null or cached_page_idx.? != pidx) {
            const comp_page = try pageSlice(bytes, hdr, pidx);
            cached_page_body = try deflateDecompressAlloc(sa, comp_page);
            cached_page_idx = pidx;
        }

        var pos: usize = entry.page_offset;
        const t_min_start = hdr.min_ts_ns + try readVarint(cached_page_body, &pos);
        if (t_min_start + entry.duration_ns < filter.start_ns or t_min_start > filter.end_ns) {
            continue;
        }

        var matched_svc = filter.service == null;
        var matched_name = filter.name == null;
        var root_svc: []const u8 = "";
        var root_name: []const u8 = "";

        for (0..entry.span_count) |s_idx| {
            _ = try readSlice(cached_page_body, &pos, 8);
            const parent = try readSlice(cached_page_body, &pos, 8);
            const svc_id = try readVarint(cached_page_body, &pos);
            const name_id = try readVarint(cached_page_body, &pos);
            _ = try readByte(cached_page_body, &pos);
            _ = try readByte(cached_page_body, &pos);
            _ = try readVarint(cached_page_body, &pos);
            _ = try readVarint(cached_page_body, &pos);
            const acount = try readVarint(cached_page_body, &pos);
            for (0..@as(usize, @intCast(acount))) |_| {
                _ = try readVarint(cached_page_body, &pos);
                _ = try readVarint(cached_page_body, &pos);
            }

            if (svc_id >= dict.len or name_id >= dict.len) return error.CorruptBlock;
            const svc = dict[@intCast(svc_id)];
            const nm = dict[@intCast(name_id)];

            if (s_idx == 0 or std.mem.eql(u8, parent, &span_mod.empty_span_id)) {
                root_svc = svc;
                root_name = nm;
            }
            if (filter.service) |want| {
                if (std.mem.eql(u8, svc, want)) matched_svc = true;
            }
            if (filter.name) |want| {
                if (std.mem.indexOf(u8, nm, want) != null) matched_name = true;
            }
        }

        if (matched_svc and matched_name) {
            const rs = try allocator.dupe(u8, root_svc);
            errdefer allocator.free(rs);
            const rn = try allocator.dupe(u8, root_name);
            try out.append(allocator, .{
                .trace_id = entry.trace_id,
                .root_service = rs,
                .root_name = rn,
                .start_ns = t_min_start,
                .duration_ns = entry.duration_ns,
                .span_count = entry.span_count,
                .has_error = entry.has_error,
            });
        }
    }
}

fn decodeTraceAtOffset(
    allocator: Allocator,
    body: []const u8,
    dict: []const []const u8,
    block_min_ts: u64,
    entry: TraceIndexEntry,
) ![]Span {
    var pos: usize = entry.page_offset;
    const t_min_start = block_min_ts + try readVarint(body, &pos);

    const spans = try allocator.alloc(Span, entry.span_count);
    var init_n: usize = 0;
    errdefer {
        for (spans[0..init_n]) |*s| s.deinit(allocator);
        allocator.free(spans);
    }

    for (0..entry.span_count) |s_idx| {
        const sid_slice = try readSlice(body, &pos, 8);
        const pid_slice = try readSlice(body, &pos, 8);
        const svc_id = try readVarint(body, &pos);
        const name_id = try readVarint(body, &pos);
        const kind: span_mod.SpanKind = @fromBackingInt(@intCast(try readByte(body, &pos)));
        const status: span_mod.StatusCode = @fromBackingInt(@intCast(try readByte(body, &pos)));
        const start_delta = try readVarint(body, &pos);
        const dur = try readVarint(body, &pos);
        const acount: usize = @intCast(try readVarint(body, &pos));

        if (svc_id >= dict.len or name_id >= dict.len) return error.CorruptBlock;

        const attrs = try allocator.alloc(Attr, acount);
        var a_init: usize = 0;
        errdefer {
            for (attrs[0..a_init]) |a| {
                allocator.free(a.key);
                allocator.free(a.value);
            }
            allocator.free(attrs);
        }
        for (0..acount) |a_idx| {
            const kid = try readVarint(body, &pos);
            const vid = try readVarint(body, &pos);
            if (kid >= dict.len or vid >= dict.len) return error.CorruptBlock;
            const k = try allocator.dupe(u8, dict[@intCast(kid)]);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, dict[@intCast(vid)]);
            attrs[a_idx] = .{ .key = k, .value = v };
            a_init += 1;
        }

        const svc = try allocator.dupe(u8, dict[@intCast(svc_id)]);
        errdefer allocator.free(svc);
        const nm = try allocator.dupe(u8, dict[@intCast(name_id)]);

        spans[s_idx] = .{
            .trace_id = entry.trace_id,
            .span_id = sid_slice[0..8].*,
            .parent_span_id = pid_slice[0..8].*,
            .service = svc,
            .name = nm,
            .kind = kind,
            .status = status,
            .start_ns = t_min_start + start_delta,
            .end_ns = t_min_start + start_delta + dur,
            .attrs = attrs,
        };
        init_n += 1;
    }

    return spans;
}

fn decodeDict(allocator: Allocator, bytes: []const u8) ![]const []const u8 {
    var pos: usize = 0;
    const count = try readIntLE(u32, bytes, &pos);
    const list = try allocator.alloc([]const u8, count);
    for (0..count) |i| {
        const len = try readVarint(bytes, &pos);
        list[i] = try readSlice(bytes, &pos, @intCast(len));
    }
    return list;
}

fn dictContains(dict: []const []const u8, needle: []const u8) bool {
    for (dict) |s| {
        if (std.mem.indexOf(u8, s, needle) != null) return true;
    }
    return false;
}

fn deflateCompressWithBuf(allocator: Allocator, input: []const u8, win_buf: []u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    try aw.ensureUnusedCapacity(64);
    var comp = try flate.Compress.init(&aw.writer, win_buf, .raw, .fastest);
    try comp.writer.writeAll(input);
    try comp.finish();
    return aw.toOwnedSlice();
}

fn deflateDecompressAlloc(allocator: Allocator, compressed: []const u8) ![]u8 {
    var fixed_r: std.Io.Reader = .fixed(compressed);
    var decomp: flate.Decompress = .init(&fixed_r, .raw, &.{});
    return decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
}

fn appendIntLE(comptime T: type, allocator: Allocator, list: *std.ArrayList(u8), val: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, val, .little);
    try list.appendSlice(allocator, &buf);
}

fn readIntLE(comptime T: type, bytes: []const u8, pos: *usize) !T {
    const n = @sizeOf(T);
    if (pos.* + n > bytes.len) return error.CorruptBlock;
    const val = std.mem.readInt(T, bytes[pos.*..][0..n], .little);
    pos.* += n;
    return val;
}

fn readByte(bytes: []const u8, pos: *usize) !u8 {
    if (pos.* >= bytes.len) return error.CorruptBlock;
    const b = bytes[pos.*];
    pos.* += 1;
    return b;
}

fn readSlice(bytes: []const u8, pos: *usize, len: usize) ![]const u8 {
    if (pos.* + len > bytes.len) return error.CorruptBlock;
    const s = bytes[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

fn appendVarint(allocator: Allocator, list: *std.ArrayList(u8), value: u64) !void {
    var v = value;
    while (true) {
        var byte: u8 = @intCast(v & 0x7F);
        v >>= 7;
        if (v != 0) byte |= 0x80;
        try list.append(allocator, byte);
        if (v == 0) break;
    }
}

fn readVarint(bytes: []const u8, pos: *usize) !u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        const byte = try readByte(bytes, pos);
        result |= @as(u64, byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) return result;
        if (shift >= 63) return error.CorruptBlock;
        shift += 7;
    }
}

test "TZB2 paged block encode, Bloom lookup, and search" {
    const alloc = std.testing.allocator;
    var blk: MutableBlock = .{};
    defer blk.deinit(alloc);

    const t1 = try span_mod.parseHex(16, "00000000000000000000000000000001");
    const t2 = try span_mod.parseHex(16, "00000000000000000000000000000002");
    const s1 = try span_mod.parseHex(8, "0000000000000001");
    const s2 = try span_mod.parseHex(8, "0000000000000002");

    try blk.append(alloc, .{
        .trace_id = t1,
        .span_id = s1,
        .service = "gateway",
        .name = "GET /checkout",
        .kind = .server,
        .status = .ok,
        .start_ns = 1_000_000_000,
        .end_ns = 1_050_000_000,
    });
    try blk.append(alloc, .{
        .trace_id = t1,
        .span_id = s2,
        .parent_span_id = s1,
        .service = "payments",
        .name = "POST /charge",
        .kind = .client,
        .status = .err,
        .start_ns = 1_010_000_000,
        .end_ns = 1_045_000_000,
        .attrs = &.{.{ .key = "http.status_code", .value = "500" }},
    });
    try blk.append(alloc, .{
        .trace_id = t2,
        .span_id = s1,
        .service = "auth",
        .name = "VerifyToken",
        .kind = .internal,
        .status = .ok,
        .start_ns = 1_000_000_000,
        .end_ns = 1_002_000_000,
    });

    const encoded = try blk.encode(alloc);
    defer alloc.free(encoded);

    const found = (try lookupTrace(alloc, encoded, t1)).?;
    defer {
        for (found) |*s| s.deinit(alloc);
        alloc.free(found);
    }
    try std.testing.expectEqual(@as(usize, 2), found.len);
    try std.testing.expectEqualStrings("payments", found[1].service);

    var hits: std.ArrayList(TraceSummary) = .empty;
    defer {
        for (hits.items) |h| {
            alloc.free(h.root_service);
            alloc.free(h.root_name);
        }
        hits.deinit(alloc);
    }
    try searchTraces(alloc, encoded, .{ .only_errors = true }, &hits);
    try std.testing.expectEqual(@as(usize, 1), hits.items.len);
    try std.testing.expectEqualSlices(u8, &t1, &hits.items[0].trace_id);
}
