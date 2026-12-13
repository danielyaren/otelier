const std = @import("std");
const flate = std.compress.flate;
const Allocator = std.mem.Allocator;
const drain = @import("drain.zig");

pub const MAGIC = "LZG2";
pub const HEADER_SIZE: usize = 40;

pub const LogEntry = struct {
    ts: i64,
    line: []u8,
};

pub const ChunkHeader = struct {
    entry_count: u32,
    template_count: u32,
    min_ts: i64,
    max_ts: i64,
    raw_bytes: u64,
    template_table_len: u32,
};

pub const TemplateSummary = struct {
    text: []u8,
    count: u32,
};

pub const MutableChunk = struct {
    entries: std.ArrayList(LogEntry) = .empty,
    min_ts: i64 = std.math.maxInt(i64),
    max_ts: i64 = std.math.minInt(i64),
    raw_bytes: u64 = 0,

    pub fn deinit(self: *MutableChunk, allocator: Allocator) void {
        for (self.entries.items) |e| {
            allocator.free(e.line);
        }
        self.entries.deinit(allocator);
    }

    pub fn append(self: *MutableChunk, allocator: Allocator, ts: i64, line: []const u8) !void {
        const owned = try allocator.dupe(u8, line);
        errdefer allocator.free(owned);
        try self.entries.append(allocator, .{ .ts = ts, .line = owned });
        if (ts < self.min_ts) self.min_ts = ts;
        if (ts > self.max_ts) self.max_ts = ts;
        self.raw_bytes += 8 + line.len;
    }

    pub fn len(self: *const MutableChunk) usize {
        return self.entries.items.len;
    }

    pub fn encode(self: *MutableChunk, allocator: Allocator) ![]u8 {
        if (self.entries.items.len == 0) return error.EmptyChunk;

        std.mem.sort(LogEntry, self.entries.items, {}, struct {
            fn lessThan(_: void, a: LogEntry, b: LogEntry) bool {
                return a.ts < b.ts;
            }
        }.lessThan);

        const min_ts = self.entries.items[0].ts;
        const max_ts = self.entries.items[self.entries.items.len - 1].ts;
        self.min_ts = min_ts;
        self.max_ts = max_ts;

        var miner_arena: std.heap.ArenaAllocator = .init(allocator);
        defer miner_arena.deinit();
        const ma = miner_arena.allocator();

        var miner: drain.DrainMiner = .init(ma, .{});
        const assigned_tids = try ma.alloc(drain.TemplateId, self.entries.items.len);
        for (self.entries.items, 0..) |entry, i| {
            assigned_tids[i] = try miner.addLine(entry.line);
        }

        var tmpl_table: std.ArrayList(u8) = .empty;
        for (miner.templates.items) |tmpl| {
            try appendIntLE(u32, ma, &tmpl_table, tmpl.count);
            try appendIntLE(u16, ma, &tmpl_table, @intCast(tmpl.tokens.len));
            for (tmpl.tokens) |tok| {
                switch (tok) {
                    .wildcard => try tmpl_table.append(ma, 0),
                    .literal => |lit| {
                        try tmpl_table.append(ma, 1);
                        try appendVarint(ma, &tmpl_table, lit.len);
                        try tmpl_table.appendSlice(ma, lit);
                    },
                }
            }
        }

        var body_plain: std.ArrayList(u8) = .empty;

        var prev_ts: i64 = min_ts;
        for (self.entries.items) |entry| {
            const delta: u64 = @intCast(entry.ts - prev_ts);
            try appendVarint(ma, &body_plain, delta);
            prev_ts = entry.ts;
        }

        for (assigned_tids) |tid| {
            try appendVarint(ma, &body_plain, tid);
        }

        const tmpl_count = miner.templates.items.len;
        const slot_offsets = try ma.alloc(usize, tmpl_count + 1);
        var total_slots: usize = 0;
        for (miner.templates.items, 0..) |tmpl, t_idx| {
            slot_offsets[t_idx] = total_slots;
            total_slots += tmpl.wildcardCount();
        }
        slot_offsets[tmpl_count] = total_slots;

        const columns = try ma.alloc(std.ArrayList(u8), total_slots);
        for (columns) |*col| col.* = .empty;

        var params: std.ArrayList([]const u8) = .empty;
        for (self.entries.items, 0..) |entry, i| {
            const tid = assigned_tids[i];
            const base_slot = slot_offsets[tid];
            try miner.extractParams(ma, tid, entry.line, &params);
            for (params.items, 0..) |p, s_idx| {
                const col = &columns[base_slot + s_idx];
                try appendVarint(ma, col, p.len);
                try col.appendSlice(ma, p);
            }
        }

        for (columns) |col| {
            try appendVarint(ma, &body_plain, col.items.len);
            try body_plain.appendSlice(ma, col.items);
        }

        const compressed_body = try deflateCompressAlloc(ma, body_plain.items);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(allocator, HEADER_SIZE + tmpl_table.items.len + compressed_body.len);

        try out.appendSlice(allocator, MAGIC);
        try appendIntLE(u32, allocator, &out, @intCast(self.entries.items.len));
        try appendIntLE(u32, allocator, &out, @intCast(tmpl_count));
        try appendIntLE(i64, allocator, &out, min_ts);
        try appendIntLE(i64, allocator, &out, max_ts);
        try appendIntLE(u64, allocator, &out, self.raw_bytes);
        try appendIntLE(u32, allocator, &out, @intCast(tmpl_table.items.len));
        try out.appendSlice(allocator, tmpl_table.items);
        try out.appendSlice(allocator, compressed_body);

        return out.toOwnedSlice(allocator);
    }
};

fn deflateCompressAlloc(allocator: Allocator, input: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    try aw.ensureUnusedCapacity(64);

    const win_buf = try allocator.alloc(u8, flate.max_window_len);
    defer allocator.free(win_buf);

    var comp = try flate.Compress.init(&aw.writer, win_buf, .raw, .fastest);
    try comp.writer.writeAll(input);
    try comp.finish();

    return aw.toOwnedSlice();
}

pub fn deflateDecompressAlloc(allocator: Allocator, compressed: []const u8) ![]u8 {
    var fixed_r: std.Io.Reader = .fixed(compressed);
    var decomp: flate.Decompress = .init(&fixed_r, .raw, &.{});
    return decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
}

pub fn readHeader(bytes: []const u8) !ChunkHeader {
    if (bytes.len < HEADER_SIZE) return error.CorruptChunk;
    if (!std.mem.eql(u8, bytes[0..4], MAGIC)) return error.InvalidMagic;
    return .{
        .entry_count = std.mem.readInt(u32, bytes[4..8], .little),
        .template_count = std.mem.readInt(u32, bytes[8..12], .little),
        .min_ts = std.mem.readInt(i64, bytes[12..20], .little),
        .max_ts = std.mem.readInt(i64, bytes[20..28], .little),
        .raw_bytes = std.mem.readInt(u64, bytes[28..36], .little),
        .template_table_len = std.mem.readInt(u32, bytes[36..40], .little),
    };
}

pub fn decodeTemplatesOnly(allocator: Allocator, bytes: []const u8) ![]TemplateSummary {
    const hdr = try readHeader(bytes);
    var pos: usize = HEADER_SIZE;

    const summaries = try allocator.alloc(TemplateSummary, hdr.template_count);
    var initialized: usize = 0;
    errdefer {
        for (summaries[0..initialized]) |s| allocator.free(s.text);
        allocator.free(summaries);
    }

    for (0..hdr.template_count) |t_idx| {
        const count = try readIntLE(u32, bytes, &pos);
        const token_count = try readIntLE(u16, bytes, &pos);

        var text: std.ArrayList(u8) = .empty;
        errdefer text.deinit(allocator);

        for (0..token_count) |k| {
            if (k > 0) try text.append(allocator, ' ');
            const tag = try readByte(bytes, &pos);
            if (tag == 0) {
                try text.appendSlice(allocator, "<*>");
            } else if (tag == 1) {
                const slen = try readVarint(bytes, &pos);
                const slice = try readSlice(bytes, &pos, @intCast(slen));
                try text.appendSlice(allocator, slice);
            } else {
                return error.CorruptChunk;
            }
        }
        summaries[t_idx] = .{
            .text = try text.toOwnedSlice(allocator),
            .count = count,
        };
        initialized += 1;
    }

    return summaries;
}

pub fn decodeEntries(allocator: Allocator, bytes: []const u8) ![]LogEntry {
    var out: std.ArrayList(LogEntry) = .empty;
    errdefer {
        for (out.items) |e| allocator.free(e.line);
        out.deinit(allocator);
    }
    _ = try scanMatchingEntries(
        allocator,
        bytes,
        std.math.minInt(i64),
        std.math.maxInt(i64),
        &.{},
        &out,
    );
    return out.toOwnedSlice(allocator);
}

pub const FilterOp = enum {
    contains,
    not_contains,
};

pub const FilterPred = struct {
    op: FilterOp,
    needle: []const u8,
};

pub const ScanResult = struct {
    entries_scanned: u64 = 0,
    entries_matched: u64 = 0,
};

pub fn scanMatchingEntries(
    allocator: Allocator,
    bytes: []const u8,
    start_ts: i64,
    end_ts: i64,
    filters: []const FilterPred,
    out_matches: *std.ArrayList(LogEntry),
) !ScanResult {
    const hdr = try readHeader(bytes);
    const body_offset = HEADER_SIZE + hdr.template_table_len;
    if (body_offset > bytes.len) return error.CorruptChunk;

    var scratch_arena: std.heap.ArenaAllocator = .init(allocator);
    defer scratch_arena.deinit();
    const sa = scratch_arena.allocator();

    const DecodedToken = union(enum) {
        wildcard,
        literal: []const u8,
    };
    const DecodedTemplate = struct {
        tokens: []DecodedToken,
        wildcard_count: usize,
        slot_offset: usize,
        always_excluded: bool,
        static_match: bool,
    };

    var pos: usize = HEADER_SIZE;
    const templates = try sa.alloc(DecodedTemplate, hdr.template_count);
    var static_buf: std.ArrayList(u8) = .empty;
    var total_slots: usize = 0;
    var any_candidate = false;

    for (0..hdr.template_count) |t_idx| {
        _ = try readIntLE(u32, bytes, &pos);
        const token_count = try readIntLE(u16, bytes, &pos);
        const toks = try sa.alloc(DecodedToken, token_count);
        var wc: usize = 0;
        var excluded = false;

        for (0..token_count) |k| {
            const tag = try readByte(bytes, &pos);
            if (tag == 0) {
                toks[k] = .wildcard;
                wc += 1;
            } else if (tag == 1) {
                const slen = try readVarint(bytes, &pos);
                const lit = try readSlice(bytes, &pos, @intCast(slen));
                toks[k] = .{ .literal = lit };
                for (filters) |f| {
                    if (f.op == .not_contains and std.mem.indexOf(u8, lit, f.needle) != null) {
                        excluded = true;
                    }
                }
            } else {
                return error.CorruptChunk;
            }
        }

        var static_match = false;
        if (!excluded) {
            if (wc == 0) {
                static_buf.clearRetainingCapacity();
                for (toks, 0..) |tok, k| {
                    if (k > 0) try static_buf.append(sa, ' ');
                    try static_buf.appendSlice(sa, tok.literal);
                }
                static_match = matchesPreds(static_buf.items, filters);
                if (!static_match) excluded = true;
            } else {
                var has_neg = false;
                var all_pos_in_literals = true;
                for (filters) |f| {
                    if (f.op == .not_contains) {
                        has_neg = true;
                        break;
                    }
                    var found_in_lit = false;
                    for (toks) |tok| {
                        if (tok == .literal and std.mem.indexOf(u8, tok.literal, f.needle) != null) {
                            found_in_lit = true;
                            break;
                        }
                    }
                    if (!found_in_lit) {
                        all_pos_in_literals = false;
                        break;
                    }
                }
                if (!has_neg and all_pos_in_literals) static_match = true;
            }
        }

        if (!excluded) any_candidate = true;
        templates[t_idx] = .{
            .tokens = toks,
            .wildcard_count = wc,
            .slot_offset = total_slots,
            .always_excluded = excluded,
            .static_match = static_match,
        };
        total_slots += wc;
    }

    if (!any_candidate) {
        return .{ .entries_scanned = hdr.entry_count, .entries_matched = 0 };
    }

    const body = try deflateDecompressAlloc(sa, bytes[body_offset..]);
    var bpos: usize = 0;

    const timestamps = try sa.alloc(i64, hdr.entry_count);
    var cur_ts = hdr.min_ts;
    for (0..hdr.entry_count) |i| {
        const delta = try readVarint(body, &bpos);
        cur_ts += @intCast(delta);
        timestamps[i] = cur_ts;
    }

    const tids = try sa.alloc(u32, hdr.entry_count);
    for (0..hdr.entry_count) |i| {
        const tid = try readVarint(body, &bpos);
        if (tid >= hdr.template_count) return error.CorruptChunk;
        tids[i] = @intCast(tid);
    }

    const ColCursor = struct {
        data: []const u8,
        pos: usize = 0,
    };
    const cols = try sa.alloc(ColCursor, total_slots);
    for (0..total_slots) |s| {
        const clen = try readVarint(body, &bpos);
        cols[s] = .{ .data = try readSlice(body, &bpos, @intCast(clen)) };
    }

    var line_buf: std.ArrayList(u8) = .empty;
    var res: ScanResult = .{ .entries_scanned = hdr.entry_count };

    for (0..hdr.entry_count) |i| {
        const ts = timestamps[i];
        const tmpl = templates[tids[i]];

        if (ts < start_ts or ts > end_ts or tmpl.always_excluded) {
            for (0..tmpl.wildcard_count) |s_idx| {
                const col = &cols[tmpl.slot_offset + s_idx];
                const plen = try readVarint(col.data, &col.pos);
                _ = try readSlice(col.data, &col.pos, @intCast(plen));
            }
            continue;
        }

        line_buf.clearRetainingCapacity();
        var s_idx: usize = 0;
        for (tmpl.tokens, 0..) |tok, k| {
            if (k > 0) try line_buf.append(sa, ' ');
            switch (tok) {
                .literal => |lit| try line_buf.appendSlice(sa, lit),
                .wildcard => {
                    const col = &cols[tmpl.slot_offset + s_idx];
                    s_idx += 1;
                    const plen = try readVarint(col.data, &col.pos);
                    const p = try readSlice(col.data, &col.pos, @intCast(plen));
                    try line_buf.appendSlice(sa, p);
                },
            }
        }

        if (tmpl.static_match or matchesPreds(line_buf.items, filters)) {
            res.entries_matched += 1;
            try out_matches.append(allocator, .{
                .ts = ts,
                .line = try allocator.dupe(u8, line_buf.items),
            });
        }
    }

    return res;
}

fn matchesPreds(line: []const u8, filters: []const FilterPred) bool {
    for (filters) |f| {
        const found = std.mem.indexOf(u8, line, f.needle) != null;
        switch (f.op) {
            .contains => if (!found) return false,
            .not_contains => if (found) return false,
        }
    }
    return true;
}

fn appendIntLE(comptime T: type, allocator: Allocator, list: *std.ArrayList(u8), val: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, val, .little);
    try list.appendSlice(allocator, &buf);
}

fn readIntLE(comptime T: type, bytes: []const u8, pos: *usize) !T {
    const n = @sizeOf(T);
    if (pos.* + n > bytes.len) return error.CorruptChunk;
    const val = std.mem.readInt(T, bytes[pos.*..][0..n], .little);
    pos.* += n;
    return val;
}

fn readByte(bytes: []const u8, pos: *usize) !u8 {
    if (pos.* >= bytes.len) return error.CorruptChunk;
    const b = bytes[pos.*];
    pos.* += 1;
    return b;
}

fn readSlice(bytes: []const u8, pos: *usize, len: usize) ![]const u8 {
    if (pos.* + len > bytes.len) return error.CorruptChunk;
    const s = bytes[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

pub fn appendVarint(allocator: Allocator, list: *std.ArrayList(u8), value: u64) !void {
    var v = value;
    while (true) {
        var byte: u8 = @intCast(v & 0x7F);
        v >>= 7;
        if (v != 0) byte |= 0x80;
        try list.append(allocator, byte);
        if (v == 0) break;
    }
}

pub fn readVarint(bytes: []const u8, pos: *usize) !u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        const byte = try readByte(bytes, pos);
        result |= @as(u64, byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) return result;
        if (shift >= 63) return error.CorruptChunk;
        shift += 7;
    }
}

test "MutableChunk encode & decode round-trip with LZG2 columnar + deflate compression" {
    const alloc = std.testing.allocator;
    var chunk: MutableChunk = .{};
    defer chunk.deinit(alloc);

    const sample_lines = [_][]const u8{
        "INFO HTTP GET /api/v1/orders/1001 status=200 duration=14ms host=api-01",
        "INFO HTTP GET /api/v1/orders/1002 status=200 duration=9ms host=api-01",
        "INFO HTTP GET /api/v1/orders/1003 status=200 duration=11ms host=api-02",
        "INFO HTTP GET /api/v1/orders/1004 status=200 duration=22ms host=api-01",
        "INFO HTTP GET /api/v1/orders/1005 status=200 duration=7ms host=api-02",
        "WARN cache miss key=order:1003 fallback=postgres",
        "WARN cache miss key=order:1004 fallback=postgres",
        "INFO HTTP GET /api/v1/orders/1006 status=200 duration=13ms host=api-01",
    };

    for (sample_lines, 0..) |line, i| {
        const ts: i64 = 1_700_000_000 + @as(i64, @intCast((sample_lines.len - 1 - i) * 5));
        try chunk.append(alloc, ts, line);
    }

    const encoded = try chunk.encode(alloc);
    defer alloc.free(encoded);

    const hdr = try readHeader(encoded);
    try std.testing.expectEqual(@as(u32, sample_lines.len), hdr.entry_count);
    try std.testing.expectEqual(@as(u32, 2), hdr.template_count);
    try std.testing.expect(encoded.len < hdr.raw_bytes);

    const decoded = try decodeEntries(alloc, encoded);
    defer {
        for (decoded) |e| alloc.free(e.line);
        alloc.free(decoded);
    }

    try std.testing.expectEqual(sample_lines.len, decoded.len);
    for (decoded, 0..) |e, i| {
        try std.testing.expectEqualStrings(sample_lines[sample_lines.len - 1 - i], e.line);
    }
}
