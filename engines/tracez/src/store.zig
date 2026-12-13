const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const block_mod = @import("block.zig");
const span_mod = @import("span.zig");

pub const Span = span_mod.Span;
pub const TraceId = span_mod.TraceId;
pub const BloomFilter = span_mod.BloomFilter;
pub const MutableBlock = block_mod.MutableBlock;
pub const SearchFilter = block_mod.SearchFilter;
pub const TraceSummary = block_mod.TraceSummary;

pub const INDEX_MAGIC = "TZI1";

pub const StoreConfig = struct {
    max_block_spans: usize = 4096,
};

pub const BlockMeta = struct {
    block_id: u32,
    trace_count: u32,
    span_count: u32,
    min_ts_ns: u64,
    max_ts_ns: u64,
    raw_bytes: u64,
    file_offset: u64,
    file_len: u32,
    bloom: []u8,
};

pub const StoreStats = struct {
    block_count: usize,
    trace_count: u64,
    span_count: u64,
    buffered_spans: usize,
    total_raw_bytes: u64,
    total_encoded_bytes: u64,

    pub fn compressionRatio(self: StoreStats) f64 {
        if (self.total_encoded_bytes == 0) return 1.0;
        return @as(f64, @floatFromInt(self.total_raw_bytes)) / @as(f64, @floatFromInt(self.total_encoded_bytes));
    }
};

pub const LookupStats = struct {
    blocks_total: usize = 0,
    blocks_pruned_by_bloom: usize = 0,
    blocks_read: usize = 0,
    bytes_read: u64 = 0,
};

pub const TraceLookupResult = struct {
    spans: []Span,
    stats: LookupStats,

    pub fn deinit(self: *TraceLookupResult, allocator: Allocator) void {
        for (self.spans) |*s| s.deinit(allocator);
        allocator.free(self.spans);
    }
};

pub const Store = struct {
    allocator: Allocator,
    io: Io,
    dir: Io.Dir,
    blocks_file: Io.File,
    blocks_file_len: u64,
    config: StoreConfig,

    active_block: MutableBlock = .{},
    blocks: std.ArrayList(BlockMeta) = .empty,

    pub fn open(allocator: Allocator, io: Io, dir_path: []const u8, config: StoreConfig) !Store {
        const dir = try Io.Dir.cwd().createDirPathOpen(io, dir_path, .{});
        errdefer dir.close(io);

        const blocks_file = try dir.createFile(io, "blocks.bin", .{
            .read = true,
            .truncate = false,
        });
        errdefer blocks_file.close(io);
        const blocks_file_len = try blocks_file.length(io);

        var store: Store = .{
            .allocator = allocator,
            .io = io,
            .dir = dir,
            .blocks_file = blocks_file,
            .blocks_file_len = blocks_file_len,
            .config = config,
        };
        errdefer store.deinit();

        try store.loadIndexIfExists();
        return store;
    }

    pub fn deinit(self: *Store) void {
        self.active_block.deinit(self.allocator);
        for (self.blocks.items) |b| self.allocator.free(b.bloom);
        self.blocks.deinit(self.allocator);
        self.blocks_file.close(self.io);
        self.dir.close(self.io);
    }

    pub fn ingestSpan(self: *Store, s: Span) !void {
        try self.active_block.append(self.allocator, s);
        if (self.active_block.len() >= self.config.max_block_spans) {
            try self.flushActiveBlock();
        }
    }

    pub fn flush(self: *Store) !void {
        if (self.active_block.len() > 0) {
            try self.flushActiveBlock();
        }
        try self.saveIndex();
    }

    fn flushActiveBlock(self: *Store) !void {
        const encoded = try self.active_block.encode(self.allocator);
        defer self.allocator.free(encoded);

        const hdr = try block_mod.readHeader(encoded);
        const bloom_src = try block_mod.bloomSlice(encoded, hdr);
        const bloom_copy = try self.allocator.dupe(u8, bloom_src);
        errdefer self.allocator.free(bloom_copy);

        const offset = self.blocks_file_len;
        try self.blocks_file.writePositionalAll(self.io, encoded, offset);
        self.blocks_file_len += encoded.len;

        try self.blocks.append(self.allocator, .{
            .block_id = @intCast(self.blocks.items.len),
            .trace_count = hdr.trace_count,
            .span_count = hdr.span_count,
            .min_ts_ns = hdr.min_ts_ns,
            .max_ts_ns = hdr.max_ts_ns,
            .raw_bytes = hdr.raw_bytes,
            .file_offset = offset,
            .file_len = @intCast(encoded.len),
            .bloom = bloom_copy,
        });

        self.active_block.deinit(self.allocator);
        self.active_block = .{};
    }

    pub fn getTrace(self: *const Store, allocator: Allocator, trace_id: TraceId) !TraceLookupResult {
        var result_spans: std.ArrayList(Span) = .empty;
        errdefer {
            for (result_spans.items) |*s| s.deinit(allocator);
            result_spans.deinit(allocator);
        }

        var st: LookupStats = .{ .blocks_total = self.blocks.items.len };

        for (self.blocks.items) |meta| {
            if (!BloomFilter.mayContainBytes(meta.bloom, trace_id)) {
                st.blocks_pruned_by_bloom += 1;
                continue;
            }
            st.blocks_read += 1;
            st.bytes_read += meta.file_len;

            const raw = try self.readBlockBytes(allocator, meta);
            defer allocator.free(raw);

            if (try block_mod.lookupTrace(allocator, raw, trace_id)) |found| {
                defer allocator.free(found);
                try result_spans.appendSlice(allocator, found);
            }
        }

        for (self.active_block.spans.items) |s| {
            if (std.mem.eql(u8, &s.trace_id, &trace_id)) {
                try result_spans.append(allocator, try s.clone(allocator));
            }
        }

        std.mem.sort(Span, result_spans.items, {}, struct {
            fn lessThan(_: void, a: Span, b: Span) bool {
                return a.start_ns < b.start_ns;
            }
        }.lessThan);

        return .{
            .spans = try result_spans.toOwnedSlice(allocator),
            .stats = st,
        };
    }

    pub fn search(self: *const Store, allocator: Allocator, filter: SearchFilter) ![]TraceSummary {
        var out: std.ArrayList(TraceSummary) = .empty;
        errdefer {
            for (out.items) |h| {
                allocator.free(h.root_service);
                allocator.free(h.root_name);
            }
            out.deinit(allocator);
        }

        for (self.blocks.items) |meta| {
            if (out.items.len >= filter.limit) break;
            const raw = try self.readBlockBytes(allocator, meta);
            defer allocator.free(raw);
            try block_mod.searchTraces(allocator, raw, filter, &out);
        }

        // Also search unflushed spans in active_block so newly ingested traces are immediately visible.
        if (out.items.len < filter.limit and self.active_block.spans.items.len > 0) {
            const Agg = struct {
                min_start: u64,
                max_end: u64,
                span_count: u16,
                has_error: bool,
                matched_svc: bool,
                matched_name: bool,
                root_svc: []const u8,
                root_name: []const u8,
            };
            var by_trace: std.AutoHashMapUnmanaged(TraceId, Agg) = .empty;
            defer by_trace.deinit(allocator);

            for (self.active_block.spans.items) |s| {
                const is_root = std.mem.eql(u8, &s.parent_span_id, &span_mod.empty_span_id);
                const svc_hit = if (filter.service) |fs| std.mem.eql(u8, s.service, fs) else true;
                const name_hit = if (filter.name) |fnm| std.mem.eql(u8, s.name, fnm) else true;
                const gop = try by_trace.getOrPut(allocator, s.trace_id);
                if (!gop.found_existing) {
                    gop.value_ptr.* = .{
                        .min_start = s.start_ns,
                        .max_end = s.end_ns,
                        .span_count = 1,
                        .has_error = s.status == .err,
                        .matched_svc = svc_hit,
                        .matched_name = name_hit,
                        .root_svc = s.service,
                        .root_name = s.name,
                    };
                } else {
                    const a = gop.value_ptr;
                    if (s.start_ns < a.min_start) a.min_start = s.start_ns;
                    if (s.end_ns > a.max_end) a.max_end = s.end_ns;
                    a.span_count +|= 1;
                    if (s.status == .err) a.has_error = true;
                    if (svc_hit) a.matched_svc = true;
                    if (name_hit) a.matched_name = true;
                    if (is_root) {
                        a.root_svc = s.service;
                        a.root_name = s.name;
                    }
                }
            }

            var it = by_trace.iterator();
            while (it.next()) |kv| {
                if (out.items.len >= filter.limit) break;
                const tid = kv.key_ptr.*;
                const a = kv.value_ptr.*;
                const dur = if (a.max_end >= a.min_start) a.max_end - a.min_start else 0;
                if (filter.only_errors and !a.has_error) continue;
                if (dur < filter.min_duration_ns) continue;
                if (a.max_end < filter.start_ns or a.min_start > filter.end_ns) continue;
                if (!a.matched_svc or !a.matched_name) continue;

                const svc_dup = try allocator.dupe(u8, a.root_svc);
                errdefer allocator.free(svc_dup);
                const name_dup = try allocator.dupe(u8, a.root_name);
                errdefer allocator.free(name_dup);

                try out.append(allocator, .{
                    .trace_id = tid,
                    .root_service = svc_dup,
                    .root_name = name_dup,
                    .start_ns = a.min_start,
                    .duration_ns = dur,
                    .span_count = a.span_count,
                    .has_error = a.has_error,
                });
            }
        }

        return out.toOwnedSlice(allocator);
    }

    pub fn prune(self: *Store, min_ts_ns: u64, max_bytes: u64) !usize {
        if (self.blocks.items.len == 0) return 0;

        var total_bytes: u64 = 0;
        var has_expired = false;
        for (self.blocks.items) |b| {
            if (min_ts_ns > 0 and b.max_ts_ns < min_ts_ns) {
                has_expired = true;
            } else {
                total_bytes += b.file_len;
            }
        }
        const over_bytes = max_bytes > 0 and total_bytes > max_bytes;
        if (!has_expired and !over_bytes) return 0;

        var keep = try self.allocator.alloc(bool, self.blocks.items.len);
        defer self.allocator.free(keep);
        var kept_bytes: u64 = 0;
        for (self.blocks.items, 0..) |b, idx| {
            if (min_ts_ns > 0 and b.max_ts_ns < min_ts_ns) {
                keep[idx] = false;
            } else {
                keep[idx] = true;
                kept_bytes += b.file_len;
            }
        }
        if (max_bytes > 0 and kept_bytes > max_bytes) {
            for (self.blocks.items, 0..) |b, idx| {
                if (!keep[idx]) continue;
                if (kept_bytes <= max_bytes) break;
                keep[idx] = false;
                kept_bytes -= b.file_len;
            }
        }

        const tmp_file = try self.dir.createFile(self.io, "blocks.bin.tmp", .{
            .read = true,
            .truncate = true,
        });
        errdefer tmp_file.close(self.io);

        var new_blocks: std.ArrayList(BlockMeta) = .empty;
        errdefer new_blocks.deinit(self.allocator);
        var new_offset: u64 = 0;
        var pruned: usize = 0;

        for (self.blocks.items, 0..) |b, idx| {
            if (!keep[idx]) {
                self.allocator.free(b.bloom);
                pruned += 1;
                continue;
            }
            const raw = try self.readBlockBytes(self.allocator, b);
            defer self.allocator.free(raw);
            try tmp_file.writePositionalAll(self.io, raw, new_offset);
            var updated = b;
            updated.block_id = @intCast(new_blocks.items.len);
            updated.file_offset = new_offset;
            try new_blocks.append(self.allocator, updated);
            new_offset += raw.len;
        }

        tmp_file.close(self.io);
        self.blocks_file.close(self.io);
        try self.dir.rename("blocks.bin.tmp", self.dir, "blocks.bin", self.io);

        self.blocks_file = try self.dir.createFile(self.io, "blocks.bin", .{
            .read = true,
            .truncate = false,
        });
        self.blocks_file_len = new_offset;
        self.blocks.deinit(self.allocator);
        self.blocks = new_blocks;
        try self.saveIndex();
        return pruned;
    }

    pub fn readBlockBytes(self: *const Store, allocator: Allocator, meta: BlockMeta) ![]u8 {
        const buf = try allocator.alloc(u8, meta.file_len);
        errdefer allocator.free(buf);
        const n = try self.blocks_file.readPositionalAll(self.io, buf, meta.file_offset);
        if (n != meta.file_len) return error.UnexpectedEof;
        return buf;
    }

    pub fn stats(self: *const Store) StoreStats {
        var traces: u64 = 0;
        var spans: u64 = 0;
        var raw_b: u64 = 0;
        var enc_b: u64 = 0;
        for (self.blocks.items) |b| {
            traces += b.trace_count;
            spans += b.span_count;
            raw_b += b.raw_bytes;
            enc_b += b.file_len;
        }
        return .{
            .block_count = self.blocks.items.len,
            .trace_count = traces,
            .span_count = spans,
            .buffered_spans = self.active_block.len(),
            .total_raw_bytes = raw_b,
            .total_encoded_bytes = enc_b,
        };
    }

    fn saveIndex(self: *Store) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);

        try out.appendSlice(self.allocator, INDEX_MAGIC);
        try appendIntLE(u32, self.allocator, &out, @intCast(self.blocks.items.len));
        for (self.blocks.items) |b| {
            try appendIntLE(u32, self.allocator, &out, b.block_id);
            try appendIntLE(u32, self.allocator, &out, b.trace_count);
            try appendIntLE(u32, self.allocator, &out, b.span_count);
            try appendIntLE(u64, self.allocator, &out, b.min_ts_ns);
            try appendIntLE(u64, self.allocator, &out, b.max_ts_ns);
            try appendIntLE(u64, self.allocator, &out, b.raw_bytes);
            try appendIntLE(u64, self.allocator, &out, b.file_offset);
            try appendIntLE(u32, self.allocator, &out, b.file_len);
            try appendIntLE(u32, self.allocator, &out, @intCast(b.bloom.len));
            try out.appendSlice(self.allocator, b.bloom);
        }

        try self.dir.writeFile(self.io, .{
            .sub_path = "index.bin",
            .data = out.items,
        });
    }

    fn loadIndexIfExists(self: *Store) !void {
        const file = self.dir.openFile(self.io, "index.bin", .{}) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer file.close(self.io);

        const len = try file.length(self.io);
        if (len == 0) return;

        const data = try self.allocator.alloc(u8, @intCast(len));
        defer self.allocator.free(data);
        const n = try file.readPositionalAll(self.io, data, 0);
        if (n != data.len) return error.CorruptIndex;

        var pos: usize = 0;
        if (data.len < 4 or !std.mem.eql(u8, data[0..4], INDEX_MAGIC)) return error.CorruptIndex;
        pos += 4;

        const count = try readIntLE(u32, data, &pos);
        try self.blocks.ensureTotalCapacity(self.allocator, count);
        for (0..count) |_| {
            const block_id = try readIntLE(u32, data, &pos);
            const trace_count = try readIntLE(u32, data, &pos);
            const span_count = try readIntLE(u32, data, &pos);
            const min_ts_ns = try readIntLE(u64, data, &pos);
            const max_ts_ns = try readIntLE(u64, data, &pos);
            const raw_bytes = try readIntLE(u64, data, &pos);
            const file_offset = try readIntLE(u64, data, &pos);
            const file_len = try readIntLE(u32, data, &pos);
            const bloom_len = try readIntLE(u32, data, &pos);
            const bloom_slice = try readSlice(data, &pos, bloom_len);
            try self.blocks.append(self.allocator, .{
                .block_id = block_id,
                .trace_count = trace_count,
                .span_count = span_count,
                .min_ts_ns = min_ts_ns,
                .max_ts_ns = max_ts_ns,
                .raw_bytes = raw_bytes,
                .file_offset = file_offset,
                .file_len = file_len,
                .bloom = try self.allocator.dupe(u8, bloom_slice),
            });
        }
    }
};

fn appendIntLE(comptime T: type, allocator: Allocator, list: *std.ArrayList(u8), val: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, val, .little);
    try list.appendSlice(allocator, &buf);
}

fn readIntLE(comptime T: type, bytes: []const u8, pos: *usize) !T {
    const n = @sizeOf(T);
    if (pos.* + n > bytes.len) return error.CorruptIndex;
    const val = std.mem.readInt(T, bytes[pos.*..][0..n], .little);
    pos.* += n;
    return val;
}

fn readSlice(bytes: []const u8, pos: *usize, len: usize) ![]const u8 {
    if (pos.* + len > bytes.len) return error.CorruptIndex;
    const s = bytes[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

test "tracez Store persist, reload, and Bloom-pruned getTrace" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_tracez_store";
    Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    const t1 = try span_mod.parseHex(16, "aaaaaaaaaaaaaaaa0000000000000001");
    const t2 = try span_mod.parseHex(16, "bbbbbbbbbbbbbbbb0000000000000002");
    const s1 = try span_mod.parseHex(8, "1111111111111111");

    {
        var store: Store = try .open(alloc, io, test_dir, .{ .max_block_spans = 1 });
        defer store.deinit();
        try store.ingestSpan(.{
            .trace_id = t1,
            .span_id = s1,
            .service = "api",
            .name = "GET /items",
            .start_ns = 1000,
            .end_ns = 2500,
        });
        try store.ingestSpan(.{
            .trace_id = t2,
            .span_id = s1,
            .service = "auth",
            .name = "Login",
            .start_ns = 2000,
            .end_ns = 3000,
        });
        try store.flush();
    }

    {
        var store: Store = try .open(alloc, io, test_dir, .{});
        defer store.deinit();
        try std.testing.expectEqual(@as(usize, 2), store.stats().block_count);

        var res = try store.getTrace(alloc, t2);
        defer res.deinit(alloc);
        try std.testing.expectEqual(@as(usize, 1), res.spans.len);
        try std.testing.expectEqualStrings("auth", res.spans[0].service);
        try std.testing.expectEqual(@as(usize, 1), res.stats.blocks_pruned_by_bloom);
        try std.testing.expectEqual(@as(usize, 1), res.stats.blocks_read);
    }
}
