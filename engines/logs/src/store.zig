const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const labels_mod = @import("labels.zig");
const chunk_mod = @import("chunk.zig");

pub const StreamId = labels_mod.StreamId;
pub const Label = labels_mod.Label;
pub const LabelSet = labels_mod.LabelSet;
pub const InvertedLabelIndex = labels_mod.InvertedLabelIndex;
pub const MutableChunk = chunk_mod.MutableChunk;

pub const INDEX_MAGIC = "LZI1";
pub const max_streams: usize = 4096;

pub const StoreConfig = struct {
    max_chunk_entries: usize = 2048,
    enable_wal: bool = true,
};

pub const CompactStats = struct {
    chunks_before: usize,
    chunks_after: usize,
    bytes_before: u64,
    bytes_after: u64,
};

pub const ChunkMeta = struct {
    chunk_id: u32,
    stream_id: StreamId,
    min_ts: i64,
    max_ts: i64,
    entry_count: u32,
    template_count: u32,
    raw_bytes: u64,
    file_offset: u64,
    file_len: u32,
};

pub const StoreStats = struct {
    stream_count: usize,
    chunk_count: usize,
    buffered_entries: usize,
    flushed_entries: u64,
    total_raw_bytes: u64,
    total_encoded_bytes: u64,
    total_templates: u64,

    pub fn compressionRatio(self: StoreStats) f64 {
        if (self.total_encoded_bytes == 0) return 1.0;
        return @as(f64, @floatFromInt(self.total_raw_bytes)) / @as(f64, @floatFromInt(self.total_encoded_bytes));
    }
};

pub const Store = struct {
    allocator: Allocator,
    io: Io,
    dir: Io.Dir,
    chunks_file: Io.File,
    chunks_file_len: u64,
    wal_file: Io.File,
    wal_file_len: u64,
    wal_buf: std.ArrayList(u8) = .empty,
    config: StoreConfig,

    streams: std.ArrayList(LabelSet) = .empty,
    canonical_to_id: std.StringHashMapUnmanaged(StreamId) = .empty,
    label_index: InvertedLabelIndex,
    active_chunks: std.AutoHashMapUnmanaged(StreamId, MutableChunk) = .empty,
    chunks: std.ArrayList(ChunkMeta) = .empty,

    pub fn open(allocator: Allocator, io: Io, dir_path: []const u8, config: StoreConfig) !Store {
        const dir = try Io.Dir.cwd().createDirPathOpen(io, dir_path, .{});
        errdefer dir.close(io);

        const chunks_file = try dir.createFile(io, "chunks.bin", .{
            .read = true,
            .truncate = false,
        });
        errdefer chunks_file.close(io);
        const chunks_file_len = try chunks_file.length(io);

        const wal_file = try dir.createFile(io, "wal.bin", .{
            .read = true,
            .truncate = false,
        });
        errdefer wal_file.close(io);
        const wal_file_len = try wal_file.length(io);

        var store: Store = .{
            .allocator = allocator,
            .io = io,
            .dir = dir,
            .chunks_file = chunks_file,
            .chunks_file_len = chunks_file_len,
            .wal_file = wal_file,
            .wal_file_len = wal_file_len,
            .config = config,
            .label_index = .init(allocator),
        };
        errdefer store.deinit();

        try store.loadIndexIfExists();
        try store.replayWal();
        return store;
    }

    pub fn deinit(self: *Store) void {
        var ac_it = self.active_chunks.valueIterator();
        while (ac_it.next()) |mc| {
            mc.deinit(self.allocator);
        }
        self.active_chunks.deinit(self.allocator);

        for (self.streams.items) |*s| {
            s.deinit(self.allocator);
        }
        self.streams.deinit(self.allocator);
        self.canonical_to_id.deinit(self.allocator);
        self.label_index.deinit();
        self.chunks.deinit(self.allocator);

        self.flushWal() catch |err| {
            std.log.warn("logs WAL flush during deinit failed: {s}", .{@errorName(err)});
        };
        self.wal_buf.deinit(self.allocator);
        self.chunks_file.close(self.io);
        self.wal_file.close(self.io);
        self.dir.close(self.io);
    }

    pub fn getOrCreateStream(self: *Store, input_labels: []const Label) !StreamId {
        if (input_labels.len <= 16) {
            var sorted_buf: [16]Label = undefined;
            @memcpy(sorted_buf[0..input_labels.len], input_labels);
            const sorted = sorted_buf[0..input_labels.len];
            std.mem.sort(Label, sorted, {}, struct {
                fn lessThan(_: void, a: Label, b: Label) bool {
                    const key_ord = std.mem.order(u8, a.key, b.key);
                    if (key_ord != .eq) return key_ord == .lt;
                    return std.mem.order(u8, a.value, b.value) == .lt;
                }
            }.lessThan);

            var key_buf: [512]u8 = undefined;
            var pos: usize = 0;
            var fits = true;
            if (pos + 1 <= key_buf.len) {
                key_buf[pos] = '{';
                pos += 1;
            } else fits = false;

            for (sorted, 0..) |lbl, i| {
                const need = (if (i > 0) @as(usize, 2) else 0) + lbl.key.len + 2 + lbl.value.len + 1;
                if (pos + need + 1 > key_buf.len) {
                    fits = false;
                    break;
                }
                if (i > 0) {
                    key_buf[pos] = ',';
                    key_buf[pos + 1] = ' ';
                    pos += 2;
                }
                @memcpy(key_buf[pos..][0..lbl.key.len], lbl.key);
                pos += lbl.key.len;
                key_buf[pos] = '=';
                key_buf[pos + 1] = '"';
                pos += 2;
                @memcpy(key_buf[pos..][0..lbl.value.len], lbl.value);
                pos += lbl.value.len;
                key_buf[pos] = '"';
                pos += 1;
            }

            if (fits) {
                key_buf[pos] = '}';
                pos += 1;
                if (self.canonical_to_id.get(key_buf[0..pos])) |existing_id| {
                    return existing_id;
                }
            }
        }

        var candidate: LabelSet = try .init(self.allocator, input_labels);
        if (self.canonical_to_id.get(candidate.canonical)) |existing_id| {
            candidate.deinit(self.allocator);
            return existing_id;
        }
        errdefer candidate.deinit(self.allocator);

        if (self.streams.items.len >= max_streams) return error.TooManyStreams;

        const new_id: StreamId = @intCast(self.streams.items.len);
        try self.streams.append(self.allocator, candidate);
        const stored_ptr = &self.streams.items[new_id];
        try self.canonical_to_id.put(self.allocator, stored_ptr.canonical, new_id);
        try self.label_index.indexStream(new_id, stored_ptr);
        return new_id;
    }

    pub fn ingest(self: *Store, input_labels: []const Label, ts: i64, line: []const u8) !void {
        if (self.config.enable_wal) {
            try self.appendWal(input_labels, ts, line);
        }
        try self.ingestInternal(input_labels, ts, line);
    }

    fn ingestInternal(self: *Store, input_labels: []const Label, ts: i64, line: []const u8) !void {
        const stream_id = try self.getOrCreateStream(input_labels);
        const gop = try self.active_chunks.getOrPut(self.allocator, stream_id);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
        }
        try gop.value_ptr.append(self.allocator, ts, line);

        if (gop.value_ptr.len() >= self.config.max_chunk_entries) {
            try self.flushStreamChunk(stream_id, gop.value_ptr);
        }
    }

    pub fn flush(self: *Store) !void {
        var it = self.active_chunks.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.len() > 0) {
                try self.flushStreamChunk(entry.key_ptr.*, entry.value_ptr);
            }
        }
        try self.saveIndex();
        self.wal_buf.clearRetainingCapacity();
        if (self.wal_file_len > 0) {
            try self.wal_file.setLength(self.io, 0);
            self.wal_file_len = 0;
        }
    }

    pub fn flushWal(self: *Store) !void {
        if (self.wal_buf.items.len == 0) return;
        try self.wal_file.writePositionalAll(self.io, self.wal_buf.items, self.wal_file_len);
        self.wal_file_len += self.wal_buf.items.len;
        self.wal_buf.clearRetainingCapacity();
    }

    pub fn compact(self: *Store, target_entries: usize) !CompactStats {
        try self.flush();
        const chunks_before = self.chunks.items.len;
        const bytes_before = self.chunks_file_len;
        if (chunks_before <= 1) {
            return .{
                .chunks_before = chunks_before,
                .chunks_after = chunks_before,
                .bytes_before = bytes_before,
                .bytes_after = bytes_before,
            };
        }

        var by_stream: std.AutoHashMapUnmanaged(StreamId, std.ArrayList(ChunkMeta)) = .empty;
        defer {
            var it = by_stream.valueIterator();
            while (it.next()) |list| list.deinit(self.allocator);
            by_stream.deinit(self.allocator);
        }
        for (self.chunks.items) |meta| {
            const gop = try by_stream.getOrPut(self.allocator, meta.stream_id);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(self.allocator, meta);
        }

        const tmp_file = try self.dir.createFile(self.io, "chunks.bin.tmp", .{
            .read = true,
            .truncate = true,
        });
        errdefer tmp_file.close(self.io);

        var new_chunks: std.ArrayList(ChunkMeta) = .empty;
        errdefer new_chunks.deinit(self.allocator);
        var new_offset: u64 = 0;

        for (0..self.streams.items.len) |sid_usize| {
            const sid: StreamId = @intCast(sid_usize);
            const list = by_stream.get(sid) orelse continue;

            var merged: MutableChunk = .{};
            defer merged.deinit(self.allocator);

            for (list.items) |meta| {
                const raw = try self.readChunkBytes(self.allocator, meta);
                defer self.allocator.free(raw);
                const entries = try chunk_mod.decodeEntries(self.allocator, raw);
                defer {
                    for (entries) |e| self.allocator.free(e.line);
                    self.allocator.free(entries);
                }

                for (entries) |e| {
                    try merged.append(self.allocator, e.ts, e.line);
                    if (merged.len() >= target_entries) {
                        try writeCompactedChunk(self.allocator, self.io, tmp_file, sid, &merged, &new_chunks, &new_offset);
                    }
                }
            }
            if (merged.len() > 0) {
                try writeCompactedChunk(self.allocator, self.io, tmp_file, sid, &merged, &new_chunks, &new_offset);
            }
        }

        tmp_file.close(self.io);
        self.chunks_file.close(self.io);
        try self.dir.rename("chunks.bin.tmp", self.dir, "chunks.bin", self.io);

        self.chunks_file = try self.dir.createFile(self.io, "chunks.bin", .{
            .read = true,
            .truncate = false,
        });
        self.chunks_file_len = new_offset;

        self.chunks.deinit(self.allocator);
        self.chunks = new_chunks;
        try self.saveIndex();

        return .{
            .chunks_before = chunks_before,
            .chunks_after = self.chunks.items.len,
            .bytes_before = bytes_before,
            .bytes_after = new_offset,
        };
    }

    fn writeCompactedChunk(
        allocator: Allocator,
        io: Io,
        out_file: Io.File,
        stream_id: StreamId,
        mc: *MutableChunk,
        out_metas: *std.ArrayList(ChunkMeta),
        offset: *u64,
    ) !void {
        const encoded = try mc.encode(allocator);
        defer allocator.free(encoded);
        const hdr = try chunk_mod.readHeader(encoded);
        try out_file.writePositionalAll(io, encoded, offset.*);
        try out_metas.append(allocator, .{
            .chunk_id = @intCast(out_metas.items.len),
            .stream_id = stream_id,
            .min_ts = hdr.min_ts,
            .max_ts = hdr.max_ts,
            .entry_count = hdr.entry_count,
            .template_count = hdr.template_count,
            .raw_bytes = hdr.raw_bytes,
            .file_offset = offset.*,
            .file_len = @intCast(encoded.len),
        });
        offset.* += encoded.len;
        mc.deinit(allocator);
        mc.* = .{};
    }

    fn appendWal(self: *Store, input_labels: []const Label, ts: i64, line: []const u8) !void {
        if (input_labels.len > std.math.maxInt(u16)) return error.TooManyLabels;
        for (input_labels) |lbl| {
            if (lbl.key.len > std.math.maxInt(u16) or lbl.value.len > std.math.maxInt(u16)) {
                return error.LabelTooLong;
            }
        }
        if (line.len > std.math.maxInt(u32)) return error.LineTooLong;
        const start_len = self.wal_buf.items.len;
        try appendIntLE(u32, self.allocator, &self.wal_buf, 0);
        try appendIntLE(i64, self.allocator, &self.wal_buf, ts);
        try appendIntLE(u16, self.allocator, &self.wal_buf, @intCast(input_labels.len));
        for (input_labels) |lbl| {
            try appendIntLE(u16, self.allocator, &self.wal_buf, @intCast(lbl.key.len));
            try self.wal_buf.appendSlice(self.allocator, lbl.key);
            try appendIntLE(u16, self.allocator, &self.wal_buf, @intCast(lbl.value.len));
            try self.wal_buf.appendSlice(self.allocator, lbl.value);
        }
        try appendIntLE(u32, self.allocator, &self.wal_buf, @intCast(line.len));
        try self.wal_buf.appendSlice(self.allocator, line);

        const payload_len: u32 = @intCast(self.wal_buf.items.len - start_len - 4);
        std.mem.writeInt(u32, self.wal_buf.items[start_len..][0..4], payload_len, .little);

        if (self.wal_buf.items.len >= 64 * 1024) {
            try self.flushWal();
        }
    }

    fn replayWal(self: *Store) !void {
        if (self.wal_file_len == 0) return;
        const data = try self.allocator.alloc(u8, @intCast(self.wal_file_len));
        defer self.allocator.free(data);
        const n = try self.wal_file.readPositionalAll(self.io, data, 0);

        var pos: usize = 0;
        var tmp_labels: std.ArrayList(Label) = .empty;
        defer tmp_labels.deinit(self.allocator);

        while (pos + 4 <= n) {
            const payload_len = std.mem.readInt(u32, data[pos..][0..4], .little);
            pos += 4;
            if (pos + payload_len > n) break;
            const rec_end = pos + payload_len;

            const ts = try readIntLE(i64, data[0..rec_end], &pos);
            const lcount = try readIntLE(u16, data[0..rec_end], &pos);
            tmp_labels.clearRetainingCapacity();
            for (0..lcount) |_| {
                const klen = try readIntLE(u16, data[0..rec_end], &pos);
                const k = try readSlice(data[0..rec_end], &pos, klen);
                const vlen = try readIntLE(u16, data[0..rec_end], &pos);
                const v = try readSlice(data[0..rec_end], &pos, vlen);
                try tmp_labels.append(self.allocator, .{ .key = k, .value = v });
            }
            const line_len = try readIntLE(u32, data[0..rec_end], &pos);
            const line = try readSlice(data[0..rec_end], &pos, line_len);
            try self.ingestInternal(tmp_labels.items, ts, line);
            pos = rec_end;
        }
    }

    fn flushStreamChunk(self: *Store, stream_id: StreamId, mc: *MutableChunk) !void {
        const encoded = try mc.encode(self.allocator);
        defer self.allocator.free(encoded);

        const hdr = try chunk_mod.readHeader(encoded);
        const offset = self.chunks_file_len;
        try self.chunks_file.writePositionalAll(self.io, encoded, offset);
        self.chunks_file_len += encoded.len;

        const chunk_id: u32 = @intCast(self.chunks.items.len);
        try self.chunks.append(self.allocator, .{
            .chunk_id = chunk_id,
            .stream_id = stream_id,
            .min_ts = hdr.min_ts,
            .max_ts = hdr.max_ts,
            .entry_count = hdr.entry_count,
            .template_count = hdr.template_count,
            .raw_bytes = hdr.raw_bytes,
            .file_offset = offset,
            .file_len = @intCast(encoded.len),
        });

        mc.deinit(self.allocator);
        mc.* = .{};
    }

    pub fn prune(self: *Store, min_ts: i64, max_bytes: u64) !usize {
        if (self.chunks.items.len == 0) return 0;

        var total_bytes: u64 = 0;
        var has_expired = false;
        for (self.chunks.items) |c| {
            if (min_ts > std.math.minInt(i64) and c.max_ts < min_ts) {
                has_expired = true;
            } else {
                total_bytes += c.file_len;
            }
        }
        const over_bytes = max_bytes > 0 and total_bytes > max_bytes;
        if (!has_expired and !over_bytes) return 0;

        // Mark kept chunks: drop expired first, then drop oldest until <= max_bytes
        var keep = try self.allocator.alloc(bool, self.chunks.items.len);
        defer self.allocator.free(keep);
        var kept_bytes: u64 = 0;
        for (self.chunks.items, 0..) |c, idx| {
            if (min_ts > std.math.minInt(i64) and c.max_ts < min_ts) {
                keep[idx] = false;
            } else {
                keep[idx] = true;
                kept_bytes += c.file_len;
            }
        }
        if (max_bytes > 0 and kept_bytes > max_bytes) {
            for (self.chunks.items, 0..) |c, idx| {
                if (!keep[idx]) continue;
                if (kept_bytes <= max_bytes) break;
                keep[idx] = false;
                kept_bytes -= c.file_len;
            }
        }

        const tmp_file = try self.dir.createFile(self.io, "chunks.bin.tmp", .{
            .read = true,
            .truncate = true,
        });
        errdefer tmp_file.close(self.io);

        var new_chunks: std.ArrayList(ChunkMeta) = .empty;
        errdefer new_chunks.deinit(self.allocator);
        var new_offset: u64 = 0;
        var pruned: usize = 0;

        for (self.chunks.items, 0..) |c, idx| {
            if (!keep[idx]) {
                pruned += 1;
                continue;
            }
            const raw = try self.readChunkBytes(self.allocator, c);
            defer self.allocator.free(raw);
            try tmp_file.writePositionalAll(self.io, raw, new_offset);
            var updated = c;
            updated.chunk_id = @intCast(new_chunks.items.len);
            updated.file_offset = new_offset;
            try new_chunks.append(self.allocator, updated);
            new_offset += raw.len;
        }

        tmp_file.close(self.io);
        self.chunks_file.close(self.io);
        try self.dir.rename("chunks.bin.tmp", self.dir, "chunks.bin", self.io);

        self.chunks_file = try self.dir.createFile(self.io, "chunks.bin", .{
            .read = true,
            .truncate = false,
        });
        self.chunks_file_len = new_offset;
        self.chunks.deinit(self.allocator);
        self.chunks = new_chunks;
        try self.saveIndex();
        return pruned;
    }

    pub fn readChunkBytes(self: *const Store, allocator: Allocator, meta: ChunkMeta) ![]u8 {
        const buf = try allocator.alloc(u8, meta.file_len);
        errdefer allocator.free(buf);
        const n = try self.chunks_file.readPositionalAll(self.io, buf, meta.file_offset);
        if (n != meta.file_len) return error.UnexpectedEof;
        return buf;
    }

    pub fn stats(self: *const Store) StoreStats {
        var flushed_entries: u64 = 0;
        var raw_bytes: u64 = 0;
        var encoded_bytes: u64 = 0;
        var total_templates: u64 = 0;
        for (self.chunks.items) |c| {
            flushed_entries += c.entry_count;
            raw_bytes += c.raw_bytes;
            encoded_bytes += c.file_len;
            total_templates += c.template_count;
        }
        var buffered: usize = 0;
        var it = self.active_chunks.valueIterator();
        while (it.next()) |mc| {
            buffered += mc.len();
        }
        return .{
            .stream_count = self.streams.items.len,
            .chunk_count = self.chunks.items.len,
            .buffered_entries = buffered,
            .flushed_entries = flushed_entries,
            .total_raw_bytes = raw_bytes,
            .total_encoded_bytes = encoded_bytes,
            .total_templates = total_templates,
        };
    }

    fn saveIndex(self: *Store) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);

        try out.appendSlice(self.allocator, INDEX_MAGIC);
        try appendIntLE(u32, self.allocator, &out, @intCast(self.streams.items.len));
        for (self.streams.items) |s| {
            try appendIntLE(u16, self.allocator, &out, @intCast(s.labels.len));
            for (s.labels) |lbl| {
                try appendIntLE(u16, self.allocator, &out, @intCast(lbl.key.len));
                try out.appendSlice(self.allocator, lbl.key);
                try appendIntLE(u16, self.allocator, &out, @intCast(lbl.value.len));
                try out.appendSlice(self.allocator, lbl.value);
            }
        }

        try appendIntLE(u32, self.allocator, &out, @intCast(self.chunks.items.len));
        for (self.chunks.items) |c| {
            try appendIntLE(u32, self.allocator, &out, c.chunk_id);
            try appendIntLE(u32, self.allocator, &out, c.stream_id);
            try appendIntLE(i64, self.allocator, &out, c.min_ts);
            try appendIntLE(i64, self.allocator, &out, c.max_ts);
            try appendIntLE(u32, self.allocator, &out, c.entry_count);
            try appendIntLE(u32, self.allocator, &out, c.template_count);
            try appendIntLE(u64, self.allocator, &out, c.raw_bytes);
            try appendIntLE(u64, self.allocator, &out, c.file_offset);
            try appendIntLE(u32, self.allocator, &out, c.file_len);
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

        const stream_count = try readIntLE(u32, data, &pos);
        var tmp_labels: std.ArrayList(Label) = .empty;
        defer tmp_labels.deinit(self.allocator);

        for (0..stream_count) |_| {
            tmp_labels.clearRetainingCapacity();
            const label_count = try readIntLE(u16, data, &pos);
            for (0..label_count) |_| {
                const klen = try readIntLE(u16, data, &pos);
                const k = try readSlice(data, &pos, klen);
                const vlen = try readIntLE(u16, data, &pos);
                const v = try readSlice(data, &pos, vlen);
                try tmp_labels.append(self.allocator, .{ .key = k, .value = v });
            }
            _ = try self.getOrCreateStream(tmp_labels.items);
        }

        const chunk_count = try readIntLE(u32, data, &pos);
        try self.chunks.ensureTotalCapacity(self.allocator, chunk_count);
        for (0..chunk_count) |_| {
            try self.chunks.append(self.allocator, .{
                .chunk_id = try readIntLE(u32, data, &pos),
                .stream_id = try readIntLE(u32, data, &pos),
                .min_ts = try readIntLE(i64, data, &pos),
                .max_ts = try readIntLE(i64, data, &pos),
                .entry_count = try readIntLE(u32, data, &pos),
                .template_count = try readIntLE(u32, data, &pos),
                .raw_bytes = try readIntLE(u64, data, &pos),
                .file_offset = try readIntLE(u64, data, &pos),
                .file_len = try readIntLE(u32, data, &pos),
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

test "Store persist and reload across reopen" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_store_reopen";
    Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    {
        var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_entries = 4 });
        defer store.deinit();

        const api_labels = [_]Label{
            .{ .key = "app", .value = "api" },
            .{ .key = "env", .value = "prod" },
        };
        const db_labels = [_]Label{
            .{ .key = "app", .value = "postgres" },
            .{ .key = "env", .value = "prod" },
        };

        try store.ingest(&api_labels, 1000, "GET /health status=200 latency=1ms");
        try store.ingest(&api_labels, 1001, "GET /health status=200 latency=2ms");
        try store.ingest(&api_labels, 1002, "GET /users/7 status=500 latency=90ms");
        try store.ingest(&db_labels, 1003, "checkpoint complete buffers=42");
        try store.flush();
    }

    {
        var store: Store = try .open(alloc, io, test_dir, .{});
        defer store.deinit();

        const st = store.stats();
        try std.testing.expectEqual(@as(usize, 2), st.stream_count);
        try std.testing.expectEqual(@as(usize, 2), st.chunk_count);
        try std.testing.expectEqual(@as(u64, 4), st.flushed_entries);

        const api_meta = for (store.chunks.items) |c| {
            if (c.stream_id == 0) break c;
        } else unreachable;

        const raw = try store.readChunkBytes(alloc, api_meta);
        defer alloc.free(raw);
        const entries = try chunk_mod.decodeEntries(alloc, raw);
        defer {
            for (entries) |e| alloc.free(e.line);
            alloc.free(entries);
        }
        try std.testing.expectEqual(@as(usize, 3), entries.len);
        try std.testing.expectEqualStrings("GET /users/7 status=500 latency=90ms", entries[2].line);
    }
}

test "Store WAL crash recovery and chunk compaction" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_store_wal_compact";
    Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    const api = [_]Label{.{ .key = "app", .value = "api" }};

    {
        var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_entries = 10, .enable_wal = true });
        defer store.deinit();
        try store.ingest(&api, 100, "INFO req id=1 status=200");
        try store.ingest(&api, 101, "INFO req id=2 status=200");
    }

    {
        var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_entries = 2, .enable_wal = true });
        defer store.deinit();
        try std.testing.expectEqual(@as(u64, 2), store.stats().flushed_entries);

        try store.ingest(&api, 102, "INFO req id=3 status=200");
        try store.ingest(&api, 103, "INFO req id=4 status=200");
        try store.flush();
        try std.testing.expect(store.chunks.items.len >= 2);

        const cs = try store.compact(16);
        try std.testing.expectEqual(@as(usize, 1), cs.chunks_after);
        try std.testing.expectEqual(@as(u64, 4), store.stats().flushed_entries);
    }
}
