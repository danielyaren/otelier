const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const series_mod = @import("series.zig");

pub const SeriesId = series_mod.SeriesId;
pub const Label = series_mod.Label;
pub const Sample = series_mod.Sample;
pub const SeriesKey = series_mod.SeriesKey;
pub const MutableSeriesChunk = series_mod.MutableSeriesChunk;

pub const INDEX_MAGIC = "MZI1";
pub const max_series: usize = 8192;

pub const StoreConfig = struct {
    max_chunk_samples: usize = 512,
};

pub const ChunkMeta = struct {
    series_id: SeriesId,
    min_ts_ms: i64,
    max_ts_ms: i64,
    sample_count: u32,
    raw_bytes: u64,
    file_offset: u64,
    file_len: u32,
};

pub const StoreStats = struct {
    series_count: usize,
    chunk_count: usize,
    sample_count: u64,
    total_raw_bytes: u64,
    total_encoded_bytes: u64,

    pub fn compressionRatio(self: StoreStats) f64 {
        if (self.total_encoded_bytes == 0) return 1.0;
        return @as(f64, @floatFromInt(self.total_raw_bytes)) / @as(f64, @floatFromInt(self.total_encoded_bytes));
    }
};

pub const QuerySeries = struct {
    metric: []u8,
    samples: []Sample,

    pub fn deinit(self: *QuerySeries, allocator: Allocator) void {
        allocator.free(self.metric);
        allocator.free(self.samples);
    }
};

pub const PromQuery = struct {
    metric_name: []const u8,
    matchers: []Label,
    apply_rate: bool = false,
    agg: ?enum { sum, avg } = null,
    group_by: ?[]const u8 = null,

    pub fn deinit(self: *PromQuery, allocator: Allocator) void {
        allocator.free(self.matchers);
    }
};

pub const Store = struct {
    allocator: Allocator,
    io: Io,
    dir: Io.Dir,
    chunks_file: Io.File,
    chunks_file_len: u64,
    config: StoreConfig,

    series: std.ArrayList(SeriesKey) = .empty,
    series_chunks: std.ArrayList(std.ArrayList(usize)) = .empty,
    canonical_to_id: std.StringHashMapUnmanaged(SeriesId) = .empty,
    active: std.AutoHashMapUnmanaged(SeriesId, MutableSeriesChunk) = .empty,
    chunks: std.ArrayList(ChunkMeta) = .empty,
    chunk_cache: std.AutoHashMapUnmanaged(usize, []Sample) = .empty,
    chunk_cache_bytes: usize = 0,

    pub fn open(allocator: Allocator, io: Io, dir_path: []const u8, config: StoreConfig) !Store {
        const dir = try Io.Dir.cwd().createDirPathOpen(io, dir_path, .{});
        errdefer dir.close(io);

        const chunks_file = try dir.createFile(io, "metrics.bin", .{ .read = true, .truncate = false });
        errdefer chunks_file.close(io);
        const chunks_file_len = try chunks_file.length(io);

        var store: Store = .{
            .allocator = allocator,
            .io = io,
            .dir = dir,
            .chunks_file = chunks_file,
            .chunks_file_len = chunks_file_len,
            .config = config,
        };
        errdefer store.deinit();
        try store.loadIndexIfExists();
        return store;
    }

    pub fn deinit(self: *Store) void {
        var cit = self.chunk_cache.valueIterator();
        while (cit.next()) |s| self.allocator.free(s.*);
        self.chunk_cache.deinit(self.allocator);

        var it = self.active.valueIterator();
        while (it.next()) |ch| ch.deinit(self.allocator);
        self.active.deinit(self.allocator);

        for (self.series_chunks.items) |*sc| sc.deinit(self.allocator);
        self.series_chunks.deinit(self.allocator);
        for (self.series.items) |*s| s.deinit(self.allocator);
        self.series.deinit(self.allocator);
        self.canonical_to_id.deinit(self.allocator);
        self.chunks.deinit(self.allocator);
        self.chunks_file.close(self.io);
        self.dir.close(self.io);
    }

    pub fn getOrCreateSeries(self: *Store, name: []const u8, input_labels: []const Label) !SeriesId {
        var cand: SeriesKey = try .init(self.allocator, name, input_labels);
        if (self.canonical_to_id.get(cand.canonical)) |id| {
            cand.deinit(self.allocator);
            return id;
        }
        errdefer cand.deinit(self.allocator);

        if (self.series.items.len >= max_series) return error.TooManySeries;

        const new_id: SeriesId = @intCast(self.series.items.len);
        try self.series.append(self.allocator, cand);
        try self.series_chunks.append(self.allocator, .empty);
        try self.canonical_to_id.put(self.allocator, self.series.items[new_id].canonical, new_id);
        return new_id;
    }

    pub fn ingest(self: *Store, name: []const u8, input_labels: []const Label, ts_ms: i64, value: f64) !void {
        const sid = try self.getOrCreateSeries(name, input_labels);
        const gop = try self.active.getOrPut(self.allocator, sid);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        try gop.value_ptr.append(self.allocator, ts_ms, value);
        if (gop.value_ptr.len() >= self.config.max_chunk_samples) {
            try self.flushSeriesChunk(sid, gop.value_ptr);
        }
    }

    pub fn flush(self: *Store) !void {
        var it = self.active.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.len() > 0) {
                try self.flushSeriesChunk(e.key_ptr.*, e.value_ptr);
            }
        }
        try self.saveIndex();
    }

    fn flushSeriesChunk(self: *Store, sid: SeriesId, ch: *MutableSeriesChunk) !void {
        const encoded = try ch.encode(self.allocator);
        defer self.allocator.free(encoded);
        const hdr = try series_mod.readHeader(encoded);
        const off = self.chunks_file_len;
        try self.chunks_file.writePositionalAll(self.io, encoded, off);
        self.chunks_file_len += encoded.len;

        const chunk_idx = self.chunks.items.len;
        try self.chunks.append(self.allocator, .{
            .series_id = sid,
            .min_ts_ms = hdr.min_ts_ms,
            .max_ts_ms = hdr.max_ts_ms,
            .sample_count = hdr.sample_count,
            .raw_bytes = hdr.raw_bytes,
            .file_offset = off,
            .file_len = @intCast(encoded.len),
        });
        try self.series_chunks.items[sid].append(self.allocator, chunk_idx);
        ch.deinit(self.allocator);
        ch.* = .{};
    }

    pub fn prune(self: *Store, min_ts_ms: i64, max_bytes: u64) !usize {
        if (self.chunks.items.len == 0) return 0;

        var total_bytes: u64 = 0;
        var has_expired = false;
        for (self.chunks.items) |c| {
            if (min_ts_ms > std.math.minInt(i64) and c.max_ts_ms < min_ts_ms) {
                has_expired = true;
            } else {
                total_bytes += c.file_len;
            }
        }
        const over_bytes = max_bytes > 0 and total_bytes > max_bytes;
        if (!has_expired and !over_bytes) return 0;

        var keep = try self.allocator.alloc(bool, self.chunks.items.len);
        defer self.allocator.free(keep);
        var kept_bytes: u64 = 0;
        for (self.chunks.items, 0..) |c, idx| {
            if (min_ts_ms > std.math.minInt(i64) and c.max_ts_ms < min_ts_ms) {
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

        const tmp_file = try self.dir.createFile(self.io, "metrics.bin.tmp", .{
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
            const raw = try self.allocator.alloc(u8, c.file_len);
            defer self.allocator.free(raw);
            _ = try self.chunks_file.readPositionalAll(self.io, raw, c.file_offset);
            try tmp_file.writePositionalAll(self.io, raw, new_offset);
            var updated = c;
            updated.file_offset = new_offset;
            try new_chunks.append(self.allocator, updated);
            new_offset += raw.len;
        }

        tmp_file.close(self.io);
        self.chunks_file.close(self.io);
        try self.dir.rename("metrics.bin.tmp", self.dir, "metrics.bin", self.io);

        self.chunks_file = try self.dir.createFile(self.io, "metrics.bin", .{
            .read = true,
            .truncate = false,
        });
        self.chunks_file_len = new_offset;
        self.chunks.deinit(self.allocator);
        self.chunks = new_chunks;

        // Clear chunk cache and rebuild series_chunks index
        var cit = self.chunk_cache.valueIterator();
        while (cit.next()) |s| self.allocator.free(s.*);
        self.chunk_cache.clearRetainingCapacity();
        self.chunk_cache_bytes = 0;

        for (self.series_chunks.items) |*sc| sc.clearRetainingCapacity();
        for (self.chunks.items, 0..) |c, idx| {
            try self.series_chunks.items[c.series_id].append(self.allocator, idx);
        }

        try self.saveIndex();
        return pruned;
    }

    pub fn metricNames(self: *const Store, allocator: Allocator) ![][]u8 {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| allocator.free(n);
            names.deinit(allocator);
        }
        for (self.series.items) |s| {
            const gop = try seen.getOrPut(allocator, s.name);
            if (!gop.found_existing) {
                try names.append(allocator, try allocator.dupe(u8, s.name));
            }
        }
        std.mem.sort([]u8, names.items, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);
        return names.toOwnedSlice(allocator);
    }

    fn getDecodedChunk(self: *Store, idx: usize) ![]const Sample {
        if (self.chunk_cache.get(idx)) |cached| return cached;
        const meta = self.chunks.items[idx];
        const buf = try self.allocator.alloc(u8, meta.file_len);
        defer self.allocator.free(buf);
        _ = try self.chunks_file.readPositionalAll(self.io, buf, meta.file_offset);
        const dec = try series_mod.decodeSamples(self.allocator, buf);
        const dec_bytes = dec.len * @sizeOf(Sample);
        if (self.chunk_cache_bytes + dec_bytes > 32 * 1024 * 1024) {
            var cit = self.chunk_cache.valueIterator();
            while (cit.next()) |s| self.allocator.free(s.*);
            self.chunk_cache.clearRetainingCapacity();
            self.chunk_cache_bytes = 0;
        }
        try self.chunk_cache.put(self.allocator, idx, dec);
        self.chunk_cache_bytes += dec_bytes;
        return dec;
    }

    pub fn query(
        self: *Store,
        allocator: Allocator,
        expr: []const u8,
        start_ms: i64,
        end_ms: i64,
    ) ![]QuerySeries {
        var pq = try parsePromQL(allocator, expr);
        defer pq.deinit(allocator);

        var raw_series: std.ArrayList(QuerySeries) = .empty;
        errdefer {
            for (raw_series.items) |*rs| rs.deinit(allocator);
            raw_series.deinit(allocator);
        }

        for (self.series.items, 0..) |sk, sid_usize| {
            const sid: SeriesId = @intCast(sid_usize);
            if (pq.metric_name.len > 0 and !std.mem.eql(u8, sk.name, pq.metric_name)) continue;
            var ok = true;
            for (pq.matchers) |m| {
                const v = sk.get(m.key);
                if (v == null or !std.mem.eql(u8, v.?, m.value)) {
                    ok = false;
                    break;
                }
            }
            if (!ok) continue;

            const cidxs = self.series_chunks.items[sid].items;
            var est_cap: usize = 0;
            for (cidxs) |cidx| {
                const meta = self.chunks.items[cidx];
                if (meta.max_ts_ms >= start_ms and meta.min_ts_ms <= end_ms) {
                    est_cap += meta.sample_count;
                }
            }
            if (self.active.get(sid)) |ac| est_cap += ac.samples.items.len;

            var pts: std.ArrayList(Sample) = .empty;
            errdefer pts.deinit(allocator);
            try pts.ensureTotalCapacity(allocator, est_cap);

            var last_ts: i64 = std.math.minInt(i64);
            var needs_sort = false;

            for (cidxs) |cidx| {
                const meta = self.chunks.items[cidx];
                if (meta.max_ts_ms < start_ms or meta.min_ts_ms > end_ms) continue;
                const dec = try self.getDecodedChunk(cidx);
                if (meta.min_ts_ms >= start_ms and meta.max_ts_ms <= end_ms) {
                    if (dec.len > 0) {
                        if (dec[0].ts_ms < last_ts) needs_sort = true;
                        last_ts = dec[dec.len - 1].ts_ms;
                        pts.appendSliceAssumeCapacity(dec);
                    }
                } else {
                    for (dec) |s| {
                        if (s.ts_ms >= start_ms and s.ts_ms <= end_ms) {
                            if (s.ts_ms < last_ts) needs_sort = true;
                            last_ts = s.ts_ms;
                            pts.appendAssumeCapacity(s);
                        }
                    }
                }
            }
            if (self.active.get(sid)) |ac| {
                for (ac.samples.items) |s| {
                    if (s.ts_ms >= start_ms and s.ts_ms <= end_ms) {
                        if (s.ts_ms < last_ts) needs_sort = true;
                        last_ts = s.ts_ms;
                        pts.appendAssumeCapacity(s);
                    }
                }
            }

            if (pts.items.len == 0) {
                pts.deinit(allocator);
                continue;
            }
            if (needs_sort) {
                std.mem.sort(Sample, pts.items, {}, struct {
                    fn lessThan(_: void, a: Sample, b: Sample) bool {
                        return a.ts_ms < b.ts_ms;
                    }
                }.lessThan);
            }

            if (pq.apply_rate and pts.items.len >= 2) {
                var prev = pts.items[0];
                var out_len: usize = 0;
                for (pts.items[1..]) |cur| {
                    const dt_sec = @as(f64, @floatFromInt(cur.ts_ms - prev.ts_ms)) / 1000.0;
                    if (dt_sec > 0) {
                        const dv = cur.value - prev.value;
                        pts.items[out_len] = .{
                            .ts_ms = cur.ts_ms,
                            .value = if (dv >= 0) dv / dt_sec else 0,
                        };
                        out_len += 1;
                    }
                    prev = cur;
                }
                pts.items.len = out_len;
            }

            const label_str = if (pq.agg != null)
                if (pq.group_by) |gb| sk.get(gb) orelse "other" else "all"
            else
                sk.canonical;

            try raw_series.append(allocator, .{
                .metric = try allocator.dupe(u8, label_str),
                .samples = try pts.toOwnedSlice(allocator),
            });
        }

        if (pq.agg) |agg_kind| {
            defer {
                for (raw_series.items) |*rs| rs.deinit(allocator);
                raw_series.deinit(allocator);
            }
            return try aggregateSeries(allocator, raw_series.items, agg_kind == .avg);
        }

        return raw_series.toOwnedSlice(allocator);
    }

    pub fn stats(self: *const Store) StoreStats {
        var samples: u64 = 0;
        var raw_b: u64 = 0;
        var enc_b: u64 = 0;
        for (self.chunks.items) |c| {
            samples += c.sample_count;
            raw_b += c.raw_bytes;
            enc_b += c.file_len;
        }
        return .{
            .series_count = self.series.items.len,
            .chunk_count = self.chunks.items.len,
            .sample_count = samples,
            .total_raw_bytes = raw_b,
            .total_encoded_bytes = enc_b,
        };
    }

    fn saveIndex(self: *Store) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, INDEX_MAGIC);
        try appendIntLE(u32, self.allocator, &out, @intCast(self.series.items.len));
        for (self.series.items) |s| {
            try appendIntLE(u16, self.allocator, &out, @intCast(s.name.len));
            try out.appendSlice(self.allocator, s.name);
            try appendIntLE(u16, self.allocator, &out, @intCast(s.labels.len));
            for (s.labels) |l| {
                try appendIntLE(u16, self.allocator, &out, @intCast(l.key.len));
                try out.appendSlice(self.allocator, l.key);
                try appendIntLE(u16, self.allocator, &out, @intCast(l.value.len));
                try out.appendSlice(self.allocator, l.value);
            }
        }
        try appendIntLE(u32, self.allocator, &out, @intCast(self.chunks.items.len));
        for (self.chunks.items) |c| {
            try appendIntLE(u32, self.allocator, &out, c.series_id);
            try appendIntLE(i64, self.allocator, &out, c.min_ts_ms);
            try appendIntLE(i64, self.allocator, &out, c.max_ts_ms);
            try appendIntLE(u32, self.allocator, &out, c.sample_count);
            try appendIntLE(u64, self.allocator, &out, c.raw_bytes);
            try appendIntLE(u64, self.allocator, &out, c.file_offset);
            try appendIntLE(u32, self.allocator, &out, c.file_len);
        }
        try self.dir.writeFile(self.io, .{ .sub_path = "index.bin", .data = out.items });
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
        _ = try file.readPositionalAll(self.io, data, 0);

        var pos: usize = 0;
        if (data.len < 4 or !std.mem.eql(u8, data[0..4], INDEX_MAGIC)) return error.CorruptIndex;
        pos += 4;

        const sc = try readIntLE(u32, data, &pos);
        var tmp_l: std.ArrayList(Label) = .empty;
        defer tmp_l.deinit(self.allocator);
        for (0..sc) |_| {
            const nlen = try readIntLE(u16, data, &pos);
            const name = try readSlice(data, &pos, nlen);
            const lc = try readIntLE(u16, data, &pos);
            tmp_l.clearRetainingCapacity();
            for (0..lc) |_| {
                const kl = try readIntLE(u16, data, &pos);
                const k = try readSlice(data, &pos, kl);
                const vl = try readIntLE(u16, data, &pos);
                const v = try readSlice(data, &pos, vl);
                try tmp_l.append(self.allocator, .{ .key = k, .value = v });
            }
            _ = try self.getOrCreateSeries(name, tmp_l.items);
        }

        const cc = try readIntLE(u32, data, &pos);
        for (0..cc) |_| {
            const cidx = self.chunks.items.len;
            const sid = try readIntLE(u32, data, &pos);
            try self.chunks.append(self.allocator, .{
                .series_id = sid,
                .min_ts_ms = try readIntLE(i64, data, &pos),
                .max_ts_ms = try readIntLE(i64, data, &pos),
                .sample_count = try readIntLE(u32, data, &pos),
                .raw_bytes = try readIntLE(u64, data, &pos),
                .file_offset = try readIntLE(u64, data, &pos),
                .file_len = try readIntLE(u32, data, &pos),
            });
            if (sid < self.series_chunks.items.len) {
                try self.series_chunks.items[sid].append(self.allocator, cidx);
            }
        }
    }
};

fn aggregateSeries(allocator: Allocator, input: []const QuerySeries, is_avg: bool) ![]QuerySeries {
    const Acc = struct { ts_ms: i64, sum: f64, n: u32 };
    const Bucket = struct {
        entries: std.ArrayList(Acc) = .empty,
    };
    var groups: std.StringHashMapUnmanaged(Bucket) = .empty;
    defer {
        var it = groups.valueIterator();
        while (it.next()) |b| b.entries.deinit(allocator);
        groups.deinit(allocator);
    }

    for (input) |s| {
        const gop = try groups.getOrPut(allocator, s.metric);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
            try gop.value_ptr.entries.ensureTotalCapacity(allocator, s.samples.len);
            for (s.samples) |pt| {
                gop.value_ptr.entries.appendAssumeCapacity(.{ .ts_ms = pt.ts_ms, .sum = pt.value, .n = 1 });
            }
            continue;
        }

        const cur = gop.value_ptr.entries.items;
        if (cur.len == s.samples.len and cur.len > 0 and cur[0].ts_ms == s.samples[0].ts_ms and cur[cur.len - 1].ts_ms == s.samples[cur.len - 1].ts_ms) {
            var aligned = true;
            for (cur, s.samples) |a, b| {
                if (a.ts_ms != b.ts_ms) {
                    aligned = false;
                    break;
                }
            }
            if (aligned) {
                for (cur, s.samples) |*a, b| {
                    a.sum += b.value;
                    a.n += 1;
                }
                continue;
            }
        }

        var merged: std.ArrayList(Acc) = .empty;
        errdefer merged.deinit(allocator);
        try merged.ensureTotalCapacity(allocator, cur.len + s.samples.len);
        var i: usize = 0;
        var j: usize = 0;
        while (i < cur.len and j < s.samples.len) {
            if (cur[i].ts_ms == s.samples[j].ts_ms) {
                merged.appendAssumeCapacity(.{
                    .ts_ms = cur[i].ts_ms,
                    .sum = cur[i].sum + s.samples[j].value,
                    .n = cur[i].n + 1,
                });
                i += 1;
                j += 1;
            } else if (cur[i].ts_ms < s.samples[j].ts_ms) {
                merged.appendAssumeCapacity(cur[i]);
                i += 1;
            } else {
                merged.appendAssumeCapacity(.{ .ts_ms = s.samples[j].ts_ms, .sum = s.samples[j].value, .n = 1 });
                j += 1;
            }
        }
        while (i < cur.len) : (i += 1) merged.appendAssumeCapacity(cur[i]);
        while (j < s.samples.len) : (j += 1) {
            merged.appendAssumeCapacity(.{ .ts_ms = s.samples[j].ts_ms, .sum = s.samples[j].value, .n = 1 });
        }
        gop.value_ptr.entries.deinit(allocator);
        gop.value_ptr.entries = merged;
    }

    var out: std.ArrayList(QuerySeries) = .empty;
    errdefer {
        for (out.items) |*o| o.deinit(allocator);
        out.deinit(allocator);
    }
    var it = groups.iterator();
    while (it.next()) |e| {
        const entries = e.value_ptr.entries.items;
        const pts = try allocator.alloc(Sample, entries.len);
        errdefer allocator.free(pts);
        for (entries, 0..) |te, idx| {
            const v = if (is_avg) te.sum / @as(f64, @floatFromInt(te.n)) else te.sum;
            pts[idx] = .{ .ts_ms = te.ts_ms, .value = v };
        }
        try out.append(allocator, .{
            .metric = try allocator.dupe(u8, e.key_ptr.*),
            .samples = pts,
        });
    }
    return out.toOwnedSlice(allocator);
}

pub fn parsePromQL(allocator: Allocator, raw: []const u8) !PromQuery {
    var s = std.mem.trim(u8, raw, " \t\r\n");
    var res: PromQuery = .{ .metric_name = "", .matchers = &.{} };

    if (std.mem.startsWith(u8, s, "sum") or std.mem.startsWith(u8, s, "avg")) {
        res.agg = if (std.mem.startsWith(u8, s, "sum")) .sum else .avg;
        s = std.mem.trim(u8, s[3..], " \t");
        if (std.mem.startsWith(u8, s, "by")) {
            s = std.mem.trim(u8, s[2..], " \t");
            if (s.len > 0 and s[0] == '(') {
                if (std.mem.indexOfScalar(u8, s, ')')) |close| {
                    res.group_by = std.mem.trim(u8, s[1..close], " \t");
                    s = std.mem.trim(u8, s[close + 1 ..], " \t");
                }
            }
        }
        if (s.len >= 2 and s[0] == '(' and s[s.len - 1] == ')') {
            s = std.mem.trim(u8, s[1 .. s.len - 1], " \t");
        }
    }

    if (std.mem.startsWith(u8, s, "rate(") and s[s.len - 1] == ')') {
        res.apply_rate = true;
        s = std.mem.trim(u8, s[5 .. s.len - 1], " \t");
        if (std.mem.lastIndexOfScalar(u8, s, '[')) |b| {
            s = std.mem.trim(u8, s[0..b], " \t");
        }
    }

    var matchers: std.ArrayList(Label) = .empty;
    errdefer matchers.deinit(allocator);

    if (std.mem.indexOfScalar(u8, s, '{')) |open| {
        res.metric_name = std.mem.trim(u8, s[0..open], " \t");
        const close = std.mem.indexOfScalarPos(u8, s, open, '}') orelse return error.ExpectedCloseBrace;
        var it = std.mem.splitScalar(u8, s[open + 1 .. close], ',');
        while (it.next()) |pair_raw| {
            const pair = std.mem.trim(u8, pair_raw, " \t");
            if (pair.len == 0) continue;
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            const k = std.mem.trim(u8, pair[0..eq], " \t");
            const v = std.mem.trim(u8, pair[eq + 1 ..], " \t\"");
            try matchers.append(allocator, .{ .key = k, .value = v });
        }
    } else {
        res.metric_name = s;
    }

    res.matchers = try matchers.toOwnedSlice(allocator);
    return res;
}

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

test "metricz Store ingest, persist, and PromQL-lite rate + sum" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const test_dir = ".zig-cache/test_metricz_store";
    Io.Dir.cwd().deleteTree(io, test_dir) catch {};
    defer Io.Dir.cwd().deleteTree(io, test_dir) catch {};

    {
        var store: Store = try .open(alloc, io, test_dir, .{ .max_chunk_samples = 64 });
        defer store.deinit();
        const l1 = [_]Label{.{ .key = "service", .value = "api" }};
        try store.ingest("http_requests_total", &l1, 1000, 10);
        try store.ingest("http_requests_total", &l1, 2000, 25);
        try store.ingest("http_requests_total", &l1, 3000, 45);
        try store.flush();
    }

    {
        var store: Store = try .open(alloc, io, test_dir, .{});
        defer store.deinit();
        const res = try store.query(alloc, "rate(http_requests_total{service=\"api\"}[1m])", 0, 10000);
        defer {
            for (res) |*r| r.deinit(alloc);
            alloc.free(res);
        }
        try std.testing.expectEqual(@as(usize, 1), res.len);
        try std.testing.expectEqual(@as(usize, 2), res[0].samples.len);
        try std.testing.expectEqual(@as(f64, 15.0), res[0].samples[0].value);
        try std.testing.expectEqual(@as(f64, 20.0), res[0].samples[1].value);
    }
}
