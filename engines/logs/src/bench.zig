const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const chunk_mod = @import("chunk.zig");
const labels_mod = @import("labels.zig");
const query_mod = @import("query.zig");
const store_mod = @import("store.zig");

const Label = labels_mod.Label;
const Store = store_mod.Store;

pub const BenchOptions = struct {
    count: usize = 100_000,
    iters: usize = 15,
    chunk_size: usize = 256,
    dir_path: []const u8 = ".zig-cache/logs_bench_data",
};

const Sample = struct {
    stream_idx: usize,
    ts: i64,
    line: []u8,
};

const StreamSpec = struct {
    labels: [3]Label,
};

const stream_specs = [_]StreamSpec{
    .{ .labels = .{ .{ .key = "app", .value = "api" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "api-01" } } },
    .{ .labels = .{ .{ .key = "app", .value = "api" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "api-02" } } },
    .{ .labels = .{ .{ .key = "app", .value = "api" }, .{ .key = "env", .value = "staging" }, .{ .key = "host", .value = "api-s1" } } },
    .{ .labels = .{ .{ .key = "app", .value = "auth" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "auth-01" } } },
    .{ .labels = .{ .{ .key = "app", .value = "auth" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "auth-02" } } },
    .{ .labels = .{ .{ .key = "app", .value = "payments" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "pay-01" } } },
    .{ .labels = .{ .{ .key = "app", .value = "payments" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "pay-02" } } },
    .{ .labels = .{ .{ .key = "app", .value = "worker" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "wrk-01" } } },
    .{ .labels = .{ .{ .key = "app", .value = "worker" }, .{ .key = "env", .value = "staging" }, .{ .key = "host", .value = "wrk-s1" } } },
    .{ .labels = .{ .{ .key = "app", .value = "gateway" }, .{ .key = "env", .value = "prod" }, .{ .key = "host", .value = "gw-01" } } },
};

pub fn run(allocator: Allocator, io: Io, opts: BenchOptions, out: *Io.Writer) !void {
    try out.print(
        \\logs Benchmark Suite
        \\  Logs:       {d}
        \\  Streams:    {d}
        \\  Chunk size: {d} entries
        \\  Query runs: {d} iterations
        \\
    , .{ opts.count, stream_specs.len, opts.chunk_size, opts.iters });
    try out.flush();

    var dataset_arena: std.heap.ArenaAllocator = .init(allocator);
    defer dataset_arena.deinit();
    const da = dataset_arena.allocator();

    const samples = try da.alloc(Sample, opts.count);
    var prng: std.Random.DefaultPrng = .init(0xbe4c_1092);
    const rand = prng.random();
    const base_ts: i64 = 1_733_400_000;
    var raw_payload_bytes: u64 = 0;

    for (0..opts.count) |n| {
        const sidx = n % stream_specs.len;
        const app = stream_specs[sidx].labels[0].value;
        const ts = base_ts + @as(i64, @intCast(n));
        const roll = rand.intRangeAtMost(u8, 0, 99);

        const line = if (std.mem.eql(u8, app, "api")) blk: {
            if (roll < 75) {
                break :blk try std.fmt.allocPrint(da, "INFO HTTP GET /api/v1/orders/{d} status=200 latency={d}ms bytes={d}", .{
                    rand.intRangeAtMost(u32, 1000, 99999),
                    rand.intRangeAtMost(u32, 4, 45),
                    rand.intRangeAtMost(u32, 256, 8192),
                });
            } else if (roll < 92) {
                break :blk try std.fmt.allocPrint(da, "WARN cache miss key=order:{d} region=us-east-1 fallback=postgres", .{
                    rand.intRangeAtMost(u32, 1000, 99999),
                });
            } else {
                break :blk try std.fmt.allocPrint(da, "ERROR HTTP POST /api/v1/checkout/{d} status=500 latency={d}ms err=upstream_timeout", .{
                    rand.intRangeAtMost(u32, 1000, 99999),
                    rand.intRangeAtMost(u32, 2500, 5000),
                });
            }
        } else if (std.mem.eql(u8, app, "auth")) blk: {
            if (roll < 85) {
                break :blk try std.fmt.allocPrint(da, "INFO token verified user_id={d} provider=oauth2 ttl={d}s", .{
                    rand.intRangeAtMost(u32, 100, 50000),
                    rand.intRangeAtMost(u32, 300, 3600),
                });
            } else {
                break :blk try std.fmt.allocPrint(da, "ERROR auth failed user_id={d} reason=invalid_signature ip=10.0.{d}.{d}", .{
                    rand.intRangeAtMost(u32, 100, 50000),
                    rand.intRangeAtMost(u8, 1, 254),
                    rand.intRangeAtMost(u8, 1, 254),
                });
            }
        } else if (std.mem.eql(u8, app, "payments")) blk: {
            if (roll < 90) {
                break :blk try std.fmt.allocPrint(da, "INFO charge settled tx_id=tx_{d} amount_cents={d} currency=USD", .{
                    rand.intRangeAtMost(u32, 100000, 999999),
                    rand.intRangeAtMost(u32, 500, 25000),
                });
            } else {
                break :blk try std.fmt.allocPrint(da, "ERROR gateway timeout tx_id=tx_{d} retry={d} provider=stripe", .{
                    rand.intRangeAtMost(u32, 100000, 999999),
                    rand.intRangeAtMost(u8, 1, 3),
                });
            }
        } else if (std.mem.eql(u8, app, "worker")) blk: {
            break :blk try std.fmt.allocPrint(da, "INFO job completed queue=emails job_id={d} duration={d}ms", .{
                rand.intRangeAtMost(u32, 1, 99999),
                rand.intRangeAtMost(u32, 10, 400),
            });
        } else blk: {
            break :blk try std.fmt.allocPrint(da, "INFO proxy request upstream=api-{d} status=200 rtt={d}ms", .{
                rand.intRangeAtMost(u8, 1, 4),
                rand.intRangeAtMost(u32, 1, 30),
            });
        };

        samples[n] = .{ .stream_idx = sidx, .ts = ts, .line = line };
        raw_payload_bytes += 8 + line.len;
    }

    Io.Dir.cwd().deleteTree(io, opts.dir_path) catch {};
    defer Io.Dir.cwd().deleteTree(io, opts.dir_path) catch {};

    var store: Store = try .open(allocator, io, opts.dir_path, .{
        .max_chunk_entries = opts.chunk_size,
        .enable_wal = false,
    });
    defer store.deinit();

    const t_ing_start = Io.Timestamp.now(io, .awake);
    for (samples) |s| {
        try store.ingest(&stream_specs[s.stream_idx].labels, s.ts, s.line);
    }
    try store.flush();
    const ing_ns: f64 = @floatFromInt(t_ing_start.durationTo(Io.Timestamp.now(io, .awake)).nanoseconds);
    const ing_sec = ing_ns / 1e9;
    const lines_per_sec = @as(f64, @floatFromInt(opts.count)) / ing_sec;
    const mb_per_sec = (@as(f64, @floatFromInt(raw_payload_bytes)) / (1024.0 * 1024.0)) / ing_sec;

    const st = store.stats();
    try out.print(
        \\--- Ingest & Storage ---
        \\  Time:         {d:.2} ms
        \\  Throughput:   {d:.0} lines/sec  ({d:.2} MB/sec raw)
        \\  Chunks:       {d}
        \\  Raw size:     {d:.2} MB ({d} bytes)
        \\  Encoded size: {d:.2} MB ({d} bytes)  [{d:.2}x compression]
        \\
        \\--- Query Latency ({d} runs each) ---
        \\
    , .{
        ing_ns / 1e6,
        lines_per_sec,
        mb_per_sec,
        st.chunk_count,
        @as(f64, @floatFromInt(st.total_raw_bytes)) / (1024.0 * 1024.0),
        st.total_raw_bytes,
        @as(f64, @floatFromInt(st.total_encoded_bytes)) / (1024.0 * 1024.0),
        st.total_encoded_bytes,
        st.compressionRatio(),
        opts.iters,
    });

    const QueryCase = struct {
        name: []const u8,
        logql: []const u8,
        opts: query_mod.QueryOptions,
    };

    const window_start = base_ts + @as(i64, @intCast(opts.count / 2));
    const window_end = window_start + @as(i64, @intCast(opts.count / 10));

    const cases = [_]QueryCase{
        .{
            .name = "Q1 Selective label + rare error",
            .logql = "{app=\"api\", env=\"prod\"} |= \"status=500\"",
            .opts = .{ .limit = 5000 },
        },
        .{
            .name = "Q2 Broad scan across all streams",
            .logql = "{} |= \"timeout\"",
            .opts = .{ .limit = 5000 },
        },
        .{
            .name = "Q3 10% time-range pruned query",
            .logql = "{app=\"api\"} |= \"status=200\"",
            .opts = .{ .start_ts = window_start, .end_ts = window_end, .limit = 5000 },
        },
    };

    const times_ms = try allocator.alloc(f64, opts.iters);
    defer allocator.free(times_ms);

    for (cases) |tc| {
        var q = try query_mod.parse(allocator, tc.logql);
        defer q.deinit(allocator);

        var last_stats: query_mod.QueryStats = .{};
        for (0..opts.iters) |it| {
            const t0 = Io.Timestamp.now(io, .awake);
            var res = try query_mod.execute(allocator, &store, q, tc.opts);
            const dt_ns: f64 = @floatFromInt(t0.durationTo(Io.Timestamp.now(io, .awake)).nanoseconds);
            times_ms[it] = dt_ns / 1e6;
            last_stats = res.stats;
            res.deinit(allocator);
        }

        std.mem.sort(f64, times_ms, {}, std.sort.asc(f64));
        const p50 = times_ms[opts.iters / 2];
        const p95 = times_ms[@min(opts.iters - 1, (opts.iters * 95) / 100)];
        const scan_rate = @as(f64, @floatFromInt(last_stats.entries_scanned)) / (p50 / 1000.0);

        try out.print(
            \\  {s}
            \\    Query:   {s}
            \\    Latency: min={d:.2}ms  p50={d:.2}ms  p95={d:.2}ms  ({d:.0} lines/sec scanned)
            \\    Pruned:  label={d}  time={d}  scanned={d}/{d} chunks  matched={d}/{d} entries
            \\
        , .{
            tc.name,
            tc.logql,
            times_ms[0],
            p50,
            p95,
            scan_rate,
            last_stats.chunks_pruned_by_label,
            last_stats.chunks_pruned_by_time,
            last_stats.chunks_scanned,
            last_stats.chunks_total,
            last_stats.entries_matched,
            last_stats.entries_scanned,
        });
    }

    var total_tmpls: usize = 0;
    for (0..opts.iters) |it| {
        const t0 = Io.Timestamp.now(io, .awake);
        total_tmpls = 0;
        for (store.chunks.items) |meta| {
            const raw = try store.readChunkBytes(allocator, meta);
            defer allocator.free(raw);
            const summaries = try chunk_mod.decodeTemplatesOnly(allocator, raw);
            defer {
                for (summaries) |s| allocator.free(s.text);
                allocator.free(summaries);
            }
            total_tmpls += summaries.len;
        }
        const dt_ns: f64 = @floatFromInt(t0.durationTo(Io.Timestamp.now(io, .awake)).nanoseconds);
        times_ms[it] = dt_ns / 1e6;
    }
    std.mem.sort(f64, times_ms, {}, std.sort.asc(f64));
    try out.print(
        \\  Q4 Template-only scan (all chunks, no entry decode)
        \\    Latency: min={d:.2}ms  p50={d:.2}ms  p95={d:.2}ms  ({d} chunk-templates read)
        \\
    , .{
        times_ms[0],
        times_ms[opts.iters / 2],
        times_ms[@min(opts.iters - 1, (opts.iters * 95) / 100)],
        total_tmpls,
    });
}
