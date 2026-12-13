const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const logs_mod = @import("logs");
const metrics_mod = @import("metrics");
const traces_mod = @import("traces");
const fleet_mod = @import("fleet.zig");
const forwarder_mod = @import("forwarder.zig");

const FleetTracker = fleet_mod.FleetTracker;
const Forwarder = forwarder_mod.Forwarder;

pub const Stores = struct {
    logs: logs_mod.store.Store,
    traces: traces_mod.store.Store,
    metrics: metrics_mod.store.Store,
    logs_mu: Io.Mutex = .init,
    traces_mu: Io.Mutex = .init,
    metrics_mu: Io.Mutex = .init,
    forwarder: Forwarder,
    fleet: FleetTracker,
    max_bytes: u64 = 0,
    ttl_sec: i64 = 0,
    pruned_total: std.atomic.Value(u64) = .init(0),

    pub fn open(
        allocator: Allocator,
        io: Io,
        base_dir: []const u8,
        fwd_cfg: forwarder_mod.Config,
    ) !Stores {
        const ldir = try std.fmt.allocPrint(allocator, "{s}/logs", .{base_dir});
        defer allocator.free(ldir);
        const tdir = try std.fmt.allocPrint(allocator, "{s}/traces", .{base_dir});
        defer allocator.free(tdir);
        const mdir = try std.fmt.allocPrint(allocator, "{s}/metrics", .{base_dir});
        defer allocator.free(mdir);

        var ls: logs_mod.store.Store = try .open(allocator, io, ldir, .{
            .max_chunk_entries = 512,
        });
        errdefer ls.deinit();
        var ts: traces_mod.store.Store = try .open(allocator, io, tdir, .{
            .max_block_spans = 1024,
        });
        errdefer ts.deinit();
        const ms: metrics_mod.store.Store = try .open(allocator, io, mdir, .{});
        return .{
            .logs = ls,
            .traces = ts,
            .metrics = ms,
            .forwarder = Forwarder.init(allocator, io, fwd_cfg),
            .fleet = FleetTracker.init(allocator, io),
        };
    }

    pub fn flushAll(self: *Stores, io: Io) void {
        self.logs_mu.lockUncancelable(io);
        self.logs.flush() catch |err| std.log.warn("logs flush failed: {s}", .{@errorName(err)});
        self.logs_mu.unlock(io);
        self.traces_mu.lockUncancelable(io);
        self.traces.flush() catch |err| std.log.warn("traces flush failed: {s}", .{@errorName(err)});
        self.traces_mu.unlock(io);
        self.metrics_mu.lockUncancelable(io);
        self.metrics.flush() catch |err| std.log.warn("metrics flush failed: {s}", .{@errorName(err)});
        self.metrics_mu.unlock(io);
    }

    pub fn pruneNow(self: *Stores, io: Io) usize {
        if (self.max_bytes == 0 and self.ttl_sec <= 0) return 0;
        const now_sec: i64 = Io.Timestamp.now(io, .real).toSeconds();
        const min_log_ts: i64 = if (self.ttl_sec > 0) now_sec -| self.ttl_sec else std.math.minInt(i64);
        const min_trace_ns: u64 = if (self.ttl_sec > 0 and now_sec > self.ttl_sec)
            @as(u64, @intCast(now_sec - self.ttl_sec)) *| 1_000_000_000
        else
            0;
        const min_metric_ms: i64 = if (self.ttl_sec > 0) (now_sec -| self.ttl_sec) *| 1000 else std.math.minInt(i64);

        const log_cap: u64 = if (self.max_bytes > 0) @max(4096, (self.max_bytes * 50) / 100) else 0;
        const trace_cap: u64 = if (self.max_bytes > 0) @max(4096, (self.max_bytes * 35) / 100) else 0;
        const metric_cap: u64 = if (self.max_bytes > 0) @max(4096, (self.max_bytes * 15) / 100) else 0;

        var total: usize = 0;
        {
            self.logs_mu.lockUncancelable(io);
            defer self.logs_mu.unlock(io);
            self.logs.flush() catch |err| std.log.warn("logs flush before prune failed: {s}", .{@errorName(err)});
            total += self.logs.prune(min_log_ts, log_cap) catch |err| blk: {
                std.log.warn("logs prune failed: {s}", .{@errorName(err)});
                break :blk 0;
            };
        }
        {
            self.traces_mu.lockUncancelable(io);
            defer self.traces_mu.unlock(io);
            self.traces.flush() catch |err| std.log.warn("traces flush before prune failed: {s}", .{@errorName(err)});
            total += self.traces.prune(min_trace_ns, trace_cap) catch |err| blk: {
                std.log.warn("traces prune failed: {s}", .{@errorName(err)});
                break :blk 0;
            };
        }
        {
            self.metrics_mu.lockUncancelable(io);
            defer self.metrics_mu.unlock(io);
            self.metrics.flush() catch |err| std.log.warn("metrics flush before prune failed: {s}", .{@errorName(err)});
            total += self.metrics.prune(min_metric_ms, metric_cap) catch |err| blk: {
                std.log.warn("metrics prune failed: {s}", .{@errorName(err)});
                break :blk 0;
            };
        }
        if (total > 0) {
            _ = self.pruned_total.fetchAdd(@intCast(total), .monotonic);
        }
        return total;
    }

    pub fn deinit(self: *Stores) void {
        self.forwarder.stop();
        self.fleet.deinit();
        self.logs.deinit();
        self.traces.deinit();
        self.metrics.deinit();
    }
};
