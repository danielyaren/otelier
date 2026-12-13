const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const logs_mod = @import("logs");

pub const SignalKind = enum { logs, traces, metrics };

pub const GenAiSnapshot = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    llm_calls: u64 = 0,
    tool_calls: u64 = 0,
    estimated_usd: f64 = 0.0,
    last_model_buf: [64]u8 = @splat(0),
    last_model_len: usize = 0,
    last_tool_buf: [64]u8 = @splat(0),
    last_tool_len: usize = 0,
    consecutive_tool_repeats: u32 = 0,

    pub fn lastModel(self: *const GenAiSnapshot) []const u8 {
        return self.last_model_buf[0..self.last_model_len];
    }

    pub fn lastTool(self: *const GenAiSnapshot) []const u8 {
        return self.last_tool_buf[0..self.last_tool_len];
    }

    pub fn hasData(self: *const GenAiSnapshot) bool {
        return self.input_tokens > 0 or self.output_tokens > 0 or self.llm_calls > 0 or self.tool_calls > 0;
    }
};

pub const AgentEntry = struct {
    id: []u8,
    service: []u8,
    last_seen_ms: i64,
    traces: u64 = 0,
    logs: u64 = 0,
    metrics: u64 = 0,
    errors: u64 = 0,
    consecutive_errors: u32 = 0,
    last_trace_id: [32]u8 = @splat(0),
    has_trace_id: bool = false,

    // GenAI & silent-loop tracking
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    llm_calls: u64 = 0,
    tool_calls: u64 = 0,
    estimated_usd: f64 = 0.0,
    last_model: [64]u8 = @splat(0),
    last_model_len: usize = 0,
    last_tool: [64]u8 = @splat(0),
    last_tool_len: usize = 0,
    last_tool_hash: u64 = 0,
    consecutive_tool_repeats: u32 = 0,

    pub fn isSilentLooping(self: AgentEntry) bool {
        return self.consecutive_tool_repeats >= 5;
    }

    pub fn isLooping(self: AgentEntry) bool {
        if (self.isSilentLooping()) return true;
        if (self.consecutive_errors >= 3) return true;
        const total = self.traces + self.logs;
        return self.errors >= 5 and total > 0 and (self.errors * 10 >= total * 4);
    }

    pub fn statusStr(self: AgentEntry) []const u8 {
        if (self.isLooping()) return "looping";
        if (self.errors > 0) return "degraded";
        return "healthy";
    }
};

pub const SecBucket = struct {
    sec: i64 = 0,
    traces: u32 = 0,
    logs: u32 = 0,
    metrics: u32 = 0,
    errors: u32 = 0,
    forwarded: u32 = 0,
    sampled_out: u32 = 0,
};

fn estimateTokenCostUsd(model: ?[]const u8, in_tok: u64, out_tok: u64) f64 {
    var in_per_m: f64 = 3.0;
    var out_per_m: f64 = 15.0;
    if (model) |m| {
        if (containsIgnoreCase(m, "opus") or containsIgnoreCase(m, "o1") or containsIgnoreCase(m, "o3")) {
            in_per_m = 15.0;
            out_per_m = 75.0;
        } else if (containsIgnoreCase(m, "haiku") or containsIgnoreCase(m, "mini") or containsIgnoreCase(m, "flash")) {
            in_per_m = 0.25;
            out_per_m = 1.25;
        } else if (containsIgnoreCase(m, "sonnet") or containsIgnoreCase(m, "gpt-4o") or containsIgnoreCase(m, "pro")) {
            in_per_m = 3.0;
            out_per_m = 15.0;
        }
    }
    return (@as(f64, @floatFromInt(in_tok)) * in_per_m + @as(f64, @floatFromInt(out_tok)) * out_per_m) / 1_000_000.0;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn isHexString(s: []const u8) bool {
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
        if (!ok) return false;
    }
    return true;
}

fn copyBounded(dst: []u8, src: []const u8) usize {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return n;
}

fn hashToolSignature(tool_name: []const u8, args_hint: ?[]const u8) u64 {
    var h: std.hash.Wyhash = .init(0x07e1_7001);
    h.update(tool_name);
    if (args_hint) |a| {
        h.update("|");
        h.update(a[0..@min(a.len, 128)]);
    }
    return h.final();
}

pub const FleetTracker = struct {
    allocator: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    agents: std.StringHashMapUnmanaged(AgentEntry) = .empty,
    max_agents: usize = 2000,
    timeline: [60]SecBucket = @splat(.{}),

    pub fn init(allocator: Allocator, io: Io) FleetTracker {
        return .{
            .allocator = allocator,
            .io = io,
        };
    }

    pub fn deinit(self: *FleetTracker) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var it = self.agents.valueIterator();
        while (it.next()) |e| {
            self.allocator.free(e.id);
            self.allocator.free(e.service);
        }
        self.agents.deinit(self.allocator);
    }

    pub fn recordIngest(
        self: *FleetTracker,
        kind: SignalKind,
        body: []const u8,
        is_proto: bool,
        count: usize,
        has_error: bool,
        was_sampled_out: bool,
    ) void {
        const now_ms: i64 = @intCast(@divTrunc(Io.Timestamp.now(self.io, .real).toNanoseconds(), 1_000_000));
        const now_sec: i64 = @divTrunc(now_ms, 1000);

        const svc = (if (is_proto) extractProtoAttrString(body, "service.name") else extractAttrString(body, "service.name")) orelse
            (if (is_proto) "otlp-proto" else "unknown");
        const agent_id = (if (is_proto) extractProtoAttrString(body, "agent.id") else extractAttrString(body, "agent.id")) orelse svc;
        const trace_id = if (!is_proto and kind == .traces) extractJsonFieldString(body, "traceId") else null;

        // Extract GenAI semantic attributes (both JSON and Protobuf)
        const model = if (is_proto)
            (extractProtoAttrString(body, "gen_ai.request.model") orelse extractProtoAttrString(body, "gen_ai.response.model"))
        else
            (extractAttrString(body, "gen_ai.request.model") orelse extractAttrString(body, "gen_ai.response.model"));
        const in_tok: u64 = if (is_proto)
            (extractProtoAttrInt(body, "gen_ai.usage.input_tokens") orelse 0)
        else
            (extractAttrInt(body, "gen_ai.usage.input_tokens") orelse 0);
        const out_tok: u64 = if (is_proto)
            (extractProtoAttrInt(body, "gen_ai.usage.output_tokens") orelse 0)
        else
            (extractAttrInt(body, "gen_ai.usage.output_tokens") orelse 0);
        const tool_name = if (is_proto)
            extractProtoAttrString(body, "gen_ai.tool.name")
        else
            extractAttrString(body, "gen_ai.tool.name");
        const tool_args = if (is_proto)
            extractProtoAttrString(body, "gen_ai.tool.call.arguments")
        else
            extractAttrString(body, "gen_ai.tool.call.arguments");

        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        // Update 60s ring buffer
        const slot: usize = @intCast(@mod(now_sec, 60));
        if (self.timeline[slot].sec != now_sec) {
            self.timeline[slot] = .{ .sec = now_sec };
        }
        const inc: u32 = @intCast(@min(count, 1_000_000));
        switch (kind) {
            .traces => self.timeline[slot].traces +|= @max(inc, 1),
            .logs => self.timeline[slot].logs +|= @max(inc, 1),
            .metrics => self.timeline[slot].metrics +|= @max(inc, 1),
        }
        if (has_error) self.timeline[slot].errors +|= 1;
        if (was_sampled_out) {
            self.timeline[slot].sampled_out +|= 1;
        } else {
            self.timeline[slot].forwarded +|= 1;
        }

        const entry_ptr: *AgentEntry = blk: {
            if (self.agents.getPtr(agent_id)) |existing| {
                break :blk existing;
            }
            if (self.agents.count() >= self.max_agents) return;

            const id_copy = self.allocator.dupe(u8, agent_id) catch return;
            const svc_copy = self.allocator.dupe(u8, svc) catch {
                self.allocator.free(id_copy);
                return;
            };
            self.agents.put(self.allocator, id_copy, .{
                .id = id_copy,
                .service = svc_copy,
                .last_seen_ms = now_ms,
            }) catch {
                self.allocator.free(id_copy);
                self.allocator.free(svc_copy);
                return;
            };
            break :blk self.agents.getPtr(id_copy).?;
        };

        entry_ptr.last_seen_ms = now_ms;
        switch (kind) {
            .traces => entry_ptr.traces += @max(count, 1),
            .logs => entry_ptr.logs += @max(count, 1),
            .metrics => entry_ptr.metrics += @max(count, 1),
        }
        if (has_error) {
            entry_ptr.errors += 1;
            entry_ptr.consecutive_errors +|= 1;
        } else if (kind != .metrics) {
            entry_ptr.consecutive_errors = 0;
        }
        if (trace_id) |tid| {
            if (tid.len == 32 and isHexString(tid)) {
                @memcpy(&entry_ptr.last_trace_id, tid);
                entry_ptr.has_trace_id = true;
            }
        }

        // Update GenAI & silent tool-loop counters
        if (model) |m| {
            entry_ptr.last_model_len = copyBounded(&entry_ptr.last_model, m);
        }
        if (in_tok > 0 or out_tok > 0 or model != null) {
            entry_ptr.input_tokens += in_tok;
            entry_ptr.output_tokens += out_tok;
            entry_ptr.llm_calls += 1;
            const eff_model: ?[]const u8 = if (model) |m| m else if (entry_ptr.last_model_len > 0) entry_ptr.last_model[0..entry_ptr.last_model_len] else null;
            entry_ptr.estimated_usd += estimateTokenCostUsd(eff_model, in_tok, out_tok);
        }
        if (tool_name) |tn| {
            entry_ptr.tool_calls += 1;
            entry_ptr.last_tool_len = copyBounded(&entry_ptr.last_tool, tn);
            const sig = hashToolSignature(tn, tool_args);
            if (entry_ptr.last_tool_hash == sig and sig != 0) {
                entry_ptr.consecutive_tool_repeats +|= 1;
            } else {
                entry_ptr.last_tool_hash = sig;
                entry_ptr.consecutive_tool_repeats = 1;
            }
        }
    }

    pub fn recordGenAiCall(
        self: *FleetTracker,
        agent_id: []const u8,
        model: ?[]const u8,
        in_tok: u64,
        out_tok: u64,
        tool_name: ?[]const u8,
        has_error: bool,
    ) void {
        const now_ms: i64 = @intCast(@divTrunc(Io.Timestamp.now(self.io, .real).toNanoseconds(), 1_000_000));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const entry_ptr: *AgentEntry = blk: {
            if (self.agents.getPtr(agent_id)) |existing| break :blk existing;
            if (self.agents.count() >= self.max_agents) return;
            const id_copy = self.allocator.dupe(u8, agent_id) catch return;
            const svc_copy = self.allocator.dupe(u8, agent_id) catch {
                self.allocator.free(id_copy);
                return;
            };
            self.agents.put(self.allocator, id_copy, .{
                .id = id_copy,
                .service = svc_copy,
                .last_seen_ms = now_ms,
            }) catch {
                self.allocator.free(id_copy);
                self.allocator.free(svc_copy);
                return;
            };
            break :blk self.agents.getPtr(id_copy).?;
        };

        entry_ptr.last_seen_ms = now_ms;
        entry_ptr.traces += 1;
        if (has_error) {
            entry_ptr.errors += 1;
            entry_ptr.consecutive_errors +|= 1;
        } else {
            entry_ptr.consecutive_errors = 0;
        }
        if (model) |m| {
            entry_ptr.last_model_len = copyBounded(&entry_ptr.last_model, m);
        }
        entry_ptr.input_tokens += in_tok;
        entry_ptr.output_tokens += out_tok;
        entry_ptr.llm_calls += 1;
        const eff_model: ?[]const u8 = if (model) |m| m else if (entry_ptr.last_model_len > 0) entry_ptr.last_model[0..entry_ptr.last_model_len] else null;
        entry_ptr.estimated_usd += estimateTokenCostUsd(eff_model, in_tok, out_tok);
        if (tool_name) |tn| {
            entry_ptr.tool_calls += 1;
            entry_ptr.last_tool_len = copyBounded(&entry_ptr.last_tool, tn);
            const sig = hashToolSignature(tn, null);
            if (entry_ptr.last_tool_hash == sig and sig != 0) {
                entry_ptr.consecutive_tool_repeats +|= 1;
            } else {
                entry_ptr.last_tool_hash = sig;
                entry_ptr.consecutive_tool_repeats = 1;
            }
        }
    }

    pub fn aggregateGenAi(self: *FleetTracker) GenAiSnapshot {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var snap: GenAiSnapshot = .{};
        var latest_ms: i64 = std.math.minInt(i64);
        var it = self.agents.valueIterator();
        while (it.next()) |e| {
            snap.input_tokens += e.input_tokens;
            snap.output_tokens += e.output_tokens;
            snap.llm_calls += e.llm_calls;
            snap.tool_calls += e.tool_calls;
            snap.estimated_usd += e.estimated_usd;
            if (e.consecutive_tool_repeats > snap.consecutive_tool_repeats) {
                snap.consecutive_tool_repeats = e.consecutive_tool_repeats;
            }
            if (e.last_seen_ms >= latest_ms) {
                latest_ms = e.last_seen_ms;
                if (e.last_model_len > 0) {
                    snap.last_model_len = copyBounded(&snap.last_model_buf, e.last_model[0..e.last_model_len]);
                }
                if (e.last_tool_len > 0) {
                    snap.last_tool_len = copyBounded(&snap.last_tool_buf, e.last_tool[0..e.last_tool_len]);
                }
            }
        }
        return snap;
    }

    pub fn buildFleetJson(self: *FleetTracker, allocator: Allocator) ![]u8 {
        const now_ms: i64 = @intCast(@divTrunc(Io.Timestamp.now(self.io, .real).toNanoseconds(), 1_000_000));
        const now_sec: i64 = @divTrunc(now_ms, 1000);

        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nb: [256]u8 = undefined;

        var active_5s: usize = 0;
        var error_agents: usize = 0;
        var looping_agents: usize = 0;
        var it_cnt = self.agents.valueIterator();
        while (it_cnt.next()) |e| {
            if (now_ms - e.last_seen_ms <= 5_000) active_5s += 1;
            if (e.errors > 0) error_agents += 1;
            if (e.isLooping()) looping_agents += 1;
        }

        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &nb,
            "{{\"now_ms\":{d},\"total_agents\":{d},\"active_5s\":{d},\"error_agents\":{d},\"looping_agents\":{d},\"timeline\":[",
            .{ now_ms, self.agents.count(), active_5s, error_agents, looping_agents },
        ));

        // Emit 60 buckets in chronological order (now_sec - 59 .. now_sec)
        for (0..60) |offset| {
            const target_sec = now_sec - 59 + @as(i64, @intCast(offset));
            const slot: usize = @intCast(@mod(target_sec, 60));
            const b = if (self.timeline[slot].sec == target_sec) self.timeline[slot] else SecBucket{ .sec = target_sec };
            if (offset > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &nb,
                "{{\"sec\":{d},\"traces\":{d},\"logs\":{d},\"metrics\":{d},\"errors\":{d},\"forwarded\":{d},\"sampled_out\":{d}}}",
                .{ b.sec, b.traces, b.logs, b.metrics, b.errors, b.forwarded, b.sampled_out },
            ));
        }

        try out.appendSlice(allocator, "],\"agents\":[");
        var idx: usize = 0;
        var it = self.agents.valueIterator();
        while (it.next()) |e| {
            if (idx > 0) try out.append(allocator, ',');
            idx += 1;
            try out.appendSlice(allocator, "{\"id\":");
            try logs_mod.server.appendJsonString(allocator, &out, e.id);
            try out.appendSlice(allocator, ",\"service\":");
            try logs_mod.server.appendJsonString(allocator, &out, e.service);
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &nb,
                ",\"last_seen_ms\":{d},\"traces\":{d},\"logs\":{d},\"metrics\":{d},\"errors\":{d},\"consecutive_errors\":{d},\"input_tokens\":{d},\"output_tokens\":{d},\"llm_calls\":{d},\"tool_calls\":{d},\"estimated_usd\":{d:.6},\"consecutive_tool_repeats\":{d},\"status\":\"{s}\",\"last_trace_id\":",
                .{
                    e.last_seen_ms,
                    e.traces,
                    e.logs,
                    e.metrics,
                    e.errors,
                    e.consecutive_errors,
                    e.input_tokens,
                    e.output_tokens,
                    e.llm_calls,
                    e.tool_calls,
                    e.estimated_usd,
                    e.consecutive_tool_repeats,
                    e.statusStr(),
                },
            ));
            if (e.has_trace_id) {
                try out.append(allocator, '"');
                try out.appendSlice(allocator, &e.last_trace_id);
                try out.append(allocator, '"');
            } else {
                try out.appendSlice(allocator, "null");
            }
            try out.append(allocator, '}');
        }
        try out.appendSlice(allocator, "]}");
        return out.toOwnedSlice(allocator);
    }

    pub fn buildAnomaliesText(self: *FleetTracker, allocator: Allocator) ![]u8 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nb: [256]u8 = undefined;

        var looping: usize = 0;
        var degraded: usize = 0;
        var it1 = self.agents.valueIterator();
        while (it1.next()) |e| {
            if (e.isLooping()) looping += 1 else if (e.errors > 0) degraded += 1;
        }

        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &nb,
            "Fleet anomalies ({d} agents tracked): {d} LOOPING, {d} DEGRADED\n",
            .{ self.agents.count(), looping, degraded },
        ));

        if (looping == 0 and degraded == 0) {
            try out.appendSlice(allocator, "All agents healthy.\n");
            return out.toOwnedSlice(allocator);
        }

        var it2 = self.agents.valueIterator();
        while (it2.next()) |e| {
            if (e.errors == 0 and !e.isSilentLooping()) continue;
            const tag: []const u8 = if (e.isLooping()) "LOOPING " else "DEGRADED";
            try out.appendSlice(allocator, "\n[");
            try out.appendSlice(allocator, tag);
            try out.appendSlice(allocator, "] ");
            try out.appendSlice(allocator, e.id);
            try out.appendSlice(allocator, " (service=");
            try out.appendSlice(allocator, e.service);
            try out.appendSlice(allocator, ") ");
            try out.appendSlice(allocator, try std.fmt.bufPrint(
                &nb,
                "errors={d} consecutive={d} tool_repeats={d} tokens={d} est_usd=${d:.4}",
                .{ e.errors, e.consecutive_errors, e.consecutive_tool_repeats, e.input_tokens + e.output_tokens, e.estimated_usd },
            ));
            if (e.has_trace_id) {
                try out.appendSlice(allocator, " last_trace_id=");
                try out.appendSlice(allocator, &e.last_trace_id);
            }
            try out.append(allocator, '\n');
        }
        return out.toOwnedSlice(allocator);
    }
};

/// Fast zero-allocation extractor for OTLP JSON attribute stringValue:
/// matches `"key":"<attr_key>"` followed closely by `"stringValue":"<val>"`.
pub fn extractAttrString(body: []const u8, attr_key: []const u8) ?[]const u8 {
    var needle_buf: [96]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{attr_key}) catch return null;
    const key_pos = std.mem.indexOf(u8, body, needle) orelse return null;
    const after_key = body[key_pos + needle.len ..];
    const window = after_key[0..@min(after_key.len, 180)];
    const sv_needle = "\"stringValue\"";
    const sv_pos = std.mem.indexOf(u8, window, sv_needle) orelse return null;
    const after_sv = window[sv_pos + sv_needle.len ..];
    const colon = std.mem.indexOfScalar(u8, after_sv, ':') orelse return null;
    const rest = std.mem.trimStart(u8, after_sv[colon + 1 ..], " \t\r\n");
    if (rest.len < 2 or rest[0] != '"') return null;
    const end_q = std.mem.indexOfScalarPos(u8, rest, 1, '"') orelse return null;
    if (end_q <= 1) return null;
    return rest[1..end_q];
}

/// Fast zero-allocation extractor for OTLP JSON attribute intValue (number or quoted string).
pub fn extractAttrInt(body: []const u8, attr_key: []const u8) ?u64 {
    var needle_buf: [96]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{attr_key}) catch return null;
    const key_pos = std.mem.indexOf(u8, body, needle) orelse return null;
    const after_key = body[key_pos + needle.len ..];
    const window = after_key[0..@min(after_key.len, 180)];
    const iv_needle = "\"intValue\"";
    const iv_pos = std.mem.indexOf(u8, window, iv_needle) orelse return null;
    const after_iv = window[iv_pos + iv_needle.len ..];
    const colon = std.mem.indexOfScalar(u8, after_iv, ':') orelse return null;
    var rest = std.mem.trimStart(u8, after_iv[colon + 1 ..], " \t\r\n");
    if (rest.len == 0) return null;
    if (rest[0] == '"') {
        const end_q = std.mem.indexOfScalarPos(u8, rest, 1, '"') orelse return null;
        return std.fmt.parseInt(u64, rest[1..end_q], 10) catch null;
    }
    var end_d: usize = 0;
    while (end_d < rest.len and std.ascii.isDigit(rest[end_d])) : (end_d += 1) {}
    if (end_d == 0) return null;
    return std.fmt.parseInt(u64, rest[0..end_d], 10) catch null;
}

fn readVarint(buf: []const u8, pos: *usize) ?u64 {
    var val: u64 = 0;
    var shift: u6 = 0;
    while (pos.* < buf.len) {
        const b = buf[pos.*];
        pos.* += 1;
        val |= @as(u64, b & 0x7f) << shift;
        if ((b & 0x80) == 0) return val;
        if (shift >= 63) return null;
        shift += 7;
    }
    return null;
}

/// Fast zero-allocation scanner for OTLP Protobuf KeyValue { string key = 1; AnyValue value = 2; }.
/// Matches `[0x0a, key.len] ++ key ++ [0x12]` and decodes `AnyValue.string_value` (field 1, tag 0x0a).
pub fn extractProtoAttrString(body: []const u8, attr_key: []const u8) ?[]const u8 {
    if (attr_key.len == 0 or attr_key.len >= 128) return null;
    var needle_buf: [132]u8 = undefined;
    needle_buf[0] = 0x0a;
    needle_buf[1] = @intCast(attr_key.len);
    @memcpy(needle_buf[2 .. 2 + attr_key.len], attr_key);
    needle_buf[2 + attr_key.len] = 0x12;
    const needle = needle_buf[0 .. 3 + attr_key.len];

    var start: usize = 0;
    while (std.mem.indexOfPos(u8, body, start, needle)) |pos| {
        var idx = pos + needle.len;
        const any_len = readVarint(body, &idx) orelse {
            start = pos + 1;
            continue;
        };
        if (any_len < 2 or any_len > std.math.maxInt(usize) or any_len > body.len - idx) {
            start = pos + 1;
            continue;
        }
        const any_slice = body[idx .. idx + @as(usize, @intCast(any_len))];
        if (any_slice[0] == 0x0a) {
            var aidx: usize = 1;
            const slen = readVarint(any_slice, &aidx) orelse {
                start = pos + 1;
                continue;
            };
            if (slen > 0 and slen <= std.math.maxInt(usize) and slen <= any_slice.len - aidx) {
                return any_slice[aidx .. aidx + @as(usize, @intCast(slen))];
            }
        }
        start = pos + 1;
    }
    return null;
}

/// Fast zero-allocation scanner for OTLP Protobuf `AnyValue.int_value` (field 3, tag 0x18).
pub fn extractProtoAttrInt(body: []const u8, attr_key: []const u8) ?u64 {
    if (attr_key.len == 0 or attr_key.len >= 128) return null;
    var needle_buf: [132]u8 = undefined;
    needle_buf[0] = 0x0a;
    needle_buf[1] = @intCast(attr_key.len);
    @memcpy(needle_buf[2 .. 2 + attr_key.len], attr_key);
    needle_buf[2 + attr_key.len] = 0x12;
    const needle = needle_buf[0 .. 3 + attr_key.len];

    var start: usize = 0;
    while (std.mem.indexOfPos(u8, body, start, needle)) |pos| {
        var idx = pos + needle.len;
        const any_len = readVarint(body, &idx) orelse {
            start = pos + 1;
            continue;
        };
        if (any_len < 2 or any_len > std.math.maxInt(usize) or any_len > body.len - idx) {
            start = pos + 1;
            continue;
        }
        const any_slice = body[idx .. idx + @as(usize, @intCast(any_len))];
        if (any_slice[0] == 0x18) {
            var aidx: usize = 1;
            if (readVarint(any_slice, &aidx)) |v| return v;
        }
        start = pos + 1;
    }
    return null;
}

pub fn extractJsonFieldString(body: []const u8, field: []const u8) ?[]const u8 {
    var needle_buf: [64]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{field}) catch return null;
    const pos = std.mem.indexOf(u8, body, needle) orelse return null;
    const after = body[pos + needle.len ..];
    const colon = std.mem.indexOfScalar(u8, after, ':') orelse return null;
    const rest = std.mem.trimStart(u8, after[colon + 1 ..], " \t\r\n");
    if (rest.len < 2 or rest[0] != '"') return null;
    const end_q = std.mem.indexOfScalarPos(u8, rest, 1, '"') orelse return null;
    if (end_q <= 1) return null;
    return rest[1..end_q];
}

test "fleet tracker extracts agent.id, service.name, traceId, and gen_ai tokens" {
    const body =
        \\{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agent-2"}},{"key":"agent.id","value":{"stringValue":"agent-42"}}]},"scopeSpans":[{"spans":[{"traceId":"0123456789abcdef0123456789abcdef","attributes":[{"key":"gen_ai.request.model","value":{"stringValue":"claude-sonnet-4"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"1200"}},{"key":"gen_ai.usage.output_tokens","value":{"intValue":450}},{"key":"gen_ai.tool.name","value":{"stringValue":"read_file"}}]}]}]}]}
    ;
    try std.testing.expectEqualStrings("agent-2", extractAttrString(body, "service.name").?);
    try std.testing.expectEqualStrings("agent-42", extractAttrString(body, "agent.id").?);
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", extractJsonFieldString(body, "traceId").?);
    try std.testing.expectEqualStrings("claude-sonnet-4", extractAttrString(body, "gen_ai.request.model").?);
    try std.testing.expectEqual(@as(u64, 1200), extractAttrInt(body, "gen_ai.usage.input_tokens").?);
    try std.testing.expectEqual(@as(u64, 450), extractAttrInt(body, "gen_ai.usage.output_tokens").?);
    try std.testing.expectEqualStrings("read_file", extractAttrString(body, "gen_ai.tool.name").?);
}

test "fleet tracker extracts OTLP Protobuf string and int attributes" {
    // Encode KeyValue("service.name", "proto-agent") + KeyValue("gen_ai.usage.input_tokens", 300)
    const proto_bytes =
        "\x0a\x0cservice.name\x12\x0d\x0a\x0bproto-agent" ++
        "\x0a\x19gen_ai.usage.input_tokens\x12\x03\x18\xac\x02";
    try std.testing.expectEqualStrings("proto-agent", extractProtoAttrString(proto_bytes, "service.name").?);
    try std.testing.expectEqual(@as(u64, 300), extractProtoAttrInt(proto_bytes, "gen_ai.usage.input_tokens").?);
}

test "fleet tracker detects silent tool loops without errors" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var tracker = FleetTracker.init(alloc, io);
    defer tracker.deinit();

    const span =
        \\{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"planner"}},{"key":"agent.id","value":{"stringValue":"silent-01"}}]},"scopeSpans":[{"spans":[{"attributes":[{"key":"gen_ai.request.model","value":{"stringValue":"claude-sonnet-4"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":1000}},{"key":"gen_ai.usage.output_tokens","value":{"intValue":200}},{"key":"gen_ai.tool.name","value":{"stringValue":"search_docs"}},{"key":"gen_ai.tool.call.arguments","value":{"stringValue":"{\"q\":\"retry\"}"}}]}]}]}]}
    ;
    for (0..5) |_| {
        tracker.recordIngest(.traces, span, false, 1, false, false);
    }

    const snap = tracker.aggregateGenAi();
    try std.testing.expectEqual(@as(u64, 5000), snap.input_tokens);
    try std.testing.expectEqual(@as(u64, 1000), snap.output_tokens);
    try std.testing.expectEqual(@as(u32, 5), snap.consecutive_tool_repeats);
    try std.testing.expectEqualStrings("claude-sonnet-4", snap.lastModel());
    try std.testing.expectEqualStrings("search_docs", snap.lastTool());
    try std.testing.expect(snap.estimated_usd > 0.02);

    const entry = tracker.agents.get("silent-01").?;
    try std.testing.expect(entry.isSilentLooping());
    try std.testing.expect(entry.isLooping());
}
