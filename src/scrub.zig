const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Signal = enum {
    logs,
    traces,
    metrics,
};

pub const PrefixRule = struct {
    prefix: []const u8,
    replacement: []const u8 = "[REDACTED]",
    min_len: usize = 12,
};

pub const OwnedPrefixRule = struct {
    prefix: []u8,
    replacement: []u8,
    min_len: usize = 12,

    pub fn deinit(self: OwnedPrefixRule, allocator: Allocator) void {
        allocator.free(self.prefix);
        allocator.free(self.replacement);
    }
};

pub const ScrubOptions = struct {
    bearer: bool = true,
    aws: bool = true,
    defaults: bool = true,
    custom_prefixes: []const PrefixRule = &.{},
};

/// Parses `"prefix"` or `"prefix=replacement"` for CLI `--scrub-prefix`.
pub fn parsePrefixRule(raw: []const u8) ?PrefixRule {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;
    if (std.mem.indexOfScalar(u8, trimmed, '=')) |eq| {
        const p = std.mem.trim(u8, trimmed[0..eq], " \t");
        const r = std.mem.trim(u8, trimmed[eq + 1 ..], " \t");
        if (p.len == 0) return null;
        return .{
            .prefix = p,
            .replacement = if (r.len > 0) r else "[REDACTED]",
        };
    }
    return .{ .prefix = trimmed, .replacement = "[REDACTED]" };
}

fn isTokenChar(c: u8) bool {
    return (c >= 'a' and c <= 'z') or
        (c >= 'A' and c <= 'Z') or
        (c >= '0' and c <= '9') or
        c == '_' or c == '-' or c == '.' or c == '+' or c == '/' or c == '=';
}

fn isAwsChar(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9');
}

const default_prefixes = [_]PrefixRule{
    .{ .prefix = "github_pat_", .replacement = "[REDACTED_GH]", .min_len = 12 },
    .{ .prefix = "ghp_", .replacement = "[REDACTED_GH]", .min_len = 12 },
    .{ .prefix = "sk-", .replacement = "[REDACTED_KEY]", .min_len = 12 },
    .{ .prefix = "sk_", .replacement = "[REDACTED_KEY]", .min_len = 12 },
};

fn appendReplacement(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    rep: []const u8,
    json_escape: bool,
) !void {
    if (!json_escape) {
        try out.appendSlice(allocator, rep);
        return;
    }
    for (rep) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => {
                if (c < 0x20) {
                    var esc: [6]u8 = undefined;
                    const formatted = std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{c}) catch unreachable;
                    try out.appendSlice(allocator, formatted);
                } else {
                    try out.append(allocator, c);
                }
            },
        }
    }
}

fn tryMatchPrefixRules(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
    i: usize,
    rules: []const PrefixRule,
    json_escape: bool,
) !?usize {
    for (rules) |entry| {
        if (entry.prefix.len == 0) continue;
        if (entry.prefix.len < input.len - i and std.mem.eql(u8, input[i .. i + entry.prefix.len], entry.prefix)) {
            var end = i + entry.prefix.len;
            while (end < input.len and isTokenChar(input[end])) : (end += 1) {}
            if (end - (i + entry.prefix.len) >= entry.min_len) {
                try appendReplacement(allocator, out, entry.replacement, json_escape);
                return end;
            }
        }
    }
    return null;
}

/// Fast single-pass secret scrubber for OTLP JSON payloads before ingestion/forwarding.
/// Preserves valid JSON by replacing only token characters and escaping custom replacements.
pub fn scrubAlloc(allocator: Allocator, input: []const u8) ![]u8 {
    return scrubAllocWithOptions(allocator, input, .{});
}

pub fn scrubAllocWithOptions(allocator: Allocator, input: []const u8, opts: ScrubOptions) ![]u8 {
    return scrubBytesInternal(allocator, input, opts, true);
}

fn scrubBytesInternal(
    allocator: Allocator,
    input: []const u8,
    opts: ScrubOptions,
    json_escape: bool,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);

    var i: usize = 0;
    while (i < input.len) {
        // Bearer <token> (case-insensitive scheme match)
        if (opts.bearer and input.len - i > 7 and std.ascii.eqlIgnoreCase(input[i .. i + 7], "Bearer ")) {
            var end = i + 7;
            while (end < input.len and isTokenChar(input[end])) : (end += 1) {}
            if (end - (i + 7) >= 12) {
                try out.appendSlice(allocator, input[i .. i + 7]);
                try out.appendSlice(allocator, "[REDACTED]");
                i = end;
                continue;
            }
        }

        // Custom prefixes run before built-in defaults so more-specific rules win
        if (opts.custom_prefixes.len > 0) {
            if (try tryMatchPrefixRules(allocator, &out, input, i, opts.custom_prefixes, json_escape)) |next_i| {
                i = next_i;
                continue;
            }
        }

        // Built-in prefix-based API keys: github_pat_, ghp_, sk-, sk_
        if (opts.defaults) {
            if (try tryMatchPrefixRules(allocator, &out, input, i, &default_prefixes, json_escape)) |next_i| {
                i = next_i;
                continue;
            }
        }

        // AWS Access Key ID: AKIA or ASIA (STS) + 16 uppercase alphanumeric chars
        if (opts.aws and input.len - i >= 20 and
            (std.mem.eql(u8, input[i .. i + 4], "AKIA") or std.mem.eql(u8, input[i .. i + 4], "ASIA")))
        {
            var ok = true;
            for (input[i + 4 .. i + 20]) |c| {
                if (!isAwsChar(c)) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                try out.appendSlice(allocator, "[REDACTED_AWS]");
                i += 20;
                continue;
            }
        }

        try out.append(allocator, input[i]);
        i += 1;
    }

    return out.toOwnedSlice(allocator);
}

const WireType = enum(u3) {
    varint = 0,
    fixed64 = 1,
    len = 2,
    start_group = 3,
    end_group = 4,
    fixed32 = 5,
    _,
};

const MsgKind = enum {
    logs_data,
    resource_logs,
    scope_logs,
    log_record,
    traces_data,
    resource_spans,
    scope_spans,
    span,
    span_event,
    span_link,
    span_status,
    metrics_data,
    resource_metrics,
    scope_metrics,
    metric,
    data_point_list,
    number_data_point,
    histogram,
    histogram_data_point,
    exp_histogram,
    exp_histogram_data_point,
    summary,
    summary_data_point,
    exemplar,
    resource,
    instrumentation_scope,
    key_value,
    any_value,
    array_value,
    kvlist_value,
};

const LenFieldAction = union(enum) {
    copy,
    scrub_string,
    recurse: MsgKind,
};

fn lenFieldAction(kind: MsgKind, field: u32) LenFieldAction {
    return switch (kind) {
        .logs_data => if (field == 1) .{ .recurse = .resource_logs } else .copy,
        .resource_logs => switch (field) {
            1 => .{ .recurse = .resource },
            2 => .{ .recurse = .scope_logs },
            else => .copy,
        },
        .scope_logs => switch (field) {
            1 => .{ .recurse = .instrumentation_scope },
            2 => .{ .recurse = .log_record },
            else => .copy,
        },
        .log_record => switch (field) {
            3 => .scrub_string, // severity_text
            5 => .{ .recurse = .any_value }, // body
            6 => .{ .recurse = .key_value }, // attributes
            // 9 = trace_id (binary), 10 = span_id (binary) -> copy verbatim
            else => .copy,
        },
        .traces_data => if (field == 1) .{ .recurse = .resource_spans } else .copy,
        .resource_spans => switch (field) {
            1 => .{ .recurse = .resource },
            2 => .{ .recurse = .scope_spans },
            else => .copy,
        },
        .scope_spans => switch (field) {
            1 => .{ .recurse = .instrumentation_scope },
            2 => .{ .recurse = .span },
            else => .copy,
        },
        .span => switch (field) {
            // 1 = trace_id (binary), 2 = span_id (binary), 4 = parent_span_id (binary) -> copy verbatim
            3 => .scrub_string, // trace_state
            5 => .scrub_string, // name
            9 => .{ .recurse = .key_value }, // attributes
            11 => .{ .recurse = .span_event }, // events
            13 => .{ .recurse = .span_link }, // links
            15 => .{ .recurse = .span_status }, // status
            else => .copy,
        },
        .span_event => switch (field) {
            2 => .scrub_string, // name
            3 => .{ .recurse = .key_value }, // attributes
            else => .copy,
        },
        .span_link => switch (field) {
            // 1 = trace_id, 2 = span_id -> binary
            3 => .scrub_string, // trace_state
            4 => .{ .recurse = .key_value }, // attributes
            else => .copy,
        },
        .span_status => switch (field) {
            2 => .scrub_string, // message
            else => .copy,
        },
        .metrics_data => if (field == 1) .{ .recurse = .resource_metrics } else .copy,
        .resource_metrics => switch (field) {
            1 => .{ .recurse = .resource },
            2 => .{ .recurse = .scope_metrics },
            else => .copy,
        },
        .scope_metrics => switch (field) {
            1 => .{ .recurse = .instrumentation_scope },
            2 => .{ .recurse = .metric },
            else => .copy,
        },
        .metric => switch (field) {
            1 => .scrub_string, // name
            2 => .scrub_string, // description
            5, 7 => .{ .recurse = .data_point_list }, // Gauge / Sum
            9 => .{ .recurse = .histogram },
            10 => .{ .recurse = .exp_histogram },
            11 => .{ .recurse = .summary },
            else => .copy,
        },
        .data_point_list => if (field == 1) .{ .recurse = .number_data_point } else .copy,
        .number_data_point => switch (field) {
            5 => .{ .recurse = .exemplar },
            7 => .{ .recurse = .key_value },
            else => .copy,
        },
        .histogram => if (field == 1) .{ .recurse = .histogram_data_point } else .copy,
        .histogram_data_point => switch (field) {
            8 => .{ .recurse = .exemplar },
            9 => .{ .recurse = .key_value },
            else => .copy,
        },
        .exp_histogram => if (field == 1) .{ .recurse = .exp_histogram_data_point } else .copy,
        .exp_histogram_data_point => switch (field) {
            1 => .{ .recurse = .key_value },
            11 => .{ .recurse = .exemplar },
            else => .copy,
        },
        .summary => if (field == 1) .{ .recurse = .summary_data_point } else .copy,
        .summary_data_point => switch (field) {
            7 => .{ .recurse = .key_value },
            else => .copy,
        },
        .exemplar => switch (field) {
            // 4 = span_id (binary), 5 = trace_id (binary) -> copy verbatim
            7 => .{ .recurse = .key_value }, // filtered_attributes
            else => .copy,
        },
        .resource => if (field == 1) .{ .recurse = .key_value } else .copy,
        .instrumentation_scope => if (field == 3) .{ .recurse = .key_value } else .copy,
        .key_value => switch (field) {
            2 => .{ .recurse = .any_value },
            else => .copy,
        },
        .any_value => switch (field) {
            1 => .scrub_string, // string_value
            5 => .{ .recurse = .array_value }, // array_value
            6 => .{ .recurse = .kvlist_value }, // kvlist_value
            else => .copy,
        },
        .array_value => if (field == 1) .{ .recurse = .any_value } else .copy,
        .kvlist_value => if (field == 1) .{ .recurse = .key_value } else .copy,
    };
}

/// Schema-aware OTLP Protobuf wire rewriter that scrubs string fields inside
/// LogsData, TracesData, and MetricsData while leaving binary IDs untouched
/// and recomputing enclosing length-delimited varint lengths.
pub fn scrubProtobufAllocWithOptions(
    allocator: Allocator,
    signal: Signal,
    input: []const u8,
    opts: ScrubOptions,
) ![]u8 {
    const root_kind: MsgKind = switch (signal) {
        .logs => .logs_data,
        .traces => .traces_data,
        .metrics => .metrics_data,
    };
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);
    try scrubProtoMessage(allocator, root_kind, input, opts, &out, 0);
    return out.toOwnedSlice(allocator);
}

fn scrubProtoMessage(
    allocator: Allocator,
    kind: MsgKind,
    data: []const u8,
    opts: ScrubOptions,
    out: *std.ArrayList(u8),
    depth: usize,
) !void {
    if (depth > 32) return error.CorruptProtobuf;

    var pos: usize = 0;
    while (pos < data.len) {
        const tag_start = pos;
        const raw_tag = try readProtoVarint(data, &pos);
        if ((raw_tag >> 3) > std.math.maxInt(u32)) return error.CorruptProtobuf;
        const field: u32 = @intCast(raw_tag >> 3);
        const wire: WireType = @fromBackingInt(@as(u3, @truncate(raw_tag & 7)));

        // Preserve original tag varint encoding
        try out.appendSlice(allocator, data[tag_start..pos]);

        switch (wire) {
            .varint => {
                const v_start = pos;
                _ = try readProtoVarint(data, &pos);
                try out.appendSlice(allocator, data[v_start..pos]);
            },
            .fixed64 => {
                if (8 > data.len - pos) return error.UnexpectedEof;
                try out.appendSlice(allocator, data[pos .. pos + 8]);
                pos += 8;
            },
            .fixed32 => {
                if (4 > data.len - pos) return error.UnexpectedEof;
                try out.appendSlice(allocator, data[pos .. pos + 4]);
                pos += 4;
            },
            .len => {
                const slice = try readProtoLenSlice(data, &pos);
                const action = lenFieldAction(kind, field);
                switch (action) {
                    .copy => {
                        try appendProtoVarint(allocator, out, slice.len);
                        try out.appendSlice(allocator, slice);
                    },
                    .scrub_string => {
                        const scrubbed = try scrubBytesInternal(allocator, slice, opts, false);
                        defer allocator.free(scrubbed);
                        try appendProtoVarint(allocator, out, scrubbed.len);
                        try out.appendSlice(allocator, scrubbed);
                    },
                    .recurse => |child_kind| {
                        var child_out: std.ArrayList(u8) = .empty;
                        defer child_out.deinit(allocator);
                        try scrubProtoMessage(allocator, child_kind, slice, opts, &child_out, depth + 1);
                        try appendProtoVarint(allocator, out, child_out.items.len);
                        try out.appendSlice(allocator, child_out.items);
                    },
                }
            },
            else => return error.UnsupportedWireType,
        }
    }
}

fn readProtoVarint(data: []const u8, pos: *usize) !u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= data.len) return error.UnexpectedEof;
        const b = data[pos.*];
        pos.* += 1;
        result |= @as(u64, b & 0x7F) << shift;
        if ((b & 0x80) == 0) return result;
        if (shift >= 63) return error.CorruptProtobuf;
        shift += 7;
    }
}

fn readProtoLenSlice(data: []const u8, pos: *usize) ![]const u8 {
    const raw_len = try readProtoVarint(data, pos);
    if (raw_len > std.math.maxInt(usize)) return error.UnexpectedEof;
    const len: usize = @intCast(raw_len);
    if (len > data.len - pos.*) return error.UnexpectedEof;
    const s = data[pos.* .. pos.* + len];
    pos.* += len;
    return s;
}

fn appendProtoVarint(allocator: Allocator, out: *std.ArrayList(u8), value: u64) !void {
    var v = value;
    while (true) {
        var b: u8 = @intCast(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        try out.append(allocator, b);
        if (v == 0) break;
    }
}

fn appendProtoLen(allocator: Allocator, out: *std.ArrayList(u8), field: u32, payload: []const u8) !void {
    try appendProtoVarint(allocator, out, (@as(u64, field) << 3) | 2);
    try appendProtoVarint(allocator, out, payload.len);
    try out.appendSlice(allocator, payload);
}

test "scrubAlloc redacts common API keys, Bearer case-insensitively, and AWS AKIA/ASIA while preserving JSON" {
    const alloc = std.testing.allocator;
    const raw =
        \\{"line":"auth bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 key=sk-proj-1234567890abcdef gh=ghp_1234567890abcdef aws=AKIAIOSFODNN7EXAMPLE sts=ASIAIOSFODNN7EXAMPLE"}
    ;
    const cleaned = try scrubAlloc(alloc, raw);
    defer alloc.free(cleaned);

    try std.testing.expect(std.mem.indexOf(u8, cleaned, "eyJhbGciOiJIUzI1NiJ9") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "sk-proj-") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "ghp_") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "AKIAIOSFODNN7EXAMPLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "ASIAIOSFODNN7EXAMPLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "bearer [REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "[REDACTED_KEY]") != null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "[REDACTED_GH]") != null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "[REDACTED_AWS]") != null);

    // Must remain valid JSON
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, cleaned, .{});
    defer parsed.deinit();
}

test "scrubAllocWithOptions escapes JSON-unsafe custom replacement strings" {
    const alloc = std.testing.allocator;
    const raw =
        \\{"line":"token=sk-proj-1234567890abcdef"}
    ;
    const custom = [_]PrefixRule{
        .{ .prefix = "sk-proj-", .replacement = "bad\"quote\\slash\nline", .min_len = 8 },
    };
    const cleaned = try scrubAllocWithOptions(alloc, raw, .{
        .custom_prefixes = &custom,
    });
    defer alloc.free(cleaned);

    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, cleaned, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("token=bad\"quote\\slash\nline", parsed.value.object.get("line").?.string);
}

test "scrubAllocWithOptions respects toggles and custom prefixes" {
    const alloc = std.testing.allocator;
    const raw =
        \\{"line":"Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 aws=AKIAIOSFODNN7EXAMPLE slack=xoxb-1234567890abcdef ant=sk-ant-1234567890abcdef"}
    ;
    const custom = [_]PrefixRule{
        .{ .prefix = "xoxb-", .replacement = "[REDACTED_SLACK]", .min_len = 8 },
        .{ .prefix = "sk-ant-", .replacement = "[REDACTED_ANTHROPIC]", .min_len = 12 },
    };
    const cleaned = try scrubAllocWithOptions(alloc, raw, .{
        .bearer = false,
        .aws = false,
        .defaults = true,
        .custom_prefixes = &custom,
    });
    defer alloc.free(cleaned);

    // Disabled built-ins remain untouched
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456") != null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "AKIAIOSFODNN7EXAMPLE") != null);
    // Custom prefixes match and override less-specific default `sk-`
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "xoxb-") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "[REDACTED_SLACK]") != null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "sk-ant-") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "[REDACTED_ANTHROPIC]") != null);
}

test "parsePrefixRule handles prefix and prefix=replacement" {
    const r1 = parsePrefixRule("xoxb-=[REDACTED_SLACK]").?;
    try std.testing.expectEqualStrings("xoxb-", r1.prefix);
    try std.testing.expectEqualStrings("[REDACTED_SLACK]", r1.replacement);

    const r2 = parsePrefixRule("pk_live_").?;
    try std.testing.expectEqualStrings("pk_live_", r2.prefix);
    try std.testing.expectEqualStrings("[REDACTED]", r2.replacement);

    try std.testing.expect(parsePrefixRule("   ") == null);
}

test "scrubProtobufAllocWithOptions scrubs OTLP LogsData and recomputes varints while preserving binary IDs" {
    const alloc = std.testing.allocator;

    // Include binary trace_id containing "sk-" bytes inside a 16-byte ID to prove binary IDs are NOT scrubbed
    const binary_tid = [_]u8{ 's', 'k', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 'a', 'b', 'c' };
    const binary_sid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };

    var av_body: std.ArrayList(u8) = .empty;
    defer av_body.deinit(alloc);
    try appendProtoLen(alloc, &av_body, 1, "auth bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 key=sk-proj-1234567890abcdef");

    var kv_attr: std.ArrayList(u8) = .empty;
    defer kv_attr.deinit(alloc);
    var av_attr: std.ArrayList(u8) = .empty;
    defer av_attr.deinit(alloc);
    try appendProtoLen(alloc, &av_attr, 1, "ASIAIOSFODNN7EXAMPLE");
    try appendProtoLen(alloc, &kv_attr, 1, "cloud.key");
    try appendProtoLen(alloc, &kv_attr, 2, av_attr.items);

    var lr: std.ArrayList(u8) = .empty;
    defer lr.deinit(alloc);
    try appendProtoLen(alloc, &lr, 3, "ERROR ghp_1234567890abcdef");
    try appendProtoLen(alloc, &lr, 5, av_body.items);
    try appendProtoLen(alloc, &lr, 6, kv_attr.items);
    try appendProtoLen(alloc, &lr, 9, &binary_tid);
    try appendProtoLen(alloc, &lr, 10, &binary_sid);

    var sl: std.ArrayList(u8) = .empty;
    defer sl.deinit(alloc);
    try appendProtoLen(alloc, &sl, 2, lr.items);

    var rl: std.ArrayList(u8) = .empty;
    defer rl.deinit(alloc);
    try appendProtoLen(alloc, &rl, 2, sl.items);

    var logs_data: std.ArrayList(u8) = .empty;
    defer logs_data.deinit(alloc);
    try appendProtoLen(alloc, &logs_data, 1, rl.items);

    const scrubbed = try scrubProtobufAllocWithOptions(alloc, .logs, logs_data.items, .{});
    defer alloc.free(scrubbed);

    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "eyJhbGciOiJIUzI1NiJ9") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "sk-proj-1234567890abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "ghp_1234567890abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "ASIAIOSFODNN7EXAMPLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "bearer [REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "[REDACTED_KEY]") != null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "[REDACTED_GH]") != null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, "[REDACTED_AWS]") != null);
    // Binary trace_id must remain intact
    try std.testing.expect(std.mem.indexOf(u8, scrubbed, &binary_tid) != null);

    // Re-parse scrubbed protobuf to verify all enclosing length varints are exact
    var pos: usize = 0;
    const t_rl = try readProtoVarint(scrubbed, &pos);
    try std.testing.expectEqual(@as(u64, (1 << 3) | 2), t_rl);
    const rl_slice = try readProtoLenSlice(scrubbed, &pos);
    try std.testing.expectEqual(scrubbed.len, pos);
    var rl_pos: usize = 0;
    _ = try readProtoVarint(rl_slice, &rl_pos);
    const sl_slice = try readProtoLenSlice(rl_slice, &rl_pos);
    try std.testing.expectEqual(rl_slice.len, rl_pos);
    var sl_pos: usize = 0;
    _ = try readProtoVarint(sl_slice, &sl_pos);
    const lr_slice = try readProtoLenSlice(sl_slice, &sl_pos);
    try std.testing.expectEqual(sl_slice.len, sl_pos);
    try std.testing.expect(lr_slice.len > 0);
}

test "scrubProtobufAllocWithOptions scrubs TracesData and MetricsData" {
    const alloc = std.testing.allocator;

    // TracesData: Span.name (5), Status.message (15->2), Span.attributes (9)
    var st_msg: std.ArrayList(u8) = .empty;
    defer st_msg.deinit(alloc);
    try appendProtoLen(alloc, &st_msg, 2, "failed with sk-test-1234567890abcdef");

    var sp_msg: std.ArrayList(u8) = .empty;
    defer sp_msg.deinit(alloc);
    try appendProtoLen(alloc, &sp_msg, 5, "GET /?token=ghp_1234567890abcdef");
    try appendProtoLen(alloc, &sp_msg, 15, st_msg.items);

    var ss_msg: std.ArrayList(u8) = .empty;
    defer ss_msg.deinit(alloc);
    try appendProtoLen(alloc, &ss_msg, 2, sp_msg.items);

    var rs_msg: std.ArrayList(u8) = .empty;
    defer rs_msg.deinit(alloc);
    try appendProtoLen(alloc, &rs_msg, 2, ss_msg.items);

    var traces_data: std.ArrayList(u8) = .empty;
    defer traces_data.deinit(alloc);
    try appendProtoLen(alloc, &traces_data, 1, rs_msg.items);

    const scrubbed_traces = try scrubProtobufAllocWithOptions(alloc, .traces, traces_data.items, .{});
    defer alloc.free(scrubbed_traces);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_traces, "sk-test-1234567890abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_traces, "ghp_1234567890abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_traces, "[REDACTED_KEY]") != null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_traces, "[REDACTED_GH]") != null);

    // MetricsData: NumberDataPoint attribute inside Gauge (Metric.5 -> Gauge.1 -> NumberDataPoint.7)
    var av_m: std.ArrayList(u8) = .empty;
    defer av_m.deinit(alloc);
    try appendProtoLen(alloc, &av_m, 1, "AKIAIOSFODNN7EXAMPLE");
    var kv_m: std.ArrayList(u8) = .empty;
    defer kv_m.deinit(alloc);
    try appendProtoLen(alloc, &kv_m, 1, "key");
    try appendProtoLen(alloc, &kv_m, 2, av_m.items);
    var ndp: std.ArrayList(u8) = .empty;
    defer ndp.deinit(alloc);
    try appendProtoLen(alloc, &ndp, 7, kv_m.items);
    var gauge: std.ArrayList(u8) = .empty;
    defer gauge.deinit(alloc);
    try appendProtoLen(alloc, &gauge, 1, ndp.items);
    var metric: std.ArrayList(u8) = .empty;
    defer metric.deinit(alloc);
    try appendProtoLen(alloc, &metric, 1, "requests_total");
    try appendProtoLen(alloc, &metric, 5, gauge.items);
    var sm: std.ArrayList(u8) = .empty;
    defer sm.deinit(alloc);
    try appendProtoLen(alloc, &sm, 2, metric.items);
    var rm: std.ArrayList(u8) = .empty;
    defer rm.deinit(alloc);
    try appendProtoLen(alloc, &rm, 2, sm.items);
    var metrics_data: std.ArrayList(u8) = .empty;
    defer metrics_data.deinit(alloc);
    try appendProtoLen(alloc, &metrics_data, 1, rm.items);

    const scrubbed_metrics = try scrubProtobufAllocWithOptions(alloc, .metrics, metrics_data.items, .{});
    defer alloc.free(scrubbed_metrics);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_metrics, "AKIAIOSFODNN7EXAMPLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_metrics, "[REDACTED_AWS]") != null);
    try std.testing.expect(std.mem.indexOf(u8, scrubbed_metrics, "requests_total") != null);
}
