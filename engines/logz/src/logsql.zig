const std = @import("std");
const Allocator = std.mem.Allocator;

const labels_mod = @import("labels.zig");
const query_mod = @import("query.zig");

const LabelMatcher = labels_mod.LabelMatcher;
const LineFilter = query_mod.LineFilter;
const Query = query_mod.Query;
const StatsSpec = query_mod.StatsSpec;

pub fn parse(allocator: Allocator, input: []const u8) !Query {
    var matchers: std.ArrayList(LabelMatcher) = .empty;
    errdefer matchers.deinit(allocator);
    var filters: std.ArrayList(LineFilter) = .empty;
    errdefer filters.deinit(allocator);

    const pipe_idx = findUnquotedPipe(input);
    const filter_part = std.mem.trim(u8, if (pipe_idx) |i| input[0..i] else input, " \t\r\n");

    try parseFilters(allocator, filter_part, &matchers, &filters);

    var stats_spec: ?StatsSpec = null;
    var limit_override: ?usize = null;

    if (pipe_idx) |start_pipe| {
        var rest = input[start_pipe + 1 ..];
        while (true) {
            const next_pipe = findUnquotedPipe(rest);
            const stage = std.mem.trim(u8, if (next_pipe) |i| rest[0..i] else rest, " \t\r\n");
            if (stage.len > 0) {
                try parsePipeStage(stage, &stats_spec, &limit_override);
            }
            if (next_pipe) |i| {
                rest = rest[i + 1 ..];
            } else break;
        }
    }

    return .{
        .label_matchers = try matchers.toOwnedSlice(allocator),
        .line_filters = try filters.toOwnedSlice(allocator),
        .stats = stats_spec,
        .limit_override = limit_override,
    };
}

fn parseFilters(
    allocator: Allocator,
    input: []const u8,
    matchers: *std.ArrayList(LabelMatcher),
    filters: *std.ArrayList(LineFilter),
) !void {
    var pos: usize = 0;
    while (pos < input.len) {
        skipWs(input, &pos);
        if (pos >= input.len) break;

        var negated = false;
        if (input[pos] == '-' and pos + 1 < input.len and input[pos + 1] != ' ') {
            negated = true;
            pos += 1;
        }

        if (input[pos] == '"') {
            const phrase = parseQuoted(input, &pos) orelse return error.ExpectedQuotedString;
            try filters.append(allocator, .{
                .op = if (negated) .not_contains else .contains,
                .needle = phrase,
            });
            continue;
        }

        const start = pos;
        while (pos < input.len and !isWs(input[pos])) {
            if (input[pos] == ':' and pos + 1 < input.len and input[pos + 1] == '"') {
                const key = input[start..pos];
                pos += 1;
                const val = parseQuoted(input, &pos) orelse return error.ExpectedQuotedString;
                try matchers.append(allocator, .{
                    .key = key,
                    .value = val,
                    .op = if (negated) .neq else .eq,
                });
                break;
            }
            pos += 1;
        } else {
            const tok = input[start..pos];
            if (tok.len == 0) continue;
            if (!negated and (std.mem.eql(u8, tok, "*") or std.ascii.eqlIgnoreCase(tok, "AND"))) {
                continue;
            }
            if (std.mem.indexOfScalar(u8, tok, ':')) |colon| {
                const key = tok[0..colon];
                const val = tok[colon + 1 ..];
                if (isLabelKey(key) and val.len > 0) {
                    try matchers.append(allocator, .{
                        .key = key,
                        .value = val,
                        .op = if (negated) .neq else .eq,
                    });
                    continue;
                }
            }
            try filters.append(allocator, .{
                .op = if (negated) .not_contains else .contains,
                .needle = tok,
            });
        }
    }
}

fn parsePipeStage(
    stage: []const u8,
    stats_spec: *?StatsSpec,
    limit_override: *?usize,
) !void {
    var it = std.mem.tokenizeAny(u8, stage, " \t\r\n");
    const cmd = it.next() orelse return;

    if (std.ascii.eqlIgnoreCase(cmd, "stats")) {
        var group_by: ?[]const u8 = null;
        while (it.next()) |tok| {
            if (std.ascii.eqlIgnoreCase(tok, "by")) {
                const field_raw = it.next() orelse return error.ExpectedGroupByField;
                group_by = trimParens(field_raw);
            }
        }
        stats_spec.* = .{ .group_by = group_by };
    } else if (std.ascii.eqlIgnoreCase(cmd, "top")) {
        const n_str = it.next() orelse return error.ExpectedTopLimit;
        const n = try std.fmt.parseInt(usize, n_str, 10);
        var group_by: ?[]const u8 = null;
        while (it.next()) |tok| {
            if (std.ascii.eqlIgnoreCase(tok, "by")) {
                const field_raw = it.next() orelse return error.ExpectedGroupByField;
                group_by = trimParens(field_raw);
            } else if (group_by == null) {
                group_by = trimParens(tok);
            }
        }
        stats_spec.* = .{ .group_by = group_by, .top_n = n };
    } else if (std.ascii.eqlIgnoreCase(cmd, "limit")) {
        const n_str = it.next() orelse return error.ExpectedLimitValue;
        limit_override.* = try std.fmt.parseInt(usize, n_str, 10);
    } else {
        return error.UnknownPipeStage;
    }
}

fn trimParens(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, "(),");
}

fn findUnquotedPipe(s: []const u8) ?usize {
    var in_quotes = false;
    for (s, 0..) |c, i| {
        if (c == '"') {
            in_quotes = !in_quotes;
        } else if (c == '|' and !in_quotes) {
            return i;
        }
    }
    return null;
}

fn isWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

fn skipWs(s: []const u8, pos: *usize) void {
    while (pos.* < s.len and isWs(s[pos.*])) pos.* += 1;
}

fn parseQuoted(s: []const u8, pos: *usize) ?[]const u8 {
    if (pos.* >= s.len or s[pos.*] != '"') return null;
    pos.* += 1;
    const start = pos.*;
    while (pos.* < s.len and s[pos.*] != '"') pos.* += 1;
    if (pos.* >= s.len) return null;
    const res = s[start..pos.*];
    pos.* += 1;
    return res;
}

fn isLabelKey(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

test "LogsQL parses label matchers, bare terms, negations, and stats pipe" {
    const alloc = std.testing.allocator;
    var q = try parse(
        alloc,
        "app:api -env:staging \"status=500\" -health | stats by (host) count() | limit 20",
    );
    defer q.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 2), q.label_matchers.len);
    try std.testing.expectEqualStrings("app", q.label_matchers[0].key);
    try std.testing.expectEqualStrings("api", q.label_matchers[0].value);
    try std.testing.expectEqual(labels_mod.MatchOp.eq, q.label_matchers[0].op);
    try std.testing.expectEqualStrings("env", q.label_matchers[1].key);
    try std.testing.expectEqual(labels_mod.MatchOp.neq, q.label_matchers[1].op);

    try std.testing.expectEqual(@as(usize, 2), q.line_filters.len);
    try std.testing.expectEqualStrings("status=500", q.line_filters[0].needle);
    try std.testing.expectEqual(query_mod.LineFilterOp.contains, q.line_filters[0].op);
    try std.testing.expectEqualStrings("health", q.line_filters[1].needle);
    try std.testing.expectEqual(query_mod.LineFilterOp.not_contains, q.line_filters[1].op);

    try std.testing.expect(q.stats != null);
    try std.testing.expectEqualStrings("host", q.stats.?.group_by.?);
    try std.testing.expectEqual(@as(?usize, 20), q.limit_override);
}
