const std = @import("std");
const block_mod = @import("block.zig");

pub const SearchFilter = block_mod.SearchFilter;

pub fn parse(input: []const u8) !SearchFilter {
    const trimmed = std.mem.trim(u8, input, " \t\r\n");
    if (trimmed.len == 0) return .{};

    var inner = trimmed;
    if (inner[0] == '{') {
        if (inner[inner.len - 1] != '}') return error.ExpectedCloseBrace;
        inner = std.mem.trim(u8, inner[1 .. inner.len - 1], " \t\r\n");
    }

    var filter: SearchFilter = .{};
    if (inner.len == 0) return filter;

    var it = std.mem.splitSequence(u8, inner, "&&");
    while (it.next()) |raw_clause| {
        const clause = std.mem.trim(u8, raw_clause, " \t\r\n");
        if (clause.len == 0) continue;

        if (splitOp(clause, ">=")) |parts| {
            try applyNumeric(&filter, parts.key, parts.val);
        } else if (splitOp(clause, ">")) |parts| {
            try applyNumeric(&filter, parts.key, parts.val);
        } else if (splitOp(clause, "=")) |parts| {
            const k = parts.key;
            const v = stripQuotes(parts.val);
            if (std.mem.eql(u8, k, "service") or std.mem.eql(u8, k, "resource.service.name")) {
                filter.service = v;
            } else if (std.mem.eql(u8, k, "name") or std.mem.eql(u8, k, "span.name")) {
                filter.name = v;
            } else if (std.mem.eql(u8, k, "status")) {
                if (std.ascii.eqlIgnoreCase(v, "error") or std.ascii.eqlIgnoreCase(v, "err")) {
                    filter.only_errors = true;
                }
            } else {
                return error.UnknownField;
            }
        } else {
            return error.InvalidClause;
        }
    }

    return filter;
}

const KeyVal = struct {
    key: []const u8,
    val: []const u8,
};

fn splitOp(clause: []const u8, op: []const u8) ?KeyVal {
    const idx = std.mem.indexOf(u8, clause, op) orelse return null;
    return .{
        .key = std.mem.trim(u8, clause[0..idx], " \t"),
        .val = std.mem.trim(u8, clause[idx + op.len ..], " \t"),
    };
}

fn stripQuotes(s: []const u8) []const u8 {
    if (s.len >= 2 and s[0] == '"' and s[s.len - 1] == '"') {
        return s[1 .. s.len - 1];
    }
    return s;
}

fn applyNumeric(filter: *SearchFilter, key: []const u8, val: []const u8) !void {
    if (!std.mem.eql(u8, key, "duration")) return error.UnknownField;
    filter.min_duration_ns = try parseDurationNs(val);
}

fn parseDurationNs(raw: []const u8) !u64 {
    const s = std.mem.trim(u8, raw, " \t");
    if (std.mem.endsWith(u8, s, "ms")) {
        const n = try std.fmt.parseInt(u64, s[0 .. s.len - 2], 10);
        return n *| 1_000_000;
    }
    if (std.mem.endsWith(u8, s, "us")) {
        const n = try std.fmt.parseInt(u64, s[0 .. s.len - 2], 10);
        return n *| 1_000;
    }
    if (std.mem.endsWith(u8, s, "ns")) {
        return try std.fmt.parseInt(u64, s[0 .. s.len - 2], 10);
    }
    if (std.mem.endsWith(u8, s, "s")) {
        const n = try std.fmt.parseInt(u64, s[0 .. s.len - 1], 10);
        return n *| 1_000_000_000;
    }
    const ms = try std.fmt.parseInt(u64, s, 10);
    return ms *| 1_000_000;
}

test "TraceQL-lite parses service, status, name, and duration" {
    const f = try parse("{ resource.service.name=\"payments\" && status=error && duration>120ms && name=\"Charge\" }");
    try std.testing.expectEqualStrings("payments", f.service.?);
    try std.testing.expectEqualStrings("Charge", f.name.?);
    try std.testing.expect(f.only_errors);
    try std.testing.expectEqual(@as(u64, 120_000_000), f.min_duration_ns);
}
