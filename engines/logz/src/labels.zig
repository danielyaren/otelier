const std = @import("std");
const Allocator = std.mem.Allocator;

pub const StreamId = u32;

pub const Label = struct {
    key: []const u8,
    value: []const u8,
};

pub const MatchOp = enum {
    eq,
    neq,
};

pub const LabelMatcher = struct {
    key: []const u8,
    value: []const u8,
    op: MatchOp = .eq,
};

pub const LabelSet = struct {
    labels: []Label,
    canonical: []u8,

    pub fn init(allocator: Allocator, input: []const Label) !LabelSet {
        const owned = try allocator.alloc(Label, input.len);
        var initialized: usize = 0;
        errdefer {
            for (owned[0..initialized]) |lbl| {
                allocator.free(lbl.key);
                allocator.free(lbl.value);
            }
            allocator.free(owned);
        }

        for (input, 0..) |lbl, i| {
            const k = try allocator.dupe(u8, lbl.key);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, lbl.value);
            owned[i] = .{ .key = k, .value = v };
            initialized += 1;
        }

        std.mem.sort(Label, owned, {}, struct {
            fn lessThan(_: void, a: Label, b: Label) bool {
                const key_ord = std.mem.order(u8, a.key, b.key);
                if (key_ord != .eq) return key_ord == .lt;
                return std.mem.order(u8, a.value, b.value) == .lt;
            }
        }.lessThan);

        const canonical = try formatCanonical(allocator, owned);
        return .{
            .labels = owned,
            .canonical = canonical,
        };
    }

    pub fn deinit(self: *LabelSet, allocator: Allocator) void {
        for (self.labels) |lbl| {
            allocator.free(lbl.key);
            allocator.free(lbl.value);
        }
        allocator.free(self.labels);
        allocator.free(self.canonical);
    }

    pub fn get(self: *const LabelSet, key: []const u8) ?[]const u8 {
        for (self.labels) |lbl| {
            if (std.mem.eql(u8, lbl.key, key)) return lbl.value;
        }
        return null;
    }

    pub fn matchesAll(self: *const LabelSet, matchers: []const LabelMatcher) bool {
        for (matchers) |m| {
            const val = self.get(m.key);
            switch (m.op) {
                .eq => {
                    if (val == null or !std.mem.eql(u8, val.?, m.value)) return false;
                },
                .neq => {
                    if (val != null and std.mem.eql(u8, val.?, m.value)) return false;
                },
            }
        }
        return true;
    }
};

pub fn formatCanonical(allocator: Allocator, sorted_labels: []const Label) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.append(allocator, '{');
    for (sorted_labels, 0..) |lbl, i| {
        if (i > 0) try buf.appendSlice(allocator, ", ");
        try buf.appendSlice(allocator, lbl.key);
        try buf.appendSlice(allocator, "=\"");
        try buf.appendSlice(allocator, lbl.value);
        try buf.append(allocator, '"');
    }
    try buf.append(allocator, '}');
    return buf.toOwnedSlice(allocator);
}

pub const InvertedLabelIndex = struct {
    allocator: Allocator,
    postings: std.StringHashMapUnmanaged(std.ArrayList(StreamId)) = .empty,
    all_streams: std.ArrayList(StreamId) = .empty,

    pub fn init(allocator: Allocator) InvertedLabelIndex {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *InvertedLabelIndex) void {
        var it = self.postings.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(self.allocator);
        }
        self.postings.deinit(self.allocator);
        self.all_streams.deinit(self.allocator);
    }

    pub fn indexStream(self: *InvertedLabelIndex, stream_id: StreamId, label_set: *const LabelSet) !void {
        try appendSortedUnique(self.allocator, &self.all_streams, stream_id);
        for (label_set.labels) |lbl| {
            const composite = try makeCompositeKey(self.allocator, lbl.key, lbl.value);
            const gop = try self.postings.getOrPut(self.allocator, composite);
            if (gop.found_existing) {
                self.allocator.free(composite);
            } else {
                gop.value_ptr.* = .empty;
            }
            try appendSortedUnique(self.allocator, gop.value_ptr, stream_id);
        }
    }

    pub fn matchStreams(self: *const InvertedLabelIndex, allocator: Allocator, matchers: []const LabelMatcher) ![]StreamId {
        if (matchers.len == 0) {
            return allocator.dupe(StreamId, self.all_streams.items);
        }

        var current: std.ArrayList(StreamId) = .empty;
        errdefer current.deinit(allocator);

        var has_seed = false;
        for (matchers) |m| {
            if (m.op != .eq) continue;
            const list = self.lookupPosting(m.key, m.value) orelse {
                return allocator.alloc(StreamId, 0);
            };
            if (!has_seed) {
                try current.appendSlice(allocator, list);
                has_seed = true;
            } else {
                try intersectInPlace(&current, list);
                if (current.items.len == 0) return current.toOwnedSlice(allocator);
            }
        }

        if (!has_seed) {
            try current.appendSlice(allocator, self.all_streams.items);
        }

        for (matchers) |m| {
            if (m.op != .neq) continue;
            if (self.lookupPosting(m.key, m.value)) |excluded| {
                subtractInPlace(&current, excluded);
                if (current.items.len == 0) break;
            }
        }

        return current.toOwnedSlice(allocator);
    }

    fn lookupPosting(self: *const InvertedLabelIndex, key: []const u8, value: []const u8) ?[]const StreamId {
        var stack_buf: [512]u8 = undefined;
        const needed = key.len + 1 + value.len;
        if (needed <= stack_buf.len) {
            @memcpy(stack_buf[0..key.len], key);
            stack_buf[key.len] = 0;
            @memcpy(stack_buf[key.len + 1 .. needed], value);
            if (self.postings.get(stack_buf[0..needed])) |list| {
                return list.items;
            }
            return null;
        }
        const heap_key = makeCompositeKey(self.allocator, key, value) catch return null;
        defer self.allocator.free(heap_key);
        if (self.postings.get(heap_key)) |list| {
            return list.items;
        }
        return null;
    }
};

fn makeCompositeKey(allocator: Allocator, key: []const u8, value: []const u8) ![]u8 {
    const buf = try allocator.alloc(u8, key.len + 1 + value.len);
    @memcpy(buf[0..key.len], key);
    buf[key.len] = 0;
    @memcpy(buf[key.len + 1 ..], value);
    return buf;
}

fn appendSortedUnique(allocator: Allocator, list: *std.ArrayList(StreamId), id: StreamId) !void {
    if (list.items.len == 0 or list.items[list.items.len - 1] < id) {
        try list.append(allocator, id);
        return;
    }
    for (list.items, 0..) |existing, i| {
        if (existing == id) return;
        if (existing > id) {
            try list.insert(allocator, i, id);
            return;
        }
    }
}

fn intersectInPlace(a: *std.ArrayList(StreamId), b: []const StreamId) !void {
    var i: usize = 0;
    var j: usize = 0;
    var write: usize = 0;
    while (i < a.items.len and j < b.len) {
        if (a.items[i] == b[j]) {
            a.items[write] = a.items[i];
            write += 1;
            i += 1;
            j += 1;
        } else if (a.items[i] < b[j]) {
            i += 1;
        } else {
            j += 1;
        }
    }
    a.items.len = write;
}

fn subtractInPlace(a: *std.ArrayList(StreamId), excluded: []const StreamId) void {
    var i: usize = 0;
    var j: usize = 0;
    var write: usize = 0;
    while (i < a.items.len and j < excluded.len) {
        if (a.items[i] == excluded[j]) {
            i += 1;
            j += 1;
        } else if (a.items[i] < excluded[j]) {
            a.items[write] = a.items[i];
            write += 1;
            i += 1;
        } else {
            j += 1;
        }
    }
    while (i < a.items.len) : (i += 1) {
        a.items[write] = a.items[i];
        write += 1;
    }
    a.items.len = write;
}

test "LabelSet canonical ordering and InvertedLabelIndex matching" {
    const alloc = std.testing.allocator;

    var s0: LabelSet = try .init(alloc, &.{
        .{ .key = "env", .value = "prod" },
        .{ .key = "app", .value = "api" },
    });
    defer s0.deinit(alloc);
    try std.testing.expectEqualStrings("{app=\"api\", env=\"prod\"}", s0.canonical);

    var s1: LabelSet = try .init(alloc, &.{
        .{ .key = "app", .value = "api" },
        .{ .key = "env", .value = "staging" },
    });
    defer s1.deinit(alloc);

    var s2: LabelSet = try .init(alloc, &.{
        .{ .key = "app", .value = "worker" },
        .{ .key = "env", .value = "prod" },
    });
    defer s2.deinit(alloc);

    var idx: InvertedLabelIndex = .init(alloc);
    defer idx.deinit();

    try idx.indexStream(0, &s0);
    try idx.indexStream(1, &s1);
    try idx.indexStream(2, &s2);

    const m1 = try idx.matchStreams(alloc, &.{
        .{ .key = "app", .value = "api", .op = .eq },
        .{ .key = "env", .value = "prod", .op = .eq },
    });
    defer alloc.free(m1);
    try std.testing.expectEqualSlices(StreamId, &.{0}, m1);

    const m2 = try idx.matchStreams(alloc, &.{
        .{ .key = "env", .value = "prod", .op = .eq },
        .{ .key = "app", .value = "worker", .op = .neq },
    });
    defer alloc.free(m2);
    try std.testing.expectEqualSlices(StreamId, &.{0}, m2);

    const m3 = try idx.matchStreams(alloc, &.{
        .{ .key = "env", .value = "prod", .op = .neq },
    });
    defer alloc.free(m3);
    try std.testing.expectEqualSlices(StreamId, &.{1}, m3);
}
