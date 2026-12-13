const std = @import("std");
const Allocator = std.mem.Allocator;

pub const TemplateId = u32;

pub const Token = union(enum) {
    literal: []u8,
    wildcard,
};

pub const Template = struct {
    id: TemplateId,
    tokens: []Token,
    count: u32 = 0,

    pub fn deinit(self: *Template, allocator: Allocator) void {
        for (self.tokens) |tok| {
            switch (tok) {
                .literal => |s| allocator.free(s),
                .wildcard => {},
            }
        }
        allocator.free(self.tokens);
    }

    pub fn formatAlloc(self: *const Template, allocator: Allocator) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        for (self.tokens, 0..) |tok, i| {
            if (i > 0) try buf.append(allocator, ' ');
            switch (tok) {
                .literal => |s| try buf.appendSlice(allocator, s),
                .wildcard => try buf.appendSlice(allocator, "<*>"),
            }
        }
        return buf.toOwnedSlice(allocator);
    }

    pub fn wildcardCount(self: *const Template) usize {
        var n: usize = 0;
        for (self.tokens) |tok| {
            if (tok == .wildcard) n += 1;
        }
        return n;
    }

    pub fn reconstructAlloc(self: *const Template, allocator: Allocator, params: []const []const u8) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        var p_idx: usize = 0;
        for (self.tokens, 0..) |tok, i| {
            if (i > 0) try buf.append(allocator, ' ');
            switch (tok) {
                .literal => |s| try buf.appendSlice(allocator, s),
                .wildcard => {
                    if (p_idx < params.len) {
                        try buf.appendSlice(allocator, params[p_idx]);
                        p_idx += 1;
                    }
                },
            }
        }
        return buf.toOwnedSlice(allocator);
    }
};

pub const DrainConfig = struct {
    sim_threshold: f32 = 0.5,
    max_clusters_per_leaf: usize = 64,
};

pub const DrainMiner = struct {
    allocator: Allocator,
    config: DrainConfig,
    templates: std.ArrayList(Template) = .empty,
    tree: std.AutoHashMapUnmanaged(usize, std.StringHashMapUnmanaged(std.ArrayList(TemplateId))) = .empty,

    pub fn init(allocator: Allocator, config: DrainConfig) DrainMiner {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *DrainMiner) void {
        for (self.templates.items) |*t| {
            t.deinit(self.allocator);
        }
        self.templates.deinit(self.allocator);

        var len_it = self.tree.iterator();
        while (len_it.next()) |len_entry| {
            var tok_it = len_entry.value_ptr.iterator();
            while (tok_it.next()) |tok_entry| {
                self.allocator.free(tok_entry.key_ptr.*);
                tok_entry.value_ptr.deinit(self.allocator);
            }
            len_entry.value_ptr.deinit(self.allocator);
        }
        self.tree.deinit(self.allocator);
    }

    pub fn addLine(self: *DrainMiner, line: []const u8) !TemplateId {
        var tokens: std.ArrayList([]const u8) = .empty;
        defer tokens.deinit(self.allocator);
        try tokenize(self.allocator, line, &tokens);

        const len = tokens.items.len;
        const first_key_raw = if (len > 0 and !hasDigit(tokens.items[0])) tokens.items[0] else "<*>";

        const len_gop = try self.tree.getOrPut(self.allocator, len);
        if (!len_gop.found_existing) {
            len_gop.value_ptr.* = .empty;
        }

        const bucket_list = blk: {
            if (len_gop.value_ptr.getPtr(first_key_raw)) |existing| {
                break :blk existing;
            }
            const key_owned = try self.allocator.dupe(u8, first_key_raw);
            errdefer self.allocator.free(key_owned);
            try len_gop.value_ptr.put(self.allocator, key_owned, .empty);
            break :blk len_gop.value_ptr.getPtr(key_owned).?;
        };

        var best_id: ?TemplateId = null;
        var best_sim: f32 = -1.0;

        for (bucket_list.items) |tid| {
            const tmpl = &self.templates.items[tid];
            const sim = computeSimilarity(tmpl.tokens, tokens.items);
            if (sim > best_sim) {
                best_sim = sim;
                best_id = tid;
            }
        }

        if (best_id != null and best_sim >= self.config.sim_threshold) {
            const tid = best_id.?;
            const tmpl = &self.templates.items[tid];
            for (tmpl.tokens, tokens.items) |*t_tok, l_tok| {
                switch (t_tok.*) {
                    .literal => |lit| {
                        if (!std.mem.eql(u8, lit, l_tok)) {
                            self.allocator.free(lit);
                            t_tok.* = .wildcard;
                        }
                    },
                    .wildcard => {},
                }
            }
            tmpl.count += 1;
            return tid;
        }

        if (bucket_list.items.len >= self.config.max_clusters_per_leaf and best_id != null) {
            const tid = best_id.?;
            const tmpl = &self.templates.items[tid];
            for (tmpl.tokens, tokens.items) |*t_tok, l_tok| {
                switch (t_tok.*) {
                    .literal => |lit| {
                        if (!std.mem.eql(u8, lit, l_tok)) {
                            self.allocator.free(lit);
                            t_tok.* = .wildcard;
                        }
                    },
                    .wildcard => {},
                }
            }
            tmpl.count += 1;
            return tid;
        }

        const new_id: TemplateId = @intCast(self.templates.items.len);
        const owned_tokens = try self.allocator.alloc(Token, len);
        var init_count: usize = 0;
        errdefer {
            for (owned_tokens[0..init_count]) |tok| {
                if (tok == .literal) self.allocator.free(tok.literal);
            }
            self.allocator.free(owned_tokens);
        }

        for (tokens.items, 0..) |tok, i| {
            owned_tokens[i] = .{ .literal = try self.allocator.dupe(u8, tok) };
            init_count += 1;
        }

        try self.templates.append(self.allocator, .{
            .id = new_id,
            .tokens = owned_tokens,
            .count = 1,
        });
        try bucket_list.append(self.allocator, new_id);
        return new_id;
    }

    pub fn extractParams(
        self: *const DrainMiner,
        allocator: Allocator,
        template_id: TemplateId,
        line: []const u8,
        out_params: *std.ArrayList([]const u8),
    ) !void {
        out_params.clearRetainingCapacity();
        const tmpl = &self.templates.items[template_id];
        var it = std.mem.splitScalar(u8, line, ' ');
        for (tmpl.tokens) |tok| {
            const part = it.next() orelse "";
            if (tok == .wildcard) {
                try out_params.append(allocator, part);
            }
        }
    }
};

pub fn tokenize(allocator: Allocator, line: []const u8, out: *std.ArrayList([]const u8)) !void {
    out.clearRetainingCapacity();
    var it = std.mem.splitScalar(u8, line, ' ');
    while (it.next()) |part| {
        try out.append(allocator, part);
    }
}

fn hasDigit(s: []const u8) bool {
    for (s) |c| {
        if (c >= '0' and c <= '9') return true;
    }
    return false;
}

fn computeSimilarity(template_tokens: []const Token, line_tokens: []const []const u8) f32 {
    if (template_tokens.len == 0) return 1.0;
    var matches: usize = 0;
    for (template_tokens, line_tokens) |t_tok, l_tok| {
        switch (t_tok) {
            .literal => |lit| {
                if (std.mem.eql(u8, lit, l_tok)) matches += 1;
            },
            .wildcard => {
                matches += 1;
            },
        }
    }
    return @as(f32, @floatFromInt(matches)) / @as(f32, @floatFromInt(template_tokens.len));
}

test "DrainMiner extracts templates and reconstructs losslessly" {
    const alloc = std.testing.allocator;
    var miner: DrainMiner = .init(alloc, .{});
    defer miner.deinit();

    const lines = [_][]const u8{
        "GET /api/users/42 status=200 latency=12ms",
        "GET /api/users/99 status=200 latency=8ms",
        "GET /api/users/101 status=500 latency=240ms",
        "DB connection pool exhausted active=64 max=64",
        "DB connection pool exhausted active=64 max=64",
    };

    var tids: [lines.len]TemplateId = undefined;
    for (lines, 0..) |line, i| {
        tids[i] = try miner.addLine(line);
    }

    try std.testing.expectEqual(@as(usize, 2), miner.templates.items.len);
    try std.testing.expectEqual(tids[0], tids[1]);
    try std.testing.expectEqual(tids[0], tids[2]);
    try std.testing.expectEqual(tids[3], tids[4]);

    const t0_str = try miner.templates.items[tids[0]].formatAlloc(alloc);
    defer alloc.free(t0_str);
    try std.testing.expectEqualStrings("GET <*> <*> <*>", t0_str);

    var params: std.ArrayList([]const u8) = .empty;
    defer params.deinit(alloc);
    for (lines, 0..) |line, i| {
        try miner.extractParams(alloc, tids[i], line, &params);
        const rebuilt = try miner.templates.items[tids[i]].reconstructAlloc(alloc, params.items);
        defer alloc.free(rebuilt);
        try std.testing.expectEqualStrings(line, rebuilt);
    }
}
