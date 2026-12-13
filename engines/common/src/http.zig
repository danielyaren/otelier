const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

pub fn getHeaderValue(req: *const std.http.Server.Request, name: []const u8) ?[]const u8 {
    var it = req.iterateHeaders();
    while (it.next()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

pub fn getQueryParam(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        if (std.mem.indexOfScalar(u8, pair, '=')) |eq| {
            if (std.mem.eql(u8, pair[0..eq], name)) return pair[eq + 1 ..];
        }
    }
    return null;
}

pub fn hexVal(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

pub fn percentDecodeAlloc(allocator: Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '+') {
            try out.append(allocator, ' ');
            i += 1;
        } else if (input[i] == '%' and i + 2 < input.len) {
            const hi = hexVal(input[i + 1]) orelse return error.InvalidPercentEncoding;
            const lo = hexVal(input[i + 2]) orelse return error.InvalidPercentEncoding;
            try out.append(allocator, (hi << 4) | lo);
            i += 3;
        } else {
            try out.append(allocator, input[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

pub fn decodeContentEncoding(
    allocator: Allocator,
    raw: []const u8,
    content_encoding: ?[]const u8,
) ![]u8 {
    const ce = std.mem.trim(u8, content_encoding orelse "", " \t");
    const is_gzip = std.ascii.eqlIgnoreCase(ce, "gzip") or
        std.ascii.eqlIgnoreCase(ce, "x-gzip") or
        (ce.len == 0 and raw.len >= 2 and raw[0] == 0x1f and raw[1] == 0x8b);
    if (is_gzip) {
        var fixed_r: std.Io.Reader = .fixed(raw);
        var decomp: std.compress.flate.Decompress = .init(&fixed_r, .gzip, &.{});
        return decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
    }
    if (std.ascii.eqlIgnoreCase(ce, "deflate")) {
        var fixed_r: std.Io.Reader = .fixed(raw);
        var decomp: std.compress.flate.Decompress = .init(&fixed_r, .zlib, &.{});
        return decomp.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
    }
    return allocator.dupe(u8, raw);
}

pub fn readRequestBodyDecoded(
    allocator: Allocator,
    req: *std.http.Server.Request,
    max_bytes: usize,
) ![]u8 {
    // Inspect headers before readerExpectContinue() consumes/overwrites the head buffer.
    var ce_buf: [32]u8 = undefined;
    var ce_len: usize = 0;
    if (getHeaderValue(req, "content-encoding")) |ce| {
        const trimmed = std.mem.trim(u8, ce, " \t");
        ce_len = @min(trimmed.len, ce_buf.len);
        @memcpy(ce_buf[0..ce_len], trimmed[0..ce_len]);
    }

    var read_buf: [8192]u8 = undefined;
    const body_reader = try req.readerExpectContinue(&read_buf);
    const raw = try body_reader.allocRemaining(allocator, .limited(max_bytes));
    const ce_slice = ce_buf[0..ce_len];
    const has_gzip_magic = raw.len >= 2 and raw[0] == 0x1f and raw[1] == 0x8b;
    if (ce_slice.len == 0 and !has_gzip_magic) return raw;
    defer allocator.free(raw);
    return decodeContentEncoding(allocator, raw, if (ce_slice.len > 0) ce_slice else null);
}

pub fn isProtoPayload(content_type: ?[]const u8, body: []const u8) bool {
    const raw_ct = content_type orelse "application/json";
    if (std.mem.indexOf(u8, raw_ct, "protobuf") != null) return true;
    const trimmed = std.mem.trimStart(u8, body, " \t\r\n");
    return trimmed.len > 0 and trimmed[0] != '{';
}

pub fn applySocketTimeouts(fd: std.posix.socket_t, timeout_sec: i64) void {
    if (builtin.os.tag == .macos or builtin.os.tag == .linux) {
        const tv: std.posix.timeval = .{ .sec = @intCast(timeout_sec), .usec = 0 };
        const bytes = std.mem.asBytes(&tv);
        std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, bytes) catch {};
        std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, bytes) catch {};
    }
}

test "percentDecodeAlloc and isProtoPayload" {
    const alloc = std.testing.allocator;
    const decoded = try percentDecodeAlloc(alloc, "%7Bapp%3D%22api%22%7D+%7C%3D+%22500%22");
    defer alloc.free(decoded);
    try std.testing.expectEqualStrings("{app=\"api\"} |= \"500\"", decoded);

    try std.testing.expect(!isProtoPayload("application/json", "\n\t  {\"resourceLogs\":[]}"));
    try std.testing.expect(isProtoPayload("application/x-protobuf", "{}"));
    try std.testing.expect(isProtoPayload(null, "\x0a\x02hi"));
}

test "decodeContentEncoding supports gzip, deflate, and plain payloads" {
    const alloc = std.testing.allocator;
    const payload = "{\"resourceLogs\":[{\"scopeLogs\":[]}]}";

    const plain = try decodeContentEncoding(alloc, payload, null);
    defer alloc.free(plain);
    try std.testing.expectEqualStrings(payload, plain);

    var win_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var gz_out: std.Io.Writer.Allocating = .init(alloc);
    defer gz_out.deinit();
    try gz_out.ensureUnusedCapacity(64);
    var gz_comp = try std.compress.flate.Compress.init(&gz_out.writer, &win_buf, .gzip, .fastest);
    try gz_comp.writer.writeAll(payload);
    try gz_comp.finish();
    const gz_bytes = gz_out.written();

    const dec_gz = try decodeContentEncoding(alloc, gz_bytes, "gzip");
    defer alloc.free(dec_gz);
    try std.testing.expectEqualStrings(payload, dec_gz);

    const dec_sniff = try decodeContentEncoding(alloc, gz_bytes, null);
    defer alloc.free(dec_sniff);
    try std.testing.expectEqualStrings(payload, dec_sniff);

    var zl_out: std.Io.Writer.Allocating = .init(alloc);
    defer zl_out.deinit();
    try zl_out.ensureUnusedCapacity(64);
    var zl_comp = try std.compress.flate.Compress.init(&zl_out.writer, &win_buf, .zlib, .fastest);
    try zl_comp.writer.writeAll(payload);
    try zl_comp.finish();

    const dec_zl = try decodeContentEncoding(alloc, zl_out.written(), "deflate");
    defer alloc.free(dec_zl);
    try std.testing.expectEqualStrings(payload, dec_zl);
}
