//! SEAL 4.x serialization primitives: the 16-byte header, little-endian
//! writer/reader, and nested dynamic `u64` arrays.
//!
//! A nested object header's `size` counts the whole object including its own
//! header, exactly as in SEAL `Serialization::SEALHeader`.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");

pub const ComprMode = enum(u8) { none = 0 };

pub const Header = struct {
    magic: u16 = limits.seal_magic,
    header_size: u8 = limits.seal_header_size,
    version_major: u8 = 4,
    version_minor: u8 = 0,
    compr_mode: ComprMode = .none,
    reserved: u16 = 0,
    /// Whole serialized size, including this header.
    size: u64 = limits.seal_header_size,
};

pub const Writer = struct {
    buf: []u8,
    pos: usize = 0,

    pub fn init(buf: []u8) Writer {
        return .{ .buf = buf };
    }

    pub fn writeBytes(self: *Writer, bytes: []const u8) errors.Error!void {
        if (bytes.len > self.buf.len - self.pos) return error.InvalidArgument;
        @memcpy(self.buf[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }

    pub fn writeU8(self: *Writer, value: u8) errors.Error!void {
        if (self.pos + 1 > self.buf.len) return error.InvalidArgument;
        self.buf[self.pos] = value;
        self.pos += 1;
    }

    pub fn writeU16(self: *Writer, value: u16) errors.Error!void {
        var bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &bytes, value, .little);
        try self.writeBytes(&bytes);
    }

    pub fn writeU64(self: *Writer, value: u64) errors.Error!void {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, value, .little);
        try self.writeBytes(&bytes);
    }

    pub fn writeF64(self: *Writer, value: f64) errors.Error!void {
        try self.writeU64(@bitCast(value));
    }
};

pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(buf: []const u8) Reader {
        return .{ .buf = buf };
    }

    pub fn remaining(self: *const Reader) usize {
        return self.buf.len - self.pos;
    }

    pub fn readBytes(self: *Reader, out: []u8) errors.Error!void {
        if (out.len > self.remaining()) return error.InvalidArgument;
        @memcpy(out, self.buf[self.pos..][0..out.len]);
        self.pos += out.len;
    }

    pub fn readU8(self: *Reader) errors.Error!u8 {
        if (self.pos + 1 > self.buf.len) return error.InvalidArgument;
        const value = self.buf[self.pos];
        self.pos += 1;
        return value;
    }

    pub fn readU16(self: *Reader) errors.Error!u16 {
        if (self.remaining() < 2) return error.InvalidArgument;
        const value = std.mem.readInt(u16, self.buf[self.pos..][0..2], .little);
        self.pos += 2;
        return value;
    }

    pub fn readU64(self: *Reader) errors.Error!u64 {
        if (self.remaining() < 8) return error.InvalidArgument;
        const value = std.mem.readInt(u64, self.buf[self.pos..][0..8], .little);
        self.pos += 8;
        return value;
    }

    pub fn readF64(self: *Reader) errors.Error!f64 {
        return @bitCast(try self.readU64());
    }
};

pub fn writeHeader(writer: *Writer, header: Header) errors.Error!void {
    try writer.writeU16(header.magic);
    try writer.writeU8(header.header_size);
    try writer.writeU8(header.version_major);
    try writer.writeU8(header.version_minor);
    try writer.writeU8(@backingInt(header.compr_mode));
    try writer.writeU16(header.reserved);
    try writer.writeU64(header.size);
}

pub fn readHeader(reader: *Reader) errors.Error!Header {
    const header = Header{
        .magic = try reader.readU16(),
        .header_size = try reader.readU8(),
        .version_major = try reader.readU8(),
        .version_minor = try reader.readU8(),
        .compr_mode = std.enums.fromInt(ComprMode, try reader.readU8()) orelse
            return error.InvalidArgument,
        .reserved = try reader.readU16(),
        .size = try reader.readU64(),
    };
    if (header.magic != limits.seal_magic) return error.InvalidArgument;
    if (header.header_size != limits.seal_header_size) return error.InvalidArgument;
    if (header.compr_mode != .none) return error.Unsupported;
    // SEAL 4.x; nested headers use minor 0, NTT ciphertexts use minor 1.
    if (header.version_major != 4 or header.version_minor > 7) return error.Unsupported;
    if (header.size < limits.seal_header_size) return error.InvalidArgument;
    return header;
}

/// Nested `DynArray<u64>`: header + u64 count + count little-endian words.
pub fn writeDynArrayU64(writer: *Writer, data: []const u64) errors.Error!void {
    const payload = 8 + data.len * 8;
    try writeHeader(writer, .{ .size = limits.seal_header_size + payload });
    try writer.writeU64(data.len);
    for (data) |value| try writer.writeU64(value);
}

pub fn readDynArrayU64(
    reader: *Reader,
    allocator: std.mem.Allocator,
    bound: usize,
) errors.Error![]u64 {
    const header = try readHeader(reader);
    const count_u64 = try reader.readU64();
    if (count_u64 > bound or count_u64 > std.math.maxInt(usize)) return error.InvalidArgument;
    const count: usize = @intCast(count_u64);
    const payload = 8 + count * 8;
    if (header.size != limits.seal_header_size + payload) return error.InvalidArgument;

    const result = try allocator.alloc(u64, count);
    errdefer allocator.free(result);
    for (result) |*value| value.* = try reader.readU64();
    return result;
}

test "header roundtrip" {
    var buf: [16]u8 = undefined;
    var writer = Writer.init(&buf);
    try writeHeader(&writer, .{ .size = 16 + 8 });
    try std.testing.expectEqual(@as(usize, 16), writer.pos);

    var reader = Reader.init(&buf);
    const header = try readHeader(&reader);
    try std.testing.expectEqual(@as(u16, 0xA15E), header.magic);
    try std.testing.expectEqual(@as(u64, 24), header.size);
    try std.testing.expectEqual(@as(usize, 16), reader.pos);
}

test "dyn array u64 roundtrip" {
    const allocator = std.testing.allocator;
    var buf: [64]u8 = undefined;
    var writer = Writer.init(&buf);
    try writeDynArrayU64(&writer, &.{ 1, 0x123456789abcdef0, 3 });
    try std.testing.expectEqual(@as(usize, 16 + 8 + 24), writer.pos);

    var reader = Reader.init(buf[0..writer.pos]);
    const values = try readDynArrayU64(&reader, allocator, 3);
    defer allocator.free(values);
    try std.testing.expectEqualSlices(u64, &.{ 1, 0x123456789abcdef0, 3 }, values);
    try std.testing.expectEqual(@as(usize, 0), reader.remaining());
    try std.testing.expectError(error.InvalidArgument, readDynArrayU64(&reader, allocator, 3));
}

test "header rejects bad magic" {
    var buf: [16]u8 = undefined;
    var writer = Writer.init(&buf);
    try writeHeader(&writer, .{ .size = 16 });
    buf[0] = 0;
    var reader = Reader.init(&buf);
    try std.testing.expectError(error.InvalidArgument, readHeader(&reader));
}
