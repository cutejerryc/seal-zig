//! SEAL `Modulus`, deterministic `CoeffModulus::Create`, and
//! `PlainModulus::Batching`.
//!
//! `Modulus` follows SEAL's internal limit: values may be up to 61 bits. The
//! stricter 60-bit user limit is enforced by `EncryptionParameters` setters.
//! Value 0 is SEAL's "zero settings" modulus (an unset parameter); value 1 and
//! values wider than 61 bits are rejected.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const serialization = @import("serialization.zig");
const numth = @import("core/numth.zig");
const uint = @import("core/uint.zig");

pub const Modulus = struct {
    value: u64,
    bit_count: u8,

    pub fn init(value: u64) errors.Error!Modulus {
        if (value == 1 or value >> @intCast(limits.max_mod_bits) != 0) {
            return error.InvalidArgument;
        }
        return .{
            .value = value,
            .bit_count = if (value == 0) 0 else uint.bitLength(value),
        };
    }

    pub fn zero() Modulus {
        return .{ .value = 0, .bit_count = 0 };
    }

    pub fn isZero(self: Modulus) bool {
        return self.value == 0;
    }

    pub fn isPrime(self: Modulus) bool {
        return numth.isPrime(self.value);
    }

    pub fn saveSize(self: Modulus) usize {
        _ = self;
        return limits.seal_header_size + 8;
    }

    pub fn save(self: Modulus, writer: *serialization.Writer) errors.Error!void {
        try serialization.writeHeader(writer, .{ .size = self.saveSize() });
        try writer.writeU64(self.value);
    }

    pub fn load(reader: *serialization.Reader) errors.Error!Modulus {
        const header = try serialization.readHeader(reader);
        if (header.size != limits.seal_header_size + 8) return error.InvalidArgument;
        return init(try reader.readU64());
    }
};

pub const CoeffModulus = struct {
    /// SEAL `CoeffModulus::Create`: primes are generated per distinct bit size,
    /// then consumed from the back of each descending `get_primes` list.
    pub fn create(
        allocator: std.mem.Allocator,
        poly_modulus_degree: usize,
        bit_sizes: []const u8,
    ) errors.Error![]Modulus {
        if (poly_modulus_degree < limits.min_poly_modulus_degree or
            poly_modulus_degree > limits.max_poly_modulus_degree or
            !std.math.isPowerOfTwo(poly_modulus_degree))
        {
            return error.InvalidArgument;
        }
        if (bit_sizes.len > limits.max_coeff_mod_count) return error.InvalidArgument;
        for (bit_sizes) |bits| {
            if (bits < 2 or bits > limits.max_user_mod_bits) return error.InvalidArgument;
        }

        var counts: [64]usize = undefined;
        @memset(&counts, 0);
        for (bit_sizes) |bits| counts[bits] += 1;

        var tables: [64]?[]u64 = undefined;
        for (&tables) |*table| table.* = null;
        errdefer for (&tables) |table| {
            if (table) |values| allocator.free(values);
        };
        for (0..64) |bits| {
            if (counts[bits] == 0) continue;
            tables[bits] = try numth.getPrimes(allocator, 2 * poly_modulus_degree, @intCast(bits), counts[bits]);
        }

        var used: [64]usize = undefined;
        for (0..64) |bits| {
            used[bits] = if (tables[bits]) |values| values.len else 0;
        }

        const result = try allocator.alloc(Modulus, bit_sizes.len);
        errdefer allocator.free(result);
        for (bit_sizes, 0..) |bits, i| {
            const table = tables[bits].?;
            used[bits] -= 1;
            result[i] = try Modulus.init(table[used[bits]]);
        }
        for (&tables) |table| {
            if (table) |values| allocator.free(values);
        }
        return result;
    }
};

pub const PlainModulus = struct {
    pub fn batching(
        allocator: std.mem.Allocator,
        poly_modulus_degree: usize,
        bit_size: u8,
    ) errors.Error!Modulus {
        const moduli = try CoeffModulus.create(allocator, poly_modulus_degree, &.{bit_size});
        defer allocator.free(moduli);
        return moduli[0];
    }
};

test "Modulus accepts 0 and internal 61-bit values, rejects 1 and >61 bits" {
    const zero = try Modulus.init(0);
    try std.testing.expect(zero.isZero());
    try std.testing.expectEqual(@as(u8, 0), zero.bit_count);

    try std.testing.expectError(error.InvalidArgument, Modulus.init(1));
    try std.testing.expectError(error.InvalidArgument, Modulus.init(@as(u64, 1) << 62));

    const internal = try Modulus.init(@as(u64, 1) << 60);
    try std.testing.expectEqual(@as(u8, 61), internal.bit_count);
    const m = try Modulus.init(65537);
    try std.testing.expectEqual(@as(u8, 17), m.bit_count);
    try std.testing.expect(m.isPrime());
}

test "CoeffModulus.create matches SEAL order" {
    const allocator = std.testing.allocator;
    const mods = try CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try std.testing.expectEqual(@as(usize, 2), mods.len);
    try std.testing.expectEqual(@as(u64, 134111233), mods[0].value);
    try std.testing.expectEqual(@as(u64, 134176769), mods[1].value);
}

test "PlainModulus.batching" {
    const allocator = std.testing.allocator;
    const m = try PlainModulus.batching(allocator, 2048, 17);
    try std.testing.expect(m.isPrime());
    try std.testing.expectEqual(@as(u64, 0), (m.value - 1) % 4096);
}

test "Modulus save/load is a nested 24-byte object" {
    var buf: [24]u8 = undefined;
    var writer = serialization.Writer.init(&buf);
    const m = try Modulus.init(65537);
    try m.save(&writer);
    try std.testing.expectEqual(@as(usize, 24), writer.pos);
    try std.testing.expectEqual(@as(u16, 0xA15E), std.mem.readInt(u16, buf[0..2], .little));
    try std.testing.expectEqual(@as(u64, 24), std.mem.readInt(u64, buf[8..16], .little));

    var reader = serialization.Reader.init(&buf);
    const loaded = try Modulus.load(&reader);
    try std.testing.expectEqual(m.value, loaded.value);
    try std.testing.expectEqual(m.bit_count, loaded.bit_count);
    try std.testing.expectEqual(@as(usize, 0), reader.remaining());
}
