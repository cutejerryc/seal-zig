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
const security = @import("security.zig");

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

    /// SEAL `CoeffModulus::BFVDefault`: the fixed default coefficient moduli
    /// from `util/globals.cpp` for the requested security level. Caller owns
    /// the returned slice. `none` and unsupported degrees are rejected.
    pub fn bfvDefault(
        allocator: std.mem.Allocator,
        poly_modulus_degree: usize,
        sec_level: security.SecLevel,
    ) errors.Error![]Modulus {
        const table = bfvDefaultTable(poly_modulus_degree, sec_level) orelse
            return error.InvalidArgument;
        const result = try allocator.alloc(Modulus, table.len);
        errdefer allocator.free(result);
        for (table, 0..) |value, i| result[i] = try Modulus.init(value);
        return result;
    }
};

fn bfvDefaultTable(poly_modulus_degree: usize, sec_level: security.SecLevel) ?[]const u64 {
    return switch (sec_level) {
        .none => null,
        .tc128 => switch (poly_modulus_degree) {
            1024 => &[_]u64{0x7e00001},
            2048 => &[_]u64{0x3fffffff000001},
            4096 => &[_]u64{ 0xffffee001, 0xffffc4001, 0x1ffffe0001 },
            8192 => &[_]u64{ 0x7fffffd8001, 0x7fffffc8001, 0xfffffffc001, 0xffffff6c001, 0xfffffebc001 },
            16384 => &[_]u64{
                0xfffffffd8001,  0xfffffffa0001,  0xfffffff00001,  0x1fffffff68001, 0x1fffffff50001,
                0x1ffffffee8001, 0x1ffffffea0001, 0x1ffffffe88001, 0x1ffffffe48001,
            },
            32768 => &[_]u64{
                0x7fffffffe90001, 0x7fffffffbf0001, 0x7fffffffbd0001, 0x7fffffffba0001, 0x7fffffffaa0001,
                0x7fffffffa50001, 0x7fffffff9f0001, 0x7fffffff7e0001, 0x7fffffff770001, 0x7fffffff380001,
                0x7fffffff330001, 0x7fffffff2d0001, 0x7fffffff170001, 0x7fffffff150001, 0x7ffffffef00001,
                0xfffffffff70001,
            },
            else => null,
        },
        .tc192 => switch (poly_modulus_degree) {
            1024 => &[_]u64{0x7f001},
            2048 => &[_]u64{0x1ffffc0001},
            4096 => &[_]u64{ 0x1ffc001, 0x1fce001, 0x1fc0001 },
            8192 => &[_]u64{ 0x3ffffac001, 0x3ffff54001, 0x3ffff48001, 0x3ffff28001 },
            16384 => &[_]u64{
                0x3ffffffdf0001, 0x3ffffffd48001, 0x3ffffffd20001, 0x3ffffffd18001, 0x3ffffffcd0001,
                0x3ffffffc70001,
            },
            32768 => &[_]u64{
                0x3fffffffd60001, 0x3fffffffca0001, 0x3fffffff6d0001, 0x3fffffff5d0001, 0x3fffffff550001,
                0x7fffffffe90001, 0x7fffffffbf0001, 0x7fffffffbd0001, 0x7fffffffba0001, 0x7fffffffaa0001,
                0x7fffffffa50001,
            },
            else => null,
        },
        .tc256 => switch (poly_modulus_degree) {
            1024 => &[_]u64{0x3001},
            2048 => &[_]u64{0x1ffc0001},
            4096 => &[_]u64{0x3ffffffff040001},
            8192 => &[_]u64{ 0x7ffffec001, 0x7ffffb0001, 0xfffffdc001 },
            16384 => &[_]u64{
                0x7ffffffc8001, 0x7ffffff00001, 0x7fffffe70001, 0xfffffffd8001, 0xfffffffa0001,
            },
            32768 => &[_]u64{
                0xffffffff00001,  0x1fffffffe30001, 0x1fffffffd80001, 0x1fffffffd10001, 0x1fffffffc50001,
                0x1fffffffbf0001, 0x1fffffffb90001, 0x1fffffffb60001, 0x1fffffffa50001,
            },
            else => null,
        },
    };
}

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

test "CoeffModulus.bfvDefault matches SEAL 4.7.3 tables" {
    const allocator = std.testing.allocator;

    const tc128_2048 = try CoeffModulus.bfvDefault(allocator, 2048, .tc128);
    defer allocator.free(tc128_2048);
    try std.testing.expectEqual(@as(usize, 1), tc128_2048.len);
    try std.testing.expectEqual(@as(u64, 0x3fffffff000001), tc128_2048[0].value);

    const tc128_4096 = try CoeffModulus.bfvDefault(allocator, 4096, .tc128);
    defer allocator.free(tc128_4096);
    try std.testing.expectEqual(@as(usize, 3), tc128_4096.len);
    try std.testing.expectEqual(@as(u64, 0xffffee001), tc128_4096[0].value);
    try std.testing.expectEqual(@as(u64, 0xffffc4001), tc128_4096[1].value);
    try std.testing.expectEqual(@as(u64, 0x1ffffe0001), tc128_4096[2].value);
    for (tc128_4096) |m| {
        try std.testing.expect(m.isPrime());
        try std.testing.expectEqual(@as(u64, 0), (m.value - 1) % 8192);
    }

    const tc192_4096 = try CoeffModulus.bfvDefault(allocator, 4096, .tc192);
    defer allocator.free(tc192_4096);
    try std.testing.expectEqual(@as(usize, 3), tc192_4096.len);
    try std.testing.expectEqual(@as(u64, 0x1ffc001), tc192_4096[0].value);
    try std.testing.expectEqual(@as(u64, 0x1fce001), tc192_4096[1].value);
    try std.testing.expectEqual(@as(u64, 0x1fc0001), tc192_4096[2].value);

    const tc256_4096 = try CoeffModulus.bfvDefault(allocator, 4096, .tc256);
    defer allocator.free(tc256_4096);
    try std.testing.expectEqual(@as(usize, 1), tc256_4096.len);
    try std.testing.expectEqual(@as(u64, 0x3ffffffff040001), tc256_4096[0].value);
}

test "CoeffModulus.bfvDefault covers every SEAL degree with primes" {
    const allocator = std.testing.allocator;
    const degrees = [_]usize{ 1024, 2048, 4096, 8192, 16384, 32768 };
    const levels = [_]security.SecLevel{ .tc128, .tc192, .tc256 };

    for (levels) |level| {
        for (degrees) |degree| {
            const mods = try CoeffModulus.bfvDefault(allocator, degree, level);
            defer allocator.free(mods);
            try std.testing.expect(mods.len > 0);
            for (mods) |m| {
                try std.testing.expect(m.isPrime());
                try std.testing.expectEqual(@as(u64, 0), (m.value - 1) % (2 * degree));
            }
        }
    }
}

test "CoeffModulus.bfvDefault rejects none and unsupported degrees" {
    try std.testing.expectError(error.InvalidArgument, CoeffModulus.bfvDefault(std.testing.allocator, 4096, .none));
    try std.testing.expectError(error.InvalidArgument, CoeffModulus.bfvDefault(std.testing.allocator, 512, .tc128));
    try std.testing.expectError(error.InvalidArgument, CoeffModulus.bfvDefault(std.testing.allocator, 65536, .tc256));
    try std.testing.expectError(error.InvalidArgument, CoeffModulus.bfvDefault(std.testing.allocator, 1023, .tc192));
}

test "PlainModulus.batching(4096, 17) is 114689" {
    const allocator = std.testing.allocator;
    const m = try PlainModulus.batching(allocator, 4096, 17);
    try std.testing.expectEqual(@as(u64, 114689), m.value);
    try std.testing.expect(m.isPrime());
    try std.testing.expectEqual(@as(u64, 0), (m.value - 1) % 8192);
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
