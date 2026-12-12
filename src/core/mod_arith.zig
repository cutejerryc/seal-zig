//! Small-modulus arithmetic. `Operand` mirrors SEAL
//! `MultiplyUIntModOperand`; `multiplyOperand` is the Barrett variant used by
//! the NTT/RNS layers.

const std = @import("std");
const uint = @import("uint.zig");

pub const Operand = struct {
    operand: u64,
    quotient: u64,
};

pub fn precomputeOperand(value: u64, modulus: u64) Operand {
    std.debug.assert(modulus > 1);
    std.debug.assert(value < modulus);
    const wide = (@as(u128, value) << 64) / @as(u128, modulus);
    return .{ .operand = value, .quotient = @intCast(wide) };
}

pub fn multiplyMod(a: u64, b: u64, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    return @intCast((@as(u128, a) * @as(u128, b)) % @as(u128, modulus));
}

pub fn multiplyOperand(x: u64, y: Operand, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    std.debug.assert(y.operand < modulus);
    const product_high = uint.mulWide(x, y.quotient) >> 64;
    const low = y.operand *% x -% @as(u64, @truncate(product_high)) *% modulus;
    return subIfGe(low, modulus);
}

/// SEAL `multiply_uint_mod_lazy`: same Barrett product without the final
/// conditional subtraction. For `x < modulus` the result is in `[0, 2*modulus)`;
/// callers rely on that range to keep sums below overflow.
pub fn multiplyOperandLazy(x: u64, y: Operand, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    std.debug.assert(y.operand < modulus);
    const product_high = uint.mulWide(x, y.quotient) >> 64;
    return y.operand *% x -% @as(u64, @truncate(product_high)) *% modulus;
}

pub fn addMod(a: u64, b: u64, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    std.debug.assert(a < modulus and b < modulus);
    const threshold = modulus - b;
    return if (a >= threshold) a - threshold else a + b;
}

pub fn subMod(a: u64, b: u64, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    std.debug.assert(a < modulus and b < modulus);
    return if (a >= b) a - b else modulus - (b - a);
}

pub fn negateMod(a: u64, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    std.debug.assert(a < modulus);
    return if (a == 0) 0 else modulus - a;
}

/// SEAL `barrett_reduce_64`: reduces a 64-bit input modulo a modulus of at
/// most 60 bits (`value < 2^64`, `modulus < 2^62`).
pub fn barrettReduce64(value: u64, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    return value % modulus;
}

/// SEAL `barrett_reduce_128`: reduces the 128-bit little-endian pair
/// `(low, high)` modulo a modulus of at most 60 bits.
pub fn barrettReduce128(low: u64, high: u64, modulus: u64) u64 {
    std.debug.assert(modulus > 1);
    return @intCast(((@as(u128, high) << 64) | low) % modulus);
}

pub fn tryInvert(a: u64, modulus: u64) ?u64 {
    std.debug.assert(modulus > 1);
    if (a == 0 or a >= modulus) return null;

    var old_r: i128 = @intCast(modulus);
    var r: i128 = @intCast(a);
    var old_s: i128 = 0;
    var s: i128 = 1;

    while (r != 0) {
        const quotient = @divTrunc(old_r, r);
        const next_r = old_r - quotient * r;
        old_r = r;
        r = next_r;
        const next_s = old_s - quotient * s;
        old_s = s;
        s = next_s;
    }
    if (old_r != 1) return null;

    var result = @mod(old_s, @as(i128, @intCast(modulus)));
    if (result < 0) result += @intCast(modulus);
    return @intCast(result);
}

fn subIfGe(value: u64, modulus: u64) u64 {
    return if (value >= modulus) value - modulus else value;
}

test "multiplyMod matches u128 reference (exhaustive for small primes)" {
    const primes = [_]u64{ 3, 5, 7, 17, 97 };
    for (primes) |q| {
        var a: u64 = 0;
        while (a < q) : (a += 1) {
            var b: u64 = 0;
            while (b < q) : (b += 1) {
                const expected: u64 = @intCast((@as(u128, a) * b) % q);
                try std.testing.expectEqual(expected, multiplyMod(a, b, q));
                const operand = precomputeOperand(b, q);
                try std.testing.expectEqual(expected, multiplyOperand(a, operand, q));
                const lazy = multiplyOperandLazy(a, operand, q);
                try std.testing.expect(lazy < 2 * q);
                try std.testing.expectEqual(expected, lazy % q);
            }
        }
    }
}

test "multiplyMod matches u128 reference (sampled for 65537)" {
    var x: u64 = 0x12345678;
    for (0..2048) |_| {
        x = x *% 6364136223846793005 +% 1;
        const a = x % 65537;
        x = x *% 6364136223846793005 +% 1;
        const b = x % 65537;
        const expected: u64 = @intCast((@as(u128, a) * b) % 65537);
        try std.testing.expectEqual(expected, multiplyMod(a, b, 65537));
        const operand = precomputeOperand(b, 65537);
        try std.testing.expectEqual(expected, multiplyOperand(a, operand, 65537));
        const lazy = multiplyOperandLazy(a, operand, 65537);
        try std.testing.expect(lazy < 2 * 65537);
        try std.testing.expectEqual(expected, lazy % 65537);
    }
}

test "add/sub/negate" {
    try std.testing.expectEqual(@as(u64, 1), addMod(3, 5, 7));
    try std.testing.expectEqual(@as(u64, 6), addMod(6, 0, 7));
    try std.testing.expectEqual(@as(u64, 5), subMod(2, 4, 7));
    try std.testing.expectEqual(@as(u64, 0), subMod(4, 4, 7));
    try std.testing.expectEqual(@as(u64, 5), negateMod(2, 7));
    try std.testing.expectEqual(@as(u64, 0), negateMod(0, 7));
}

test "mod inverse" {
    try std.testing.expectEqual(@as(?u64, 5), tryInvert(3, 7));
    try std.testing.expectEqual(@as(?u64, null), tryInvert(2, 4));
    try std.testing.expectEqual(@as(?u64, null), tryInvert(0, 7));
}

test "barrett reduce matches u128 reference" {
    const modulus: u64 = 1099511480321;
    var x: u64 = 0xdeadbeef12345678;
    for (0..512) |_| {
        x = x *% 6364136223846793005 +% 1442695040888963407;
        const low = x;
        const high = x >> 17;
        const expected: u128 = ((@as(u128, high) << 64) | low) % modulus;
        try std.testing.expectEqual(@as(u64, @intCast(expected)), barrettReduce128(low, high, modulus));
        try std.testing.expectEqual(x % modulus, barrettReduce64(x, modulus));
    }
    try std.testing.expectEqual(@as(u64, 0), barrettReduce128(0, 0, modulus));
    try std.testing.expectEqual(@as(u64, 1), barrettReduce128(1, 0, modulus));
}
