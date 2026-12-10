//! Scalar helpers shared by the ported SEAL modules.
//!
//! Mirrors the checked-arithmetic subset of `seal/util/common.h` (Microsoft
//! SEAL 4.7.3) used by the P1 BFV slice. All functions are pure and
//! thread-safe; none allocate.

const std = @import("std");
const Error = @import("errors.zig").Error;

/// Returns `a + b`, or `error.InvalidArgument` on overflow.
///
/// Runtime integer arguments keep their own type. comptime-known arguments
/// (notably `std.math.maxInt`, which returns `comptime_int` in Zig 0.17) are
/// anchored to `u64` so that overflow is checked against a concrete width.
pub fn addSafe(a: anytype, b: @TypeOf(a)) Error!@TypeOf(a) {
    const T = @TypeOf(a);
    if (T == comptime_int) {
        const result = std.math.add(u64, a, b) catch return error.InvalidArgument;
        return result;
    }
    return std.math.add(T, a, b) catch return error.InvalidArgument;
}

/// Returns `a * b`, or `error.InvalidArgument` on overflow.
///
/// See `addSafe` for the `comptime_int` anchoring rule.
pub fn mulSafe(a: anytype, b: @TypeOf(a)) Error!@TypeOf(a) {
    const T = @TypeOf(a);
    if (T == comptime_int) {
        const result = std.math.mul(u64, a, b) catch return error.InvalidArgument;
        return result;
    }
    return std.math.mul(T, a, b) catch return error.InvalidArgument;
}

/// Returns whether `n` is a positive power of two. `0` is not.
pub fn isPowerOfTwo(n: anytype) bool {
    return n > 0 and (n & (n - 1)) == 0;
}

/// Returns `log2(n)` when `n` is a positive power of two, otherwise `null`.
pub fn getPowerOfTwo(n: usize) ?u6 {
    if (!isPowerOfTwo(n)) return null;
    return std.math.log2_int(usize, n);
}

/// Computes `(numerator + denominator / 2) / denominator` (round half up),
/// matching SEAL's `divide_and_round` behavior. `denominator` must be non-zero.
pub fn divideAndRound(numerator: u64, denominator: u64) u64 {
    std.debug.assert(denominator != 0);
    const half = denominator / 2;
    const sum = std.math.add(u64, numerator, half) catch {
        // The addition overflowed u64; the quotient still fits, so widen.
        const wide = @as(u128, numerator) + @as(u128, half);
        return @intCast(wide / @as(u128, denominator));
    };
    return sum / denominator;
}

/// Reverses the low `bits` bits of `value`, ignoring the remaining high bits.
/// Mirrors SEAL `util::reverse_bits`; `bits` is at most 63 here because the
/// Galois tables only need `log2(coeff_count) + 1 <= 16`.
pub fn reverseBits(value: u64, bits: u6) u64 {
    var result: u64 = 0;
    var input = value;
    var i: u6 = 0;
    while (i < bits) : (i += 1) {
        result = (result << 1) | (input & 1);
        input >>= 1;
    }
    return result;
}

/// Returns the non-adjacent form of `value` as signed powers of two, with the
/// zeros omitted: `naf(3) == [-1, 4]`, `naf(-3) == [1, -4]`, `naf(0) == []`.
/// Mirrors SEAL `util/numth.h`; the magnitude is computed in unsigned
/// arithmetic so `minInt(i32)` cannot overflow. Caller owns the slice.
pub fn naf(allocator: std.mem.Allocator, value: i32) Error![]i64 {
    var terms = std.ArrayList(i64).empty;
    errdefer terms.deinit(allocator);

    const sign = value < 0;
    var magnitude: u32 = if (value < 0)
        0 -% @as(u32, @bitCast(value))
    else
        @as(u32, @intCast(value));

    var i: u6 = 0;
    while (magnitude != 0) : (i += 1) {
        const digit: i32 = if ((magnitude & 1) != 0)
            2 - @as(i32, @intCast(magnitude & 0x3))
        else
            0;
        // `digit` is -1, 0 or 1; wrapping subtraction implements SEAL's
        // unsigned `magnitude - zi`.
        magnitude = (magnitude -% @as(u32, @bitCast(digit))) >> 1;
        if (digit != 0) {
            const signed: i64 = if (sign) -@as(i64, digit) else @as(i64, digit);
            try terms.append(allocator, signed * (@as(i64, 1) << i));
        }
    }
    return terms.toOwnedSlice(allocator);
}

test "addSafe rejects overflow" {
    try std.testing.expectError(error.InvalidArgument, addSafe(std.math.maxInt(usize), 1));
    try std.testing.expectEqual(@as(usize, 7), try addSafe(3, 4));
}

test "mulSafe rejects overflow" {
    try std.testing.expectError(error.InvalidArgument, mulSafe(std.math.maxInt(u64), 2));
    try std.testing.expectEqual(@as(u64, 12), try mulSafe(3, 4));
}

test "isPowerOfTwo" {
    try std.testing.expect(isPowerOfTwo(1));
    try std.testing.expect(isPowerOfTwo(4096));
    try std.testing.expect(!isPowerOfTwo(0));
    try std.testing.expect(!isPowerOfTwo(4097));
}

test "getPowerOfTwo" {
    try std.testing.expectEqual(@as(?u6, 12), getPowerOfTwo(4096));
    try std.testing.expectEqual(@as(?u6, null), getPowerOfTwo(4097));
}

test "divideAndRound rounds half up" {
    try std.testing.expectEqual(@as(u64, 2), divideAndRound(5, 3));
    try std.testing.expectEqual(@as(u64, 0), divideAndRound(1, 3));
    try std.testing.expectEqual(@as(u64, 1), divideAndRound(2, 3));
}

test "reverseBits reverses the low bits" {
    try std.testing.expectEqual(@as(u64, 1), reverseBits(1, 1));
    try std.testing.expectEqual(@as(u64, 8), reverseBits(1, 4));
    try std.testing.expectEqual(@as(u64, 0b1011), reverseBits(0b1101, 4));
    try std.testing.expectEqual(@as(u64, 0x8000), reverseBits(1, 16));
    try std.testing.expectEqual(@as(u64, 0), reverseBits(0, 12));
    try std.testing.expectEqual(@as(u64, 1), reverseBits(@as(u64, 1) << 62, 63));
    try std.testing.expectEqual(
        @as(u64, std.math.maxInt(u64) >> 1),
        reverseBits(std.math.maxInt(u64) >> 1, 63),
    );
}

test "naf returns signed non-adjacent form terms" {
    const allocator = std.testing.allocator;
    const cases = .{
        .{ @as(i32, 3), &[_]i64{ -1, 4 } },
        .{ @as(i32, -3), &[_]i64{ 1, -4 } },
        .{ @as(i32, 0), &[_]i64{} },
        .{ @as(i32, 1), &[_]i64{1} },
        .{ @as(i32, 2), &[_]i64{2} },
        .{ @as(i32, -4), &[_]i64{-4} },
        .{ @as(i32, 5), &[_]i64{ 1, 4 } },
        .{ @as(i32, 7), &[_]i64{ -1, 8 } },
        .{ @as(i32, -7), &[_]i64{ 1, -8 } },
        .{ @as(i32, std.math.minInt(i32)), &[_]i64{-(@as(i64, 1) << 31)} },
        .{ @as(i32, std.math.maxInt(i32)), &[_]i64{ -1, @as(i64, 1) << 31 } },
    };

    inline for (cases) |case| {
        const terms = try naf(allocator, case[0]);
        defer allocator.free(terms);
        try std.testing.expectEqualSlices(i64, case[1], terms);

        var recovered: i64 = 0;
        for (terms) |term| recovered += term;
        try std.testing.expectEqual(@as(i64, case[0]), recovered);
    }
}
