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
