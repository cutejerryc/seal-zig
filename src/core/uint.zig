//! Little-endian `u64` limb arithmetic used by the RNS layer. This mirrors the
//! checked subset of SEAL `util/uintarith.h` / `uintcore.h` needed by P1.

const std = @import("std");

pub fn mulWide(a: u64, b: u64) u128 {
    return @as(u128, a) * @as(u128, b);
}

pub fn addCarry(a: u64, b: u64, carry: *u1) u64 {
    const first = @addWithOverflow(a, b);
    const second = @addWithOverflow(first[0], @as(u64, carry.*));
    carry.* = @intFromBool(first[1] != 0 or second[1] != 0);
    return second[0];
}

pub fn subBorrow(a: u64, b: u64, borrow: *u1) u64 {
    const first = @subWithOverflow(a, b);
    const second = @subWithOverflow(first[0], @as(u64, borrow.*));
    borrow.* = @intFromBool(first[1] != 0 or second[1] != 0);
    return second[0];
}

/// Number of significant bits in `x`; 0 for 0, 64 for maxInt(u64).
pub fn bitLength(x: u64) u7 {
    if (x == 0) return 0;
    return @intCast(64 - @clz(x));
}

pub fn powMod(base: u64, exp: u64, modulus: u64) u64 {
    std.debug.assert(modulus != 0);
    if (modulus == 1) return 0;
    var result: u64 = 1 % modulus;
    var b = base % modulus;
    var e = exp;
    while (e != 0) : (e >>= 1) {
        if ((e & 1) != 0) {
            result = @intCast((@as(u128, result) * @as(u128, b)) % modulus);
        }
        b = @intCast((@as(u128, b) * @as(u128, b)) % modulus);
    }
    return result;
}

/// `out = a + b`, little-endian limbs. Returns the final carry.
/// `out.len` must be at least `max(a.len, b.len)`; extra limbs are zeroed.
pub fn addLimbs(out: []u64, a: []const u64, b: []const u64) u1 {
    std.debug.assert(out.len >= a.len and out.len >= b.len);
    var carry: u1 = 0;
    const common_len = @max(a.len, b.len);
    for (0..common_len) |i| {
        const av = if (i < a.len) a[i] else 0;
        const bv = if (i < b.len) b[i] else 0;
        out[i] = addCarry(av, bv, &carry);
    }
    for (common_len..out.len) |i| {
        out[i] = addCarry(0, 0, &carry);
    }
    return carry;
}

/// `out = a - b`, little-endian limbs. Returns the final borrow.
/// `out.len` must be at least `max(a.len, b.len)`; extra limbs are zeroed.
pub fn subLimbs(out: []u64, a: []const u64, b: []const u64) u1 {
    std.debug.assert(out.len >= a.len and out.len >= b.len);
    var borrow: u1 = 0;
    const common_len = @max(a.len, b.len);
    for (0..common_len) |i| {
        const av = if (i < a.len) a[i] else 0;
        const bv = if (i < b.len) b[i] else 0;
        out[i] = subBorrow(av, bv, &borrow);
    }
    for (common_len..out.len) |i| {
        out[i] = subBorrow(0, 0, &borrow);
    }
    return borrow;
}

/// Schoolbook multiplication. `out.len` must be at least `a.len + b.len`;
/// output is zeroed first.
pub fn mulLimbs(out: []u64, a: []const u64, b: []const u64) void {
    const needed = a.len + b.len;
    std.debug.assert(out.len >= needed);
    @memset(out, 0);
    if (a.len == 0 or b.len == 0) return;

    for (a, 0..) |av, i| {
        var carry: u128 = 0;
        for (b, 0..) |bv, j| {
            const index = i + j;
            const acc = @as(u128, av) * @as(u128, bv) + @as(u128, out[index]) + carry;
            out[index] = @truncate(acc);
            carry = acc >> 64;
        }
        var index = i + b.len;
        while (carry != 0) : (index += 1) {
            std.debug.assert(index < out.len);
            const acc = @as(u128, out[index]) + carry;
            out[index] = @truncate(acc);
            carry = acc >> 64;
        }
    }
}

/// `q = a / b`, `r = a % b`, with little-endian limbs.
///
/// Uses binary long division: correctness first, performance later. `q` must be
/// large enough for the quotient; `r` must have the same length as `b`.
pub fn divModLimbs(q: []u64, r: []u64, a: []const u64, b: []const u64) !void {
    if (b.len == 0 or allZero(b)) return error.InvalidArgument;
    if (r.len < b.len) return error.InvalidArgument;

    @memset(q, 0);
    @memset(r, 0);

    const bits = significantBits(a);
    var bit = bits;
    while (bit != 0) {
        bit -= 1;
        const overflow = shl1(r);
        const limb_index = bit / 64;
        const bit_index: u6 = @intCast(bit % 64);
        if (limb_index < a.len and ((a[limb_index] >> bit_index) & 1) != 0) {
            r[0] |= 1;
        }
        if (overflow != 0 or cmpLimbs(r, b) >= 0) {
            _ = subLimbs(r, r, b);
            const q_index = bit / 64;
            if (q_index < q.len) q[q_index] |= @as(u64, 1) << bit_index;
        }
    }
}

fn allZero(a: []const u64) bool {
    for (a) |v| if (v != 0) return false;
    return true;
}

fn significantBits(a: []const u64) usize {
    var i = a.len;
    while (i > 0) {
        i -= 1;
        if (a[i] != 0) return i * 64 + bitLength(a[i]);
    }
    return 0;
}

pub fn cmpLimbs(a: []const u64, b: []const u64) i2 {
    const n = @max(a.len, b.len);
    var i = n;
    while (i > 0) {
        i -= 1;
        const av = if (i < a.len) a[i] else 0;
        const bv = if (i < b.len) b[i] else 0;
        if (av < bv) return -1;
        if (av > bv) return 1;
    }
    return 0;
}

/// Shifts a little-endian limb slice left by one bit. Returns the shifted-out
/// top bit.
fn shl1(a: []u64) u1 {
    var carry: u1 = 0;
    for (a) |*limb| {
        const next: u1 = @intCast(limb.* >> 63);
        limb.* = (limb.* << 1) | @as(u64, carry);
        carry = next;
    }
    return carry;
}

test "wide multiply" {
    try std.testing.expectEqual(@as(u128, 0x1fffffffffffffffe), mulWide(std.math.maxInt(u64), 2));
}

test "carry and borrow" {
    var c: u1 = 0;
    try std.testing.expectEqual(@as(u64, 0), addCarry(std.math.maxInt(u64), 1, &c));
    try std.testing.expectEqual(@as(u1, 1), c);

    var b: u1 = 0;
    try std.testing.expectEqual(std.math.maxInt(u64), subBorrow(0, 1, &b));
    try std.testing.expectEqual(@as(u1, 1), b);
}

test "bitLength" {
    try std.testing.expectEqual(@as(u7, 0), bitLength(0));
    try std.testing.expectEqual(@as(u7, 1), bitLength(1));
    try std.testing.expectEqual(@as(u7, 17), bitLength(65537));
    try std.testing.expectEqual(@as(u7, 64), bitLength(std.math.maxInt(u64)));
}

test "powMod" {
    try std.testing.expectEqual(@as(u64, 24), powMod(2, 10, 1000));
    try std.testing.expectEqual(@as(u64, 1), powMod(3, 0, 7));
    try std.testing.expectEqual(@as(u64, 0), powMod(0, 2, 7));
}

test "limb add carry propagates" {
    var out: [2]u64 = undefined;
    const carry = addLimbs(&out, &.{ std.math.maxInt(u64), std.math.maxInt(u64) }, &.{ 1, 0 });
    try std.testing.expectEqual(@as(u1, 1), carry);
    try std.testing.expectEqualSlices(u64, &.{ 0, 0 }, &out);
}

test "limb subtract borrows" {
    var out: [2]u64 = undefined;
    const borrow = subLimbs(&out, &.{ 0, 0 }, &.{ 1, 0 });
    try std.testing.expectEqual(@as(u1, 1), borrow);
    try std.testing.expectEqualSlices(u64, &.{ std.math.maxInt(u64), std.math.maxInt(u64) }, &out);
}

test "limb multiply" {
    var out: [4]u64 = undefined;
    mulLimbs(&out, &.{ std.math.maxInt(u64), 1 }, &.{ 2, 0 });
    try std.testing.expectEqualSlices(u64, &.{
        std.math.maxInt(u64) - 1,
        3,
        0,
        0,
    }, &out);
}

test "limb divide 2^64 by 3" {
    var q: [2]u64 = undefined;
    var r: [2]u64 = undefined;
    try divModLimbs(&q, &r, &.{ 0, 1 }, &.{ 3, 0 });
    // q = floor(2^64 / 3) = 0x5555555555555555, r = 1
    try std.testing.expectEqualSlices(u64, &.{ 0x5555555555555555, 0 }, &q);
    try std.testing.expectEqualSlices(u64, &.{ 1, 0 }, &r);
}

test "limb divide with multi-limb divisor" {
    // (2^128 + 5) / (2^64 + 1) = 2^64 - 1, remainder 6.
    var q: [2]u64 = undefined;
    var r: [2]u64 = undefined;
    try divModLimbs(&q, &r, &.{ 5, 0, 1 }, &.{ 1, 1 });
    try std.testing.expectEqualSlices(u64, &.{ std.math.maxInt(u64), 0 }, &q);
    try std.testing.expectEqualSlices(u64, &.{ 6, 0 }, &r);
}
