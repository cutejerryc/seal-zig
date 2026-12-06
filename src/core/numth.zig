//! Number theory used to build BFV parameters: deterministic 64-bit
//! primality, minimal primitive roots of unity, and SEAL's deterministic
//! `get_primes` scan.
//!
//! `getPrimes` is intentionally *not* random. SEAL walks downwards from
//! `(2^bit_size - 1) / factor * factor + 1` in steps of `factor`, so its output
//! order (descending) fixes `CoeffModulus::Create` and therefore `parms_id`.
//! Any change here breaks serialization interoperability.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const uint = @import("uint.zig");
const mod_arith = @import("mod_arith.zig");

/// Deterministic Miller-Rabin for all `u64`. The first twelve prime bases are
/// a proven sufficient set below 2^64.
const mr_bases = [_]u64{ 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 };

pub fn isPrime(value: u64) bool {
    if (value < 2) return false;
    if (value == 2 or value == 3) return true;
    if ((value & 1) == 0) return false;
    inline for ([_]u64{ 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 }) |small| {
        if (value == small) return true;
        if (value % small == 0) return false;
    }

    // value - 1 = 2^r * d with d odd.
    var d = value - 1;
    var r: u6 = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        r += 1;
    }

    for (mr_bases) |base| {
        if (base >= value) continue;
        var x = uint.powMod(base, d, value);
        if (x == 1 or x == value - 1) continue;

        var round: u6 = 1;
        var witnessed_composite = true;
        while (round < r) : (round += 1) {
            x = uint.powMod(x, 2, value);
            if (x == value - 1) {
                witnessed_composite = false;
                break;
            }
        }
        if (witnessed_composite) return false;
    }
    return true;
}

/// Returns the smallest primitive `degree`-th root of unity modulo the prime
/// `prime`, or null when `prime` is not prime, `degree` is not a power of two,
/// or `degree` does not divide `prime - 1`. Mirrors SEAL
/// `try_minimal_primitive_root`: find any primitive root, then take the
/// minimum over its odd powers. That minimum is independent of the starting
/// root, so this is deterministic.
///
/// The modulus must be prime: `a^((prime - 1) / degree)` is only guaranteed to
/// have order `degree` in the cyclic multiplicative group of a prime field.
/// SEAL's documented batching contract requires a prime plain modulus; this
/// implementation deterministically rejects composite moduli rather than
/// relying on SEAL's 100-attempt random search, which may fail to find a root.
/// Rejecting up front also avoids an unbounded candidate scan equivalent,
/// which would never terminate for composites with no element of the required
/// order.
pub fn tryMinimalPrimitiveRoot(degree: u64, prime: u64) ?u64 {
    if (degree < 2 or !std.math.isPowerOfTwo(degree)) return null;
    if (prime < 3 or (prime & 1) == 0) return null;
    if ((prime - 1) % degree != 0) return null;
    if (!isPrime(prime)) return null;

    const quotient = (prime - 1) / degree;

    // SEAL draws random candidates; scanning upwards gives the same final
    // minimum and removes the RNG dependency.
    var candidate: u64 = 2;
    while (candidate < prime) : (candidate += 1) {
        const root = uint.powMod(candidate, quotient, prime);
        if (!isPrimitiveRoot(root, degree, prime)) continue;

        var minimum = root;
        const generator_sq = uint.powMod(root, 2, prime);
        var current = root;
        var i: u64 = 0;
        while (i < degree) : (i += 2) {
            if (current < minimum) minimum = current;
            current = mod_arith.multiplyMod(current, generator_sq, prime);
        }
        return minimum;
    }
    return null;
}

fn isPrimitiveRoot(root: u64, degree: u64, prime: u64) bool {
    if (root == 0) return false;
    return uint.powMod(root, degree >> 1, prime) == prime - 1;
}

/// SEAL `util::get_primes`: deterministic descending scan for `count` primes
/// of exactly `bit_size` bits that are congruent to 1 modulo `factor`.
pub fn getPrimes(
    allocator: std.mem.Allocator,
    factor: u64,
    bit_size: u8,
    count: usize,
) errors.Error![]u64 {
    if (factor == 0 or count == 0) return error.InvalidArgument;
    if (bit_size < 2 or bit_size > limits.max_mod_bits) return error.InvalidArgument;

    const shifted = @as(u64, 1) << @intCast(bit_size);
    var value = (shifted - 1) / factor * factor + 1;
    const lower_bound = shifted >> 1;

    var primes = std.ArrayList(u64).empty;
    errdefer primes.deinit(allocator);

    var remaining = count;
    while (remaining > 0 and value > lower_bound) {
        if (isPrime(value)) {
            try primes.append(allocator, value);
            remaining -= 1;
        }
        if (value < factor) break;
        value -= factor;
    }

    if (remaining > 0) return error.InvalidArgument;
    return primes.toOwnedSlice(allocator);
}

test "primality basics" {
    try std.testing.expect(!isPrime(0));
    try std.testing.expect(!isPrime(1));
    try std.testing.expect(isPrime(2));
    try std.testing.expect(isPrime(65537));
    try std.testing.expect(!isPrime(65536));
    try std.testing.expect(!isPrime(561)); // Carmichael
    try std.testing.expect(isPrime(2305843009213693951)); // 2^61 - 1
    try std.testing.expect(!isPrime(2305843009213693951 * 3));
}

test "minimal primitive root" {
    const p: u64 = 65537;
    const g = tryMinimalPrimitiveRoot(2 * 8, p).?;
    try std.testing.expectEqual(@as(u64, 1), uint.powMod(g, 2 * 8, p));
    try std.testing.expect(g != 1);
    try std.testing.expect(uint.powMod(g, 8, p) != 1); // 阶必须正好是 2N
    try std.testing.expect(tryMinimalPrimitiveRoot(3, p) == null);
    try std.testing.expect(tryMinimalPrimitiveRoot(32, 17) == null); // 32 ∤ 16
    try std.testing.expectEqual(@as(?u64, 3), tryMinimalPrimitiveRoot(16, 17));
}

test "minimal primitive root rejects composite moduli" {
    // Divisor condition holds, but the prime-field construction does not apply.
    try std.testing.expectEqual(@as(?u64, null), tryMinimalPrimitiveRoot(4, 25));
    try std.testing.expectEqual(@as(?u64, null), tryMinimalPrimitiveRoot(4, 9));
    // 85 = 5 * 17: 4 | 84, and the old scan returned 13 here.
    try std.testing.expectEqual(@as(?u64, null), tryMinimalPrimitiveRoot(4, 85));

    // Regression: 524521 * 538457, composite with (t - 1) % 8192 == 0.
    // Before the primality check this candidate scan never terminated.
    try std.testing.expectEqual(@as(?u64, null), tryMinimalPrimitiveRoot(8192, 282432004097));

    // Prime-field positives still resolve to the SEAL-minimal root.
    try std.testing.expectEqual(@as(?u64, 2), tryMinimalPrimitiveRoot(4, 5));
    try std.testing.expectEqual(@as(?u64, 3), tryMinimalPrimitiveRoot(16, 17));
}

test "getPrimes is deterministic and matches SEAL order" {
    const allocator = std.testing.allocator;
    const ps = try getPrimes(allocator, 2 * 2048, 27, 2);
    defer allocator.free(ps);
    // getPrimes 自身按降序返回；CoeffModulus::Create 再从尾部取，所以最终顺序见 Task 11。
    try std.testing.expectEqualSlices(u64, &.{ 134176769, 134111233 }, ps);
}
