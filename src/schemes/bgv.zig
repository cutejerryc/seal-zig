//! BGV scheme helpers. Task 5 only needs the signed plaintext lift and the
//! fresh-ciphertext plaintext addition used by `Encryptor`; later tasks add
//! the evaluator operations.
//!
//! In BGV the plaintext is embedded directly into `R_q`: a coefficient `p` is
//! lifted to `p` when it is in the lower half of `R_t`, and to `p - t`
//! otherwise. This matches SEAL's `plain_upper_half_threshold` rule and keeps
//! the decoded value centered.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const context = @import("../context.zig");
const ciphertext = @import("../ciphertext.zig");
const plaintext = @import("../plaintext.zig");
const ntt = @import("../core/ntt.zig");
const mod_arith = @import("../core/mod_arith.zig");

/// Lifts a coefficient-form plaintext to an RNS polynomial in `R_q`, one row
/// per coefficient modulus. The result is `N * cms` words in modulus-major
/// order and is not NTT-transformed.
pub fn liftPlaintext(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
) errors.Error![]u64 {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    if (degree == 0 or cms == 0 or t < 2) return error.InvalidArgument;
    if (plain.isNttForm() or plain.coeff_count > degree) return error.InvalidArgument;

    const threshold = level.plain_upper_half_threshold;
    const out = try allocator.alloc(u64, cms * degree);
    errdefer allocator.free(out);
    @memset(out, 0);

    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const t_mod_q = t % q;
        const block = out[i * degree ..][0..degree];
        for (0..plain.coeff_count) |c| {
            const p = plain.data[c] % t;
            block[c] = if (p < threshold)
                p % q
            else
                @intCast((@as(u128, p) + @as(u128, q) - @as(u128, t_mod_q)) % q);
        }
    }
    return out;
}

/// Adds the NTT of the lifted plaintext into the c_0 component of an NTT-form
/// ciphertext. The correction factor is untouched: a fresh ciphertext has
/// `cf = 1`.
pub fn encryptPlaintextAdd(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
    ct: *ciphertext.Ciphertext,
) errors.Error!void {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (!ct.is_ntt_form or ct.size < 2 or
        ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms)
    {
        return error.InvalidArgument;
    }

    const lifted = try liftPlaintext(allocator, level, plain);
    defer allocator.free(lifted);

    for (0..cms) |i| {
        ntt.forward(&level.ntt_tables[i], lifted[i * degree ..][0..degree]);
    }
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const c0 = ct.poly(0);
        const block = lifted[i * degree ..][0..degree];
        for (0..degree) |c| {
            const index = i * degree + c;
            c0[index] = mod_arith.addMod(c0[index], block[c], q);
        }
    }
}

/// Alias matching the encryption dispatch interface.
pub const addPlaintext = encryptPlaintextAdd;

/// Correction factors `(f, e1, e2)` with `e1 * cf1 == e2 * cf2 == f (mod t)`
/// and minimal `|bal(e1)| + |bal(e2)|`. Exact port of SEAL
/// `balance_correction_factors`.
pub const BalancedFactors = struct { f: u64, e1: u64, e2: u64 };

fn gcd(a_in: u64, b_in: u64) u64 {
    var a = a_in;
    var b = b_in;
    while (b != 0) {
        const next = a % b;
        a = b;
        b = next;
    }
    return a;
}

fn balancedRepresentative(value: u64, t: u64) i128 {
    const half_t = t / 2;
    return if (value > half_t)
        @as(i128, @intCast(value)) - @as(i128, @intCast(t))
    else
        @as(i128, @intCast(value));
}

fn sumAbs(x: u64, y: u64, t: u64) u64 {
    const sum: u128 = @abs(balancedRepresentative(x, t)) + @abs(balancedRepresentative(y, t));
    return @intCast(sum);
}

pub fn balanceCorrectionFactors(cf1: u64, cf2: u64, t: u64) errors.Error!BalancedFactors {
    if (t < 2 or cf1 == 0 or cf1 >= t or cf2 == 0 or cf2 >= t) {
        return error.InvalidArgument;
    }
    const inverse = mod_arith.tryInvert(cf1, t) orelse return error.InvalidArgument;
    const ratio = mod_arith.multiplyMod(cf2, inverse, t);

    var e1: u64 = ratio;
    var e2: u64 = 1;
    var sum = sumAbs(e1, e2, t);

    const t_i: i128 = @intCast(t);
    var prev_a: i128 = t_i;
    var prev_b: i128 = 0;
    var a: i128 = @intCast(ratio);
    var b: i128 = 1;

    while (a != 0) {
        const quotient = @divTrunc(prev_a, a);
        const remainder = @rem(prev_a, a);
        prev_a = a;
        a = remainder;

        const next_b = prev_b - b * quotient;
        prev_b = b;
        b = next_b;

        const a_mod: u64 = @intCast(@mod(a, t_i));
        const b_mod: u64 = @intCast(@mod(b, t_i));
        if (a_mod != 0 and gcd(a_mod, t) == 1) {
            const new_sum = sumAbs(a_mod, b_mod, t);
            if (new_sum < sum) {
                sum = new_sum;
                e1 = a_mod;
                e2 = b_mod;
            }
        }
    }

    return .{ .f = mod_arith.multiplyMod(e1, cf1, t), .e1 = e1, .e2 = e2 };
}

/// Multiplies each coefficient of `poly` by `e mod t` using its balanced
/// representative in `(-t/2, t/2]`, reducing modulo each `q_i`. Matches SEAL
/// `multiply_poly_scalar_balanced`. The caller owns the returned buffer.
pub fn multiplyPolyScalarBalanced(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    poly: []const u64,
    e: u64,
) errors.Error![]u64 {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    if (degree == 0 or cms == 0 or t < 2 or e >= t) return error.InvalidArgument;
    if (poly.len != degree * cms) return error.InvalidArgument;

    const use_negation = e > t / 2;
    const scalar = if (use_negation) t - e else e;

    const result = try allocator.alloc(u64, poly.len);
    errdefer allocator.free(result);
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const scalar_mod_q = scalar % q;
        const src = poly[i * degree ..][0..degree];
        const dst = result[i * degree ..][0..degree];
        for (src, dst) |value, *out| {
            var product = mod_arith.multiplyMod(value % q, scalar_mod_q, q);
            if (use_negation) product = mod_arith.negateMod(product, q);
            out.* = product;
        }
    }
    return result;
}

fn validate(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .bgv) return error.InvalidArgument;
    if (ct.size < limits.min_ciphertext_size or ct.size > limits.max_ciphertext_size) {
        return error.InvalidArgument;
    }
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms) {
        return error.InvalidArgument;
    }
    if (ct.data.len != ct.size * degree * cms) return error.InvalidArgument;
    return level;
}

fn validatePair(
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    const level = try validate(ctx, a);
    _ = try validate(ctx, b);
    if (!std.mem.eql(u64, &a.parms_id, &b.parms_id)) return error.InvalidArgument;
    if (!a.is_ntt_form or !b.is_ntt_form) return error.InvalidArgument;
    if (a.scale != 1.0 or b.scale != 1.0) return error.InvalidArgument;
    const t = level.params.plain_modulus.value;
    if (a.correction_factor == 0 or a.correction_factor >= t) return error.InvalidArgument;
    if (b.correction_factor == 0 or b.correction_factor >= t) return error.InvalidArgument;
    return level;
}

fn addSub(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
    subtract: bool,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePair(ctx, a, b);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    const dest_size = @max(a.size, b.size);

    var factors: ?BalancedFactors = null;
    if (a.correction_factor != b.correction_factor) {
        factors = try balanceCorrectionFactors(a.correction_factor, b.correction_factor, t);
    }

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, a.parms_id, dest_size);
    result.is_ntt_form = true;
    result.scale = 1.0;
    result.correction_factor = if (factors) |f| f.f else a.correction_factor;

    for (0..dest_size) |k| {
        var a_scaled: ?[]u64 = null;
        defer {
            if (a_scaled) |scaled| allocator.free(scaled);
        }
        var b_scaled: ?[]u64 = null;
        defer {
            if (b_scaled) |scaled| allocator.free(scaled);
        }

        const a_poly: ?[]const u64 = if (k < a.size) blk: {
            if (factors) |f| {
                a_scaled = try multiplyPolyScalarBalanced(allocator, level, a.polyConst(k), f.e1);
                break :blk a_scaled.?;
            }
            break :blk a.polyConst(k);
        } else null;
        const b_poly: ?[]const u64 = if (k < b.size) blk: {
            if (factors) |f| {
                b_scaled = try multiplyPolyScalarBalanced(allocator, level, b.polyConst(k), f.e2);
                break :blk b_scaled.?;
            }
            break :blk b.polyConst(k);
        } else null;

        const dst = result.poly(k);
        if (a_poly) |ap| {
            if (b_poly) |bp| {
                for (0..cms) |i| {
                    const q = level.params.coeff_modulus[i].value;
                    for (0..degree) |c| {
                        const index = i * degree + c;
                        dst[index] = if (subtract)
                            mod_arith.subMod(ap[index], bp[index], q)
                        else
                            mod_arith.addMod(ap[index], bp[index], q);
                    }
                }
            } else {
                @memcpy(dst, ap);
            }
        } else if (b_poly) |bp| {
            if (subtract) {
                for (0..cms) |i| {
                    const q = level.params.coeff_modulus[i].value;
                    for (0..degree) |c| {
                        const index = i * degree + c;
                        dst[index] = mod_arith.negateMod(bp[index], q);
                    }
                }
            } else {
                @memcpy(dst, bp);
            }
        }
    }
    return result;
}

pub fn add(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    return addSub(allocator, ctx, a, b, false);
}

pub fn sub(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    return addSub(allocator, ctx, a, b, true);
}

pub fn negate(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, a);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try a.clone(allocator);
    errdefer result.deinit();
    for (0..a.size) |k| {
        const src = a.polyConst(k);
        const dst = result.poly(k);
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            for (0..degree) |c| {
                const index = i * degree + c;
                dst[index] = mod_arith.negateMod(src[index], q);
            }
        }
    }
    return result;
}

pub fn addMany(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    cts: []const *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    if (cts.len == 0) return error.InvalidArgument;
    var result = try cts[0].clone(allocator);
    errdefer result.deinit();
    for (cts[1..]) |ct| {
        const next = try add(allocator, ctx, &result, ct);
        result.deinit();
        result = next;
    }
    return result;
}

test "liftPlaintext applies the BGV signed lift" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(1024);
    const m = try @import("../modulus.zig").Modulus.init(40961);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(12289);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    const level = ctx.firstContextData();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(5);
    plain.data[0] = 0;
    plain.data[1] = 1;
    plain.data[2] = 6144;
    plain.data[3] = 6145;
    plain.data[4] = 12288;

    const lifted = try liftPlaintext(allocator, level, &plain);
    defer allocator.free(lifted);
    try std.testing.expectEqual(@as(usize, 1024), lifted.len);
    try std.testing.expectEqual(@as(u64, 0), lifted[0]);
    try std.testing.expectEqual(@as(u64, 1), lifted[1]);
    try std.testing.expectEqual(@as(u64, 6144), lifted[2]);
    try std.testing.expectEqual(@as(u64, 34817), lifted[3]);
    try std.testing.expectEqual(@as(u64, 40960), lifted[4]);
    for (lifted[5..]) |value| try std.testing.expectEqual(@as(u64, 0), value);
}

const BgvTestFixture = struct {
    parms: @import("../params.zig").EncryptionParameters,
    ctx: context.SealContext,

    fn deinit(self: *BgvTestFixture) void {
        self.ctx.deinit();
        self.parms.deinit();
    }
};

fn bgvTestFixture(
    allocator: std.mem.Allocator,
    degree: usize,
    coeff_bits: []const u8,
    plain_modulus: u64,
) !BgvTestFixture {
    const modulus = @import("../modulus.zig");
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bgv);
    errdefer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    const mods = try modulus.CoeffModulus.create(allocator, degree, coeff_bits);
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(plain_modulus);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    errdefer ctx.deinit();
    return .{ .parms = parms, .ctx = ctx };
}

fn savedCiphertextBytes(
    allocator: std.mem.Allocator,
    ct: *const ciphertext.Ciphertext,
) ![]u8 {
    const buffer = try allocator.alloc(u8, ct.saveSize());
    errdefer allocator.free(buffer);
    var writer = @import("../serialization.zig").Writer.init(buffer);
    try ct.save(&writer);
    return buffer;
}

fn balancedAbsForTest(value: u64, t: u64) u64 {
    return if (value > t / 2) t - value else value;
}

fn balancedSumForTest(x: u64, y: u64, t: u64) u64 {
    return balancedAbsForTest(x, t) + balancedAbsForTest(y, t);
}

fn gcdForTest(a_in: u64, b_in: u64) u64 {
    var a = a_in;
    var b = b_in;
    while (b != 0) {
        const next = a % b;
        a = b;
        b = next;
    }
    return a;
}

/// Brute-force minimum of `|bal(e1)| + |bal(e2)|` subject to
/// `e1 * cf1 == e2 * cf2 (mod t)`. Only valid for prime `t`.
fn bruteForceMinSum(t: u64, cf1: u64, cf2: u64) u64 {
    const inv2 = mod_arith.tryInvert(cf2, t).?;
    var best: u64 = std.math.maxInt(u64);
    var e1: u64 = 1;
    while (e1 < t) : (e1 += 1) {
        const e2 = mod_arith.multiplyMod(mod_arith.multiplyMod(e1, cf1, t), inv2, t);
        if (e2 == 0) continue;
        const sum = balancedSumForTest(e1, e2, t);
        if (sum < best) best = sum;
    }
    return best;
}

test "balanceCorrectionFactors is minimal for t = 17" {
    const t: u64 = 17;
    var cf1: u64 = 1;
    while (cf1 < t) : (cf1 += 1) {
        var cf2: u64 = 1;
        while (cf2 < t) : (cf2 += 1) {
            const factors = try balanceCorrectionFactors(cf1, cf2, t);
            try std.testing.expect(factors.e1 < t);
            try std.testing.expect(factors.e2 < t);
            try std.testing.expectEqual(@as(u64, 1), gcdForTest(factors.e1, t));
            try std.testing.expectEqual(@as(u64, 1), gcdForTest(factors.e2, t));
            const scaled1 = mod_arith.multiplyMod(factors.e1, cf1, t);
            const scaled2 = mod_arith.multiplyMod(factors.e2, cf2, t);
            try std.testing.expectEqual(scaled1, scaled2);
            try std.testing.expectEqual(factors.f, scaled1);
            try std.testing.expectEqual(
                bruteForceMinSum(t, cf1, cf2),
                balancedSumForTest(factors.e1, factors.e2, t),
            );
        }
    }
}

test "balanceCorrectionFactors is minimal for t = 65537" {
    const t: u64 = 65537;
    const pairs = [_][2]u64{
        .{ 1, 2 },
        .{ 2, 3 },
        .{ 65536, 1 },
        .{ 2, 65536 },
        .{ 65536, 65536 },
        .{ 12345, 54321 },
    };
    for (pairs) |pair| {
        const factors = try balanceCorrectionFactors(pair[0], pair[1], t);
        try std.testing.expect(factors.e1 < t);
        try std.testing.expect(factors.e2 < t);
        try std.testing.expectEqual(@as(u64, 1), gcdForTest(factors.e1, t));
        try std.testing.expectEqual(@as(u64, 1), gcdForTest(factors.e2, t));
        const scaled1 = mod_arith.multiplyMod(factors.e1, pair[0], t);
        const scaled2 = mod_arith.multiplyMod(factors.e2, pair[1], t);
        try std.testing.expectEqual(scaled1, scaled2);
        try std.testing.expectEqual(factors.f, scaled1);
        try std.testing.expectEqual(
            bruteForceMinSum(t, pair[0], pair[1]),
            balancedSumForTest(factors.e1, factors.e2, t),
        );
    }
}

test "balanceCorrectionFactors rejects invalid correction factors" {
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(0, 1, 17));
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(1, 0, 17));
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(17, 1, 17));
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(1, 17, 17));
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(1, 1, 1));
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(1, 1, 0));
    // Composite modulus: factor1 must be invertible, factor2 need not be.
    try std.testing.expectError(error.InvalidArgument, balanceCorrectionFactors(3, 1, 15));
    const factors = try balanceCorrectionFactors(1, 2, 15);
    try std.testing.expectEqual(@as(u64, 2), factors.f);
    try std.testing.expectEqual(@as(u64, 2), factors.e1);
    try std.testing.expectEqual(@as(u64, 1), factors.e2);
}

test "multiplyPolyScalarBalanced applies the balanced representative" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(8);
    const m = try @import("../modulus.zig").Modulus.init(40961);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(17);
    var ctx = try context.SealContext.init(allocator, &parms, true, .none);
    defer ctx.deinit();
    const level = ctx.firstContextData();

    const q = 40961;
    var poly: [8]u64 = undefined;
    for (&poly, 0..) |*value, i| value.* = (i * 4001 + 17) % q;

    const identity = try multiplyPolyScalarBalanced(allocator, level, &poly, 1);
    defer allocator.free(identity);
    try std.testing.expectEqualSlices(u64, &poly, identity);

    // t / 2 == 8 is in the lower half: multiply by 8 without negating.
    const eight = try multiplyPolyScalarBalanced(allocator, level, &poly, 8);
    defer allocator.free(eight);
    for (poly, eight) |value, actual| {
        try std.testing.expectEqual(mod_arith.multiplyMod(value, 8, q), actual);
    }

    // t - 1 == 16 is balanced to -1.
    const neg_one = try multiplyPolyScalarBalanced(allocator, level, &poly, 16);
    defer allocator.free(neg_one);
    for (poly, neg_one) |value, actual| {
        try std.testing.expectEqual(mod_arith.negateMod(value, q), actual);
    }

    // 9 is balanced to -8.
    const neg_eight = try multiplyPolyScalarBalanced(allocator, level, &poly, 9);
    defer allocator.free(neg_eight);
    for (poly, neg_eight) |value, actual| {
        try std.testing.expectEqual(
            mod_arith.negateMod(mod_arith.multiplyMod(value, 8, q), q),
            actual,
        );
    }

    var oversized: [9]u64 = undefined;
    @memset(&oversized, 0);
    try std.testing.expectError(
        error.InvalidArgument,
        multiplyPolyScalarBalanced(allocator, level, poly[0..7], 1),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        multiplyPolyScalarBalanced(allocator, level, &oversized, 1),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        multiplyPolyScalarBalanced(allocator, level, &poly, 17),
    );

    // Input is untouched.
    for (&poly, 0..) |*value, i| try std.testing.expectEqual((i * 4001 + 17) % q, value.*);
}

test "BGV add/sub/negate/addMany roundtrip with matching correction factors" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    const degree = 1024;
    var fx = try bgvTestFixture(allocator, degree, &.{27}, t);
    defer fx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    for (plain.data, 0..) |*value, i| value.* = (i * 7 + 3) % t;
    plain.data[0] = 0;
    plain.data[1] = 1;
    plain.data[2] = t / 2;
    plain.data[3] = t - 1;
    plain.data[degree - 1] = t - 1;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();
    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    const snapshot = try allocator.dupe(u64, ct.data);
    defer allocator.free(snapshot);

    var sum = try add(allocator, &fx.ctx, &ct, &ct);
    defer sum.deinit();
    try std.testing.expect(sum.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), sum.scale);
    try std.testing.expectEqual(@as(u64, 1), sum.correction_factor);
    try std.testing.expectEqual(@as(usize, 2), sum.size);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &sum.parms_id);
    {
        var decrypted = try dec.decrypt(&sum);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (plain.data, decrypted.data) |m, got| {
            try std.testing.expectEqual((2 * m) % t, got);
        }
    }

    var diff = try sub(allocator, &fx.ctx, &ct, &ct);
    defer diff.deinit();
    {
        var decrypted = try dec.decrypt(&diff);
        defer decrypted.deinit();
        try std.testing.expectEqual(@as(usize, 1), decrypted.data.len);
        try std.testing.expectEqual(@as(u64, 0), decrypted.data[0]);
    }

    var neg = try negate(allocator, &fx.ctx, &ct);
    defer neg.deinit();
    try std.testing.expect(neg.is_ntt_form);
    try std.testing.expectEqual(@as(u64, 1), neg.correction_factor);
    try std.testing.expectEqual(@as(usize, 2), neg.size);
    {
        var decrypted = try dec.decrypt(&neg);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (plain.data, decrypted.data) |m, got| {
            try std.testing.expectEqual((t - m) % t, got);
        }
    }

    try std.testing.expectEqualSlices(u64, snapshot, ct.data);

    const three = [_]*const ciphertext.Ciphertext{ &ct, &ct, &ct };
    var many = try addMany(allocator, &fx.ctx, three[0..]);
    defer many.deinit();
    var pairwise = try add(allocator, &fx.ctx, &sum, &ct);
    defer pairwise.deinit();

    const many_bytes = try savedCiphertextBytes(allocator, &many);
    defer allocator.free(many_bytes);
    const pair_bytes = try savedCiphertextBytes(allocator, &pairwise);
    defer allocator.free(pair_bytes);
    try std.testing.expectEqualSlices(u8, pair_bytes, many_bytes);

    const one = [_]*const ciphertext.Ciphertext{&ct};
    var single = try addMany(allocator, &fx.ctx, one[0..]);
    defer single.deinit();
    try std.testing.expectEqualSlices(u64, ct.data, single.data);
    try std.testing.expectEqual(ct.correction_factor, single.correction_factor);
}

test "BGV add/sub balance differing correction factors end to end" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    const degree = 1024;
    var fx = try bgvTestFixture(allocator, degree, &.{27}, t);
    defer fx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 8, 7, 6, 5, 4, 3, 2, 1 },
    );
    defer keygen.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    for (plain.data, 0..) |*value, i| value.* = (i * 13 + 5) % t;
    plain.data[degree - 1] = t - 1;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &fx.ctx, .{ 5, 6, 7, 8, 9, 10, 11, 12 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();
    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    const level = fx.ctx.firstContextData();
    var scaled_ct = try ct.clone(allocator);
    defer scaled_ct.deinit();
    for (0..ct.size) |k| {
        const scaled = try multiplyPolyScalarBalanced(allocator, level, ct.polyConst(k), 2);
        defer allocator.free(scaled);
        @memcpy(scaled_ct.poly(k), scaled);
    }
    scaled_ct.correction_factor = 2;

    {
        var decrypted = try dec.decrypt(&scaled_ct);
        defer decrypted.deinit();
        try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);
    }

    const factors = try balanceCorrectionFactors(1, 2, t);
    try std.testing.expectEqual(@as(u64, 2), factors.f);

    var sum = try add(allocator, &fx.ctx, &ct, &scaled_ct);
    defer sum.deinit();
    try std.testing.expectEqual(factors.f, sum.correction_factor);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);
    try std.testing.expectEqual(@as(u64, 2), scaled_ct.correction_factor);
    {
        var decrypted = try dec.decrypt(&sum);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (plain.data, decrypted.data) |m, got| {
            try std.testing.expectEqual((2 * m) % t, got);
        }
    }

    var diff = try sub(allocator, &fx.ctx, &ct, &scaled_ct);
    defer diff.deinit();
    try std.testing.expectEqual(factors.f, diff.correction_factor);
    {
        var decrypted = try dec.decrypt(&diff);
        defer decrypted.deinit();
        try std.testing.expectEqual(@as(usize, 1), decrypted.data.len);
        try std.testing.expectEqual(@as(u64, 0), decrypted.data[0]);
    }

    const reverse_factors = try balanceCorrectionFactors(2, 1, t);
    var reversed = try add(allocator, &fx.ctx, &scaled_ct, &ct);
    defer reversed.deinit();
    try std.testing.expectEqual(reverse_factors.f, reversed.correction_factor);
    {
        var decrypted = try dec.decrypt(&reversed);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (plain.data, decrypted.data) |m, got| {
            try std.testing.expectEqual((2 * m) % t, got);
        }
    }
}

test "BGV add/sub handle ciphertexts of different sizes" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    const degree = 1024;
    var fx = try bgvTestFixture(allocator, degree, &.{27}, t);
    defer fx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 3, 1, 4, 1, 5, 9, 2, 6 },
    );
    defer keygen.deinit();
    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    for (plain.data, 0..) |*value, i| value.* = (i * 11 + 9) % t;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &fx.ctx, .{ 1, 3, 5, 7, 9, 11, 13, 15 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    const level = fx.ctx.firstContextData();
    const cms = level.params.coeff_modulus.len;
    var wide = try ct.clone(allocator);
    defer wide.deinit();
    try wide.resize(&fx.ctx, ct.parms_id, 3);
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        wide.poly(2)[i * degree + i] = 1000 + i;
        try std.testing.expect(wide.poly(2)[i * degree + i] < q);
    }

    var sum = try add(allocator, &fx.ctx, &ct, &wide);
    defer sum.deinit();
    try std.testing.expectEqual(@as(usize, 3), sum.size);
    try std.testing.expectEqual(ct.correction_factor, sum.correction_factor);
    try std.testing.expectEqualSlices(u64, wide.polyConst(2), sum.polyConst(2));
    for (0..2) |k| {
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            for (0..degree) |c| {
                const index = i * degree + c;
                try std.testing.expectEqual(
                    mod_arith.addMod(ct.polyConst(k)[index], wide.polyConst(k)[index], q),
                    sum.polyConst(k)[index],
                );
            }
        }
    }

    var diff = try sub(allocator, &fx.ctx, &ct, &wide);
    defer diff.deinit();
    try std.testing.expectEqual(@as(usize, 3), diff.size);
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        for (0..degree) |c| {
            const index = i * degree + c;
            try std.testing.expectEqual(
                mod_arith.negateMod(wide.polyConst(2)[index], q),
                diff.polyConst(2)[index],
            );
        }
    }

    var reversed = try sub(allocator, &fx.ctx, &wide, &ct);
    defer reversed.deinit();
    try std.testing.expectEqualSlices(u64, wide.polyConst(2), reversed.polyConst(2));

    var reversed_sum = try add(allocator, &fx.ctx, &wide, &ct);
    defer reversed_sum.deinit();
    try std.testing.expectEqualSlices(u64, wide.polyConst(2), reversed_sum.polyConst(2));
    try std.testing.expectEqual(@as(usize, 3), wide.size);
    try std.testing.expectEqual(ct.correction_factor, wide.correction_factor);
}

test "BGV arithmetic rejects invalid inputs" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, 2048, &.{ 27, 27 }, t);
    defer fx.deinit();

    var first = try ciphertext.Ciphertext.init(allocator);
    defer first.deinit();
    try first.resize(&fx.ctx, fx.ctx.firstParmsId(), 2);
    first.is_ntt_form = true;

    var other = try first.clone(allocator);
    defer other.deinit();

    var key_level = try ciphertext.Ciphertext.init(allocator);
    defer key_level.deinit();
    try key_level.resize(&fx.ctx, fx.ctx.keyParmsId(), 2);
    key_level.is_ntt_form = true;

    // Different parms_id.
    try std.testing.expectError(error.InvalidArgument, add(allocator, &fx.ctx, &first, &key_level));
    try std.testing.expectError(error.InvalidArgument, sub(allocator, &fx.ctx, &first, &key_level));

    // Mixed NTT forms.
    other.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, add(allocator, &fx.ctx, &first, &other));
    try std.testing.expectError(error.InvalidArgument, sub(allocator, &fx.ctx, &other, &first));

    // Both coefficient form: BGV arithmetic requires NTT form.
    var coefficient = try first.clone(allocator);
    defer coefficient.deinit();
    coefficient.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, add(allocator, &fx.ctx, &coefficient, &coefficient));

    // Invalid correction factors and scales.
    other.is_ntt_form = true;
    other.correction_factor = 0;
    try std.testing.expectError(error.InvalidArgument, add(allocator, &fx.ctx, &first, &other));
    other.correction_factor = t;
    try std.testing.expectError(error.InvalidArgument, add(allocator, &fx.ctx, &first, &other));
    other.correction_factor = 1;
    other.scale = 2.0;
    try std.testing.expectError(error.InvalidArgument, add(allocator, &fx.ctx, &first, &other));

    // A valid pair still succeeds.
    other.scale = 1.0;
    var valid = try add(allocator, &fx.ctx, &first, &other);
    defer valid.deinit();
    try std.testing.expectEqual(@as(usize, 2), valid.size);

    // negate preserves the form and works on coefficient-form ciphertexts.
    var negated = try negate(allocator, &fx.ctx, &coefficient);
    defer negated.deinit();
    try std.testing.expect(!negated.is_ntt_form);
    try std.testing.expectEqual(coefficient.correction_factor, negated.correction_factor);
    try std.testing.expectEqual(@as(usize, 2), negated.size);

    // Empty addMany.
    const empty = [_]*const ciphertext.Ciphertext{};
    try std.testing.expectError(error.InvalidArgument, addMany(allocator, &fx.ctx, empty[0..]));
}
