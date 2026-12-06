//! BGV scheme operations. The signed plaintext lift and fresh-ciphertext
//! plaintext addition feed `Encryptor`; the evaluator layer adds ciphertext
//! add/sub/negate, NTT tensor-product multiplication, and relinearization
//! through the BGV branch of `core.rlwe.keySwitchPoly`.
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
const keys = @import("../keys.zig");
const ntt = @import("../core/ntt.zig");
const views = @import("../core/views.zig");
const mod_arith = @import("../core/mod_arith.zig");
const rlwe = @import("../core/rlwe.zig");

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

/// Signed-lifts `plain[i] * correction_factor mod t` to RNS form without
/// modifying the input. Reuses `liftPlaintext` so the signed-lift rule stays
/// in one place.
fn liftScaledPlaintext(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
    correction_factor: u64,
) errors.Error![]u64 {
    const degree = level.params.poly_modulus_degree;
    const t = level.params.plain_modulus.value;
    if (plain.isNttForm()) return error.InvalidArgument;
    if (plain.coeff_count > degree or plain.data.len < plain.coeff_count) {
        return error.InvalidArgument;
    }
    if (t < 2 or correction_factor == 0 or correction_factor >= t) {
        return error.InvalidArgument;
    }

    var scaled = try plaintext.Plaintext.init(allocator);
    defer scaled.deinit();
    try scaled.resize(plain.coeff_count);
    for (plain.data[0..plain.coeff_count], scaled.data) |value, *out| {
        out.* = mod_arith.multiplyMod(value % t, correction_factor, t);
    }
    return liftPlaintext(allocator, level, &scaled);
}

/// Validates the shared BGV plaintext-operation preconditions: the
/// ciphertext must be a BGV ciphertext at a valid level, in NTT form, with at
/// least two polynomials, unit scale, and an invertible correction factor.
fn validatePlainOperation(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    const level = try validate(ctx, ct);
    if (!ct.is_ntt_form or ct.size < 2) return error.InvalidArgument;
    if (ct.scale != 1.0) return error.InvalidArgument;
    const t = level.params.plain_modulus.value;
    if (t < 2 or ct.correction_factor == 0 or ct.correction_factor >= t) {
        return error.InvalidArgument;
    }
    return level;
}

fn plainAddSub(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
    subtract: bool,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePlainOperation(ctx, ct);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (plain.isNttForm()) return error.InvalidArgument;
    if (plain.coeff_count > degree or plain.data.len < plain.coeff_count) {
        return error.InvalidArgument;
    }

    const lifted = try liftScaledPlaintext(allocator, level, plain, ct.correction_factor);
    defer allocator.free(lifted);
    for (0..cms) |i| {
        ntt.forward(&level.ntt_tables[i], lifted[i * degree ..][0..degree]);
    }

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    const c0 = result.poly(0);
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const block = lifted[i * degree ..][0..degree];
        for (0..degree) |c| {
            const index = i * degree + c;
            c0[index] = if (subtract)
                mod_arith.subMod(c0[index], block[c], q)
            else
                mod_arith.addMod(c0[index], block[c], q);
        }
    }
    return result;
}

/// Adds a coefficient-form plaintext to the c_0 component of an NTT-form BGV
/// ciphertext. Each plaintext coefficient is scaled by the ciphertext
/// correction factor modulo `t` before the signed lift, matching SEAL's
/// `add_plain_inplace` BGV branch. The result inherits `parms_id`, size, NTT
/// form, scale, and correction factor from `ct`; both inputs are untouched.
pub fn addPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    return plainAddSub(allocator, ctx, ct, plain, false);
}

/// Subtracts a coefficient-form plaintext from c_0; see `addPlain`.
pub fn subPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    return plainAddSub(allocator, ctx, ct, plain, true);
}

/// Multiplies every polynomial of an NTT-form BGV ciphertext by a plaintext
/// modulo each coefficient modulus. A coefficient-form plaintext is signed
/// lifted (without correction-factor scaling) and NTT-transformed per limb; an
/// NTT-form plaintext is used directly and must match the ciphertext
/// `parms_id` and hold `N * cms` coefficients. The correction factor and size
/// are unchanged.
pub fn multiplyPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePlainOperation(ctx, ct);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const total = degree * cms;

    var lifted: ?[]u64 = null;
    defer if (lifted) |values| allocator.free(values);

    const plain_rns: []const u64 = if (plain.isNttForm()) blk: {
        if (!std.mem.eql(u64, &plain.parms_id, &ct.parms_id)) return error.InvalidArgument;
        if (plain.coeff_count != total or plain.data.len < total) {
            return error.InvalidArgument;
        }
        break :blk plain.data[0..total];
    } else blk: {
        if (plain.coeff_count > degree or plain.data.len < plain.coeff_count) {
            return error.InvalidArgument;
        }
        const values = try liftPlaintext(allocator, level, plain);
        for (0..cms) |i| {
            ntt.forward(&level.ntt_tables[i], values[i * degree ..][0..degree]);
        }
        lifted = values;
        break :blk values;
    };

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    for (0..result.size) |k| {
        const poly = result.poly(k);
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const block = poly[i * degree ..][0..degree];
            const plain_block = plain_rns[i * degree ..][0..degree];
            for (0..degree) |c| {
                block[c] = mod_arith.multiplyMod(block[c], plain_block[c], q);
            }
        }
    }
    return result;
}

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

/// BGV multiplication of two NTT-form ciphertexts (SEAL `bgv_multiply`): the
/// tensor product of the polynomial tuples is computed pointwise modulo each
/// coefficient modulus, with no NTT. The output has `a.size + b.size - 1`
/// components, unit scale, and `cf1 * cf2 mod t`.
pub fn multiply(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePair(ctx, a, b);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    const dest_size = a.size + b.size - 1;
    if (dest_size > limits.max_ciphertext_size) return error.InvalidArgument;

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, a.parms_id, dest_size);
    result.is_ntt_form = true;
    result.scale = 1.0;
    result.correction_factor = mod_arith.multiplyMod(
        a.correction_factor,
        b.correction_factor,
        t,
    );

    for (0..dest_size) |k| {
        const u_start = if (k >= b.size) k - (b.size - 1) else 0;
        const u_end = @min(k, a.size - 1);
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const dst = result.poly(k)[i * degree ..][0..degree];
            for (0..degree) |c| {
                var acc: u128 = 0;
                var u = u_start;
                while (u <= u_end) : (u += 1) {
                    const v = k - u;
                    const av = a.polyConst(u)[i * degree + c];
                    const bv = b.polyConst(v)[i * degree + c];
                    acc += @as(u128, av % q) * @as(u128, bv % q);
                }
                dst[c] = @intCast(acc % q);
            }
        }
    }
    return result;
}

/// BGV modulus switch to the next level, SEAL's `mod_switch_scale_to_next`
/// BGV branch. Each polynomial is converted with
/// `modTAndDivideQLastNtt`, and the correction factor becomes
/// `cf * q_last^-1 mod t` using the current level's `rns_tool`. The output has
/// the same size, the next level's `parms_id`, NTT form, and unit scale. The
/// input is left untouched.
pub fn modSwitchToNext(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (!ct.is_ntt_form or ct.size < 2) return error.InvalidArgument;
    if (ct.scale != 1.0) return error.InvalidArgument;
    const t = level.params.plain_modulus.value;
    if (t < 2 or ct.correction_factor == 0 or ct.correction_factor >= t) {
        return error.InvalidArgument;
    }
    if (std.mem.eql(u64, &ct.parms_id, &ctx.lastParmsId())) return error.InvalidArgument;
    const next = ctx.nextContextData(ct.parms_id) orelse return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;

    const next_t = next.params.plain_modulus.value;
    const correction_factor = mod_arith.multiplyMod(
        ct.correction_factor,
        level.rns_tool.inv_q_last_mod_t,
        next_t,
    );
    if (correction_factor == 0 or correction_factor >= next_t) {
        return error.InvalidArgument;
    }

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, next.parms_id, ct.size);
    result.is_ntt_form = true;
    result.scale = 1.0;
    result.correction_factor = correction_factor;

    for (0..ct.size) |k| {
        const input = try views.RnsView.init(@constCast(ct.polyConst(k)), degree);
        const output = try views.RnsView.init(result.poly(k), degree);
        try level.rns_tool.modTAndDivideQLastNtt(input, level.ntt_tables, output);
    }
    return result;
}

/// `square(a)` is mathematically identical to `multiply(a, a)`; BGV has no
/// separate square path, so the bytes match by construction.
pub fn square(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    return multiply(allocator, ctx, a, a);
}

/// BGV relinearization: repeatedly key-switch the highest component into the
/// first two until the ciphertext has size two, mirroring the P1 BFV loop.
pub fn relinearize(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    relin_keys: *const keys.RelinKeys,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (!ct.is_ntt_form or ct.size < 3) return error.InvalidArgument;
    if (ct.scale != 1.0) return error.InvalidArgument;
    const t = level.params.plain_modulus.value;
    if (ct.correction_factor == 0 or ct.correction_factor >= t) {
        return error.InvalidArgument;
    }
    if (!std.mem.eql(u64, &ct.parms_id, &ctx.firstParmsId())) return error.InvalidArgument;
    if (!std.mem.eql(u64, &relin_keys.inner.parms_id, &ctx.keyParmsId())) {
        return error.InvalidKey;
    }

    var current = try ct.clone(allocator);
    errdefer current.deinit();
    while (current.size > 2) {
        const key_index = current.size - 3;
        if (key_index >= relin_keys.inner.keys.len) return error.InvalidKey;
        const next = try rlwe.keySwitch(allocator, ctx, &current, &relin_keys.inner, key_index);
        current.deinit();
        current = next;
    }
    return current;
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

/// Expected coefficient of the negacyclic product `message * plain mod t`.
fn expectedProductCoefficient(
    degree: usize,
    message: []const u64,
    plain: []const u64,
    index: usize,
    t: u64,
) u64 {
    const t_i: i128 = @intCast(t);
    var acc: i128 = 0;
    for (plain, 0..) |value, j| {
        const centered: i128 = if (value > t / 2)
            @as(i128, @intCast(value)) - t_i
        else
            @as(i128, @intCast(value));
        if (j <= index) {
            acc += centered * @as(i128, @intCast(message[index - j]));
        } else {
            acc -= centered * @as(i128, @intCast(message[degree + index - j]));
        }
    }
    return @intCast(@mod(acc, t_i));
}

test "BGV plaintext add/sub handle signs and correction factors" {
    const allocator = std.testing.allocator;
    const degree = 2048;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, degree, &.{ 27, 27 }, t);
    defer fx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var message_plain = try plaintext.Plaintext.init(allocator);
    defer message_plain.deinit();
    try message_plain.resize(degree);
    for (message_plain.data, 0..) |*value, i| value.* = (i * 17 + 9) % t;
    message_plain.data[0] = 0;
    message_plain.data[1] = 1;
    message_plain.data[degree - 1] = t - 1;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&message_plain);
    defer ct.deinit();
    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    var operand = try plaintext.Plaintext.init(allocator);
    defer operand.deinit();
    try operand.resize(4);
    operand.data[0] = t - 1;
    operand.data[1] = 1;
    operand.data[2] = t - 2;
    operand.data[3] = 0;

    const ct_snapshot = try allocator.dupe(u64, ct.data);
    defer allocator.free(ct_snapshot);
    const operand_snapshot = try allocator.dupe(u64, operand.data);
    defer allocator.free(operand_snapshot);

    var sum = try addPlain(allocator, &fx.ctx, &ct, &operand);
    defer sum.deinit();
    try std.testing.expect(sum.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), sum.size);
    try std.testing.expectEqual(@as(f64, 1.0), sum.scale);
    try std.testing.expectEqual(@as(u64, 1), sum.correction_factor);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &sum.parms_id);
    {
        var decrypted = try dec.decrypt(&sum);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (0..degree) |c| {
            const expected = if (c < operand.coeff_count)
                (message_plain.data[c] + operand.data[c]) % t
            else
                message_plain.data[c];
            try std.testing.expectEqual(expected, decrypted.data[c]);
        }
    }

    var diff = try subPlain(allocator, &fx.ctx, &ct, &operand);
    defer diff.deinit();
    try std.testing.expectEqual(@as(u64, 1), diff.correction_factor);
    {
        var decrypted = try dec.decrypt(&diff);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (0..degree) |c| {
            const expected = if (c < operand.coeff_count)
                (message_plain.data[c] + t - operand.data[c]) % t
            else
                message_plain.data[c];
            try std.testing.expectEqual(expected, decrypted.data[c]);
        }
    }

    try std.testing.expectEqualSlices(u64, ct_snapshot, ct.data);
    try std.testing.expectEqualSlices(u64, operand_snapshot, operand.data);

    // Scaling every polynomial by 2 and setting cf = 2 leaves decryption
    // unchanged; addPlain must scale the operand by cf before lifting.
    const level = fx.ctx.firstContextData();
    var scaled_ct = try ct.clone(allocator);
    defer scaled_ct.deinit();
    for (0..ct.size) |k| {
        const scaled = try multiplyPolyScalarBalanced(allocator, level, ct.polyConst(k), 2);
        defer allocator.free(scaled);
        @memcpy(scaled_ct.poly(k), scaled);
    }
    scaled_ct.correction_factor = 2;
    const scaled_snapshot = try allocator.dupe(u64, scaled_ct.data);
    defer allocator.free(scaled_snapshot);

    var scaled_sum = try addPlain(allocator, &fx.ctx, &scaled_ct, &operand);
    defer scaled_sum.deinit();
    try std.testing.expectEqual(@as(u64, 2), scaled_sum.correction_factor);
    try std.testing.expectEqual(@as(usize, 2), scaled_sum.size);
    {
        var decrypted = try dec.decrypt(&scaled_sum);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (0..degree) |c| {
            const expected = if (c < operand.coeff_count)
                (message_plain.data[c] + operand.data[c]) % t
            else
                message_plain.data[c];
            try std.testing.expectEqual(expected, decrypted.data[c]);
        }
    }

    var scaled_diff = try subPlain(allocator, &fx.ctx, &scaled_ct, &operand);
    defer scaled_diff.deinit();
    try std.testing.expectEqual(@as(u64, 2), scaled_diff.correction_factor);
    {
        var decrypted = try dec.decrypt(&scaled_diff);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (0..degree) |c| {
            const expected = if (c < operand.coeff_count)
                (message_plain.data[c] + t - operand.data[c]) % t
            else
                message_plain.data[c];
            try std.testing.expectEqual(expected, decrypted.data[c]);
        }
    }

    try std.testing.expectEqualSlices(u64, scaled_snapshot, scaled_ct.data);
    try std.testing.expectEqualSlices(u64, operand_snapshot, operand.data);
}

test "BGV multiplyPlain supports coefficient and NTT plaintexts" {
    const allocator = std.testing.allocator;
    const degree = 2048;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, degree, &.{ 27, 27 }, t);
    defer fx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 8, 6, 7, 5, 3, 0, 9, 1 },
    );
    defer keygen.deinit();

    var message_plain = try plaintext.Plaintext.init(allocator);
    defer message_plain.deinit();
    try message_plain.resize(degree);
    for (message_plain.data, 0..) |*value, i| value.* = (i * 11 + 5) % t;
    message_plain.data[degree - 1] = t - 1;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &fx.ctx, .{ 3, 1, 4, 1, 5, 9, 2, 6 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&message_plain);
    defer ct.deinit();

    var operand = try plaintext.Plaintext.init(allocator);
    defer operand.deinit();
    try operand.resize(6);
    operand.data[0] = 1;
    operand.data[1] = 2;
    operand.data[2] = 0;
    operand.data[3] = 3;
    operand.data[4] = t - 1;
    operand.data[5] = 5;

    var direct = try multiplyPlain(allocator, &fx.ctx, &ct, &operand);
    defer direct.deinit();
    try std.testing.expect(direct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), direct.size);
    try std.testing.expectEqual(@as(f64, 1.0), direct.scale);
    try std.testing.expectEqual(@as(u64, 1), direct.correction_factor);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &direct.parms_id);

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &fx.ctx, keygen.secretKey());
    {
        var decrypted = try dec.decrypt(&direct);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (0..degree) |c| {
            try std.testing.expectEqual(
                expectedProductCoefficient(degree, message_plain.data, operand.data, c, t),
                decrypted.data[c],
            );
        }
    }

    // Build the equivalent NTT-form plaintext: signed lift, forward NTT per
    // limb, then mark it with the ciphertext parms_id.
    const level = fx.ctx.firstContextData();
    const cms = level.params.coeff_modulus.len;
    const lifted = try liftPlaintext(allocator, level, &operand);
    defer allocator.free(lifted);
    for (0..cms) |i| {
        ntt.forward(&level.ntt_tables[i], lifted[i * degree ..][0..degree]);
    }
    var operand_ntt = try plaintext.Plaintext.init(allocator);
    defer operand_ntt.deinit();
    try operand_ntt.resize(lifted.len);
    @memcpy(operand_ntt.data, lifted);
    operand_ntt.parms_id = ct.parms_id;
    try std.testing.expect(operand_ntt.isNttForm());
    try std.testing.expectEqual(degree * cms, operand_ntt.coeff_count);

    var via_ntt = try multiplyPlain(allocator, &fx.ctx, &ct, &operand_ntt);
    defer via_ntt.deinit();
    const direct_bytes = try savedCiphertextBytes(allocator, &direct);
    defer allocator.free(direct_bytes);
    const ntt_bytes = try savedCiphertextBytes(allocator, &via_ntt);
    defer allocator.free(ntt_bytes);
    try std.testing.expectEqualSlices(u8, direct_bytes, ntt_bytes);
    {
        var decrypted = try dec.decrypt(&via_ntt);
        defer decrypted.deinit();
        try std.testing.expectEqual(degree, decrypted.data.len);
        for (0..degree) |c| {
            try std.testing.expectEqual(
                expectedProductCoefficient(degree, message_plain.data, operand.data, c, t),
                decrypted.data[c],
            );
        }
    }
}

test "BGV plaintext arithmetic rejects invalid inputs" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, 2048, &.{ 27, 27 }, t);
    defer fx.deinit();
    const level = fx.ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const total = degree * cms;

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&fx.ctx, fx.ctx.firstParmsId(), 2);
    ct.is_ntt_form = true;

    var operand = try plaintext.Plaintext.init(allocator);
    defer operand.deinit();
    try operand.resize(2);
    operand.data[0] = 1;
    operand.data[1] = 2;

    var valid_sum = try addPlain(allocator, &fx.ctx, &ct, &operand);
    defer valid_sum.deinit();
    try std.testing.expectEqual(@as(usize, 2), valid_sum.size);

    // NTT-form plaintexts are rejected by add/sub but accepted by multiply.
    var operand_ntt = try plaintext.Plaintext.init(allocator);
    defer operand_ntt.deinit();
    try operand_ntt.resize(total);
    @memset(operand_ntt.data, 0);
    operand_ntt.data[0] = 1;
    operand_ntt.parms_id = ct.parms_id;
    try std.testing.expectError(error.InvalidArgument, addPlain(allocator, &fx.ctx, &ct, &operand_ntt));
    try std.testing.expectError(error.InvalidArgument, subPlain(allocator, &fx.ctx, &ct, &operand_ntt));
    var ntt_product = try multiplyPlain(allocator, &fx.ctx, &ct, &operand_ntt);
    defer ntt_product.deinit();
    try std.testing.expectEqual(@as(usize, 2), ntt_product.size);
    try std.testing.expect(ntt_product.is_ntt_form);

    // NTT plaintext with a mismatched parms_id.
    operand_ntt.parms_id = fx.ctx.keyParmsId();
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &ct, &operand_ntt));

    // NTT plaintext with the wrong coefficient count.
    operand_ntt.parms_id = ct.parms_id;
    operand_ntt.coeff_count = total - 1;
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &ct, &operand_ntt));

    // Non-NTT plaintext with too many coefficients.
    var oversized = try plaintext.Plaintext.init(allocator);
    defer oversized.deinit();
    try oversized.resize(degree + 1);
    try std.testing.expectError(error.InvalidArgument, addPlain(allocator, &fx.ctx, &ct, &oversized));
    try std.testing.expectError(error.InvalidArgument, subPlain(allocator, &fx.ctx, &ct, &oversized));
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &ct, &oversized));

    // Coefficient-form ciphertext is invalid for all three operations.
    var coefficient_ct = try ct.clone(allocator);
    defer coefficient_ct.deinit();
    coefficient_ct.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, addPlain(allocator, &fx.ctx, &coefficient_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, subPlain(allocator, &fx.ctx, &coefficient_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &coefficient_ct, &operand));

    // Invalid correction factors and scales.
    var bad_ct = try ct.clone(allocator);
    defer bad_ct.deinit();
    bad_ct.correction_factor = 0;
    try std.testing.expectError(error.InvalidArgument, addPlain(allocator, &fx.ctx, &bad_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, subPlain(allocator, &fx.ctx, &bad_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &bad_ct, &operand));
    bad_ct.correction_factor = t;
    try std.testing.expectError(error.InvalidArgument, addPlain(allocator, &fx.ctx, &bad_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &bad_ct, &operand));
    bad_ct.correction_factor = 1;
    bad_ct.scale = 2.0;
    try std.testing.expectError(error.InvalidArgument, addPlain(allocator, &fx.ctx, &bad_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, subPlain(allocator, &fx.ctx, &bad_ct, &operand));
    try std.testing.expectError(error.InvalidArgument, multiplyPlain(allocator, &fx.ctx, &bad_ct, &operand));

    // The operand is untouched by rejected calls.
    try std.testing.expectEqualSlices(u64, &.{ 1, 2 }, operand.data);
}

test "BGV multiply and square compute NTT tensor products" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, 2048, &.{ 27, 27 }, t);
    defer fx.deinit();
    const level = fx.ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    try std.testing.expectEqual(@as(usize, 1), cms);

    var a = try ciphertext.Ciphertext.init(allocator);
    defer a.deinit();
    try a.resize(&fx.ctx, fx.ctx.firstParmsId(), 2);
    a.is_ntt_form = true;
    a.correction_factor = 2;
    var b = try ciphertext.Ciphertext.init(allocator);
    defer b.deinit();
    try b.resize(&fx.ctx, fx.ctx.firstParmsId(), 2);
    b.is_ntt_form = true;
    b.correction_factor = 3;

    for (0..2) |k| {
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            for (0..degree) |c| {
                a.poly(k)[i * degree + c] = (k * 31 + i * 7 + c * 3 + 1) % q;
                b.poly(k)[i * degree + c] = (k * 17 + i * 5 + c * 11 + 2) % q;
            }
        }
    }

    var product = try multiply(allocator, &fx.ctx, &a, &b);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    try std.testing.expect(product.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), product.scale);
    try std.testing.expectEqual(@as(u64, 6), product.correction_factor);
    try std.testing.expectEqualSlices(u64, &a.parms_id, &product.parms_id);

    for (0..3) |k| {
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            for (0..degree) |c| {
                var acc: u128 = 0;
                var u: usize = 0;
                while (u < 2) : (u += 1) {
                    if (u > k or k - u >= 2) continue;
                    const v = k - u;
                    acc += @as(u128, a.polyConst(u)[i * degree + c]) *
                        @as(u128, b.polyConst(v)[i * degree + c]);
                }
                try std.testing.expectEqual(
                    @as(u64, @intCast(acc % q)),
                    product.poly(k)[i * degree + c],
                );
            }
        }
    }

    var aa = try multiply(allocator, &fx.ctx, &a, &a);
    defer aa.deinit();
    var squared = try square(allocator, &fx.ctx, &a);
    defer squared.deinit();
    const aa_bytes = try savedCiphertextBytes(allocator, &aa);
    defer allocator.free(aa_bytes);
    const square_bytes = try savedCiphertextBytes(allocator, &squared);
    defer allocator.free(square_bytes);
    try std.testing.expectEqualSlices(u8, aa_bytes, square_bytes);
    try std.testing.expectEqual(@as(u64, 4), squared.correction_factor);
    try std.testing.expectEqualSlices(u64, &a.parms_id, &squared.parms_id);

    var reversed = try multiply(allocator, &fx.ctx, &b, &a);
    defer reversed.deinit();
    const product_bytes = try savedCiphertextBytes(allocator, &product);
    defer allocator.free(product_bytes);
    const reversed_bytes = try savedCiphertextBytes(allocator, &reversed);
    defer allocator.free(reversed_bytes);
    try std.testing.expectEqualSlices(u8, product_bytes, reversed_bytes);

    // Inputs are untouched.
    for (0..2) |k| {
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            for (0..degree) |c| {
                try std.testing.expectEqual(
                    @as(u64, @intCast((k * 31 + i * 7 + c * 3 + 1) % q)),
                    a.polyConst(k)[i * degree + c],
                );
            }
        }
    }
}

test "BGV multiply rejects invalid inputs" {
    const allocator = std.testing.allocator;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, 2048, &.{ 27, 27 }, t);
    defer fx.deinit();

    var a = try ciphertext.Ciphertext.init(allocator);
    defer a.deinit();
    try a.resize(&fx.ctx, fx.ctx.firstParmsId(), 2);
    a.is_ntt_form = true;
    var b = try a.clone(allocator);
    defer b.deinit();

    var coefficient = try a.clone(allocator);
    defer coefficient.deinit();
    coefficient.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, multiply(allocator, &fx.ctx, &a, &coefficient));
    try std.testing.expectError(error.InvalidArgument, multiply(allocator, &fx.ctx, &coefficient, &a));

    var key_level = try ciphertext.Ciphertext.init(allocator);
    defer key_level.deinit();
    try key_level.resize(&fx.ctx, fx.ctx.keyParmsId(), 2);
    key_level.is_ntt_form = true;
    try std.testing.expectError(error.InvalidArgument, multiply(allocator, &fx.ctx, &a, &key_level));

    var scaled = try a.clone(allocator);
    defer scaled.deinit();
    scaled.scale = 2.0;
    try std.testing.expectError(error.InvalidArgument, multiply(allocator, &fx.ctx, &a, &scaled));
    scaled.scale = 1.0;
    scaled.correction_factor = 0;
    try std.testing.expectError(error.InvalidArgument, multiply(allocator, &fx.ctx, &a, &scaled));
    scaled.correction_factor = t;
    try std.testing.expectError(error.InvalidArgument, multiply(allocator, &fx.ctx, &a, &scaled));

    // A valid pair still succeeds.
    scaled.correction_factor = 1;
    var product = try multiply(allocator, &fx.ctx, &a, &scaled);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
}

test "BGV modSwitchToNext switches levels and propagates the correction factor" {
    const allocator = std.testing.allocator;
    const degree = 4096;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, degree, &.{ 50, 40, 18 }, t);
    defer fx.deinit();
    try std.testing.expectEqual(@as(usize, 3), fx.ctx.keyContextData().params.coeff_modulus.len);
    const first = fx.ctx.firstContextData();
    try std.testing.expectEqual(@as(usize, 2), first.params.coeff_modulus.len);
    const next = fx.ctx.nextContextData(first.parms_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 1), next.params.coeff_modulus.len);

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 3, 1, 4, 1, 5, 9, 2, 6 },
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
    try std.testing.expectEqualSlices(u64, &first.parms_id, &ct.parms_id);
    try std.testing.expectEqual(@as(usize, 2), ct.coeff_modulus_size);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);

    const snapshot = try allocator.dupe(u64, ct.data);
    defer allocator.free(snapshot);
    const expected_cf = mod_arith.multiplyMod(
        ct.correction_factor,
        first.rns_tool.inv_q_last_mod_t,
        t,
    );
    try std.testing.expect(expected_cf != 0);

    var switched = try modSwitchToNext(allocator, &fx.ctx, &ct);
    defer switched.deinit();
    try std.testing.expectEqualSlices(u64, &next.parms_id, &switched.parms_id);
    try std.testing.expectEqual(@as(usize, 2), switched.size);
    try std.testing.expectEqual(@as(usize, 1), switched.coeff_modulus_size);
    try std.testing.expect(switched.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), switched.scale);
    try std.testing.expectEqual(expected_cf, switched.correction_factor);
    try std.testing.expectEqualSlices(u64, snapshot, ct.data);

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &fx.ctx, keygen.secretKey());
    var decrypted = try dec.decrypt(&switched);
    defer decrypted.deinit();
    try std.testing.expectEqual(degree, decrypted.data.len);
    try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);
    try std.testing.expect(try dec.invariantNoiseBudget(&switched) > 0);

    // The last level cannot be switched further.
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &fx.ctx, &switched));

    var coefficient = try ct.clone(allocator);
    defer coefficient.deinit();
    coefficient.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &fx.ctx, &coefficient));

    var bad_ct = try ct.clone(allocator);
    defer bad_ct.deinit();
    bad_ct.scale = 2.0;
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &fx.ctx, &bad_ct));
    bad_ct.scale = 1.0;
    bad_ct.correction_factor = 0;
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &fx.ctx, &bad_ct));
    bad_ct.correction_factor = t;
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &fx.ctx, &bad_ct));
}

test "BGV relinearize reduces size and preserves the message" {
    const allocator = std.testing.allocator;
    const degree = 4096;
    const t: u64 = 65537;
    var fx = try bgvTestFixture(allocator, degree, &.{ 27, 27, 27 }, t);
    defer fx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 6, 5, 4, 3, 2, 1, 0, 9 },
    );
    defer keygen.deinit();

    var message = try plaintext.Plaintext.init(allocator);
    defer message.deinit();
    try message.resize(degree);
    for (message.data, 0..) |*value, i| value.* = (i * 11 + 5) % t;
    message.data[0] = 0;
    message.data[1] = 1;
    message.data[degree - 1] = t - 1;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &fx.ctx, .{ 3, 1, 4, 1, 5, 9, 2, 6 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&message);
    defer ct.deinit();

    var product = try multiply(allocator, &fx.ctx, &ct, &ct);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    const snapshot = try allocator.dupe(u64, product.data);
    defer allocator.free(snapshot);

    var relin_keys = try keygen.createRelinKeys();
    defer relin_keys.deinit();
    var relin = try relinearize(allocator, &fx.ctx, &product, &relin_keys);
    defer relin.deinit();

    try std.testing.expectEqual(@as(usize, 2), relin.size);
    try std.testing.expect(relin.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), relin.scale);
    try std.testing.expectEqual(@as(u64, product.correction_factor), relin.correction_factor);
    try std.testing.expectEqualSlices(u64, &product.parms_id, &relin.parms_id);
    try std.testing.expectEqualSlices(u64, snapshot, product.data);

    const expected = try allocator.alloc(u64, degree);
    defer allocator.free(expected);
    for (0..degree) |c| {
        expected[c] = expectedProductCoefficient(degree, message.data, message.data, c, t);
    }
    var expected_count: usize = degree;
    while (expected_count > 0 and expected[expected_count - 1] == 0) expected_count -= 1;
    expected_count = @max(expected_count, 1);

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &fx.ctx, keygen.secretKey());
    var decrypted = try dec.decrypt(&relin);
    defer decrypted.deinit();
    try std.testing.expectEqual(expected_count, decrypted.coeff_count);
    try std.testing.expectEqualSlices(
        u64,
        expected[0..expected_count],
        decrypted.data[0..expected_count],
    );
    try std.testing.expect(try dec.invariantNoiseBudget(&relin) > 0);
}
