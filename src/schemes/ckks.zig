//! CKKS arithmetic at the scheme level. All operations require NTT-form
//! ciphertexts and the SEAL scale discipline: additions need `are_same_scale`
//! operands, plain operations need matching scales, multiplications multiply
//! scales with a bounds check against the total coefficient modulus.
//!
//! Ported from SEAL 4.7.3 `Evaluator.cpp`'s CKKS paths.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const common = @import("../common.zig");
const context = @import("../context.zig");
const ciphertext = @import("../ciphertext.zig");
const plaintext = @import("../plaintext.zig");
const keys = @import("../keys.zig");
const rlwe = @import("../core/rlwe.zig");
const mod_arith = @import("../core/mod_arith.zig");

pub fn validate(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .ckks) return error.InvalidArgument;
    if (!ct.is_ntt_form) return error.InvalidArgument;
    // SEAL `is_metadata_valid_for` with `allow_pure_key_levels = false`.
    if (level.chain_index > ctx.firstContextData().chain_index) return error.InvalidArgument;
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
    if (!common.areCloseF64(a.scale, b.scale)) return error.InvalidArgument;
    if (a.correction_factor != 1 or b.correction_factor != 1) return error.InvalidArgument;
    return level;
}

fn validatePlain(
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
) errors.Error!void {
    if (!plain.isNttForm()) return error.InvalidArgument;
    if (!common.isPositiveNormal(plain.scale)) return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (plain.coeff_count != cms * degree) return error.InvalidArgument;
    if (plain.data.len < plain.coeff_count) return error.InvalidArgument;
}

fn cloneWithScale(
    allocator: std.mem.Allocator,
    ct: *const ciphertext.Ciphertext,
    scale: f64,
) errors.Error!ciphertext.Ciphertext {
    var result = try ct.clone(allocator);
    errdefer result.deinit();
    result.scale = scale;
    return result;
}

/// Componentwise mod op over every limb of every polynomial. `op` receives
/// (x, y, q) and must return the reduced sum/difference.
fn combine(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
    comptime op: fn (u64, u64, u64) u64,
) errors.Error!ciphertext.Ciphertext {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    const size = @max(a.size, b.size);
    // Zero-extension preserves the implicit zero polynomials of the shorter
    // operand.
    try result.resizeWithShape(size, degree, cms);
    result.parms_id = a.parms_id;
    result.is_ntt_form = true;
    result.scale = a.scale;

    for (0..size) |k| {
        // Beyond an operand's size, its polynomial is implicitly zero.
        const use_a = k < a.size;
        const use_b = k < b.size;
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const out = result.poly(k)[i * degree ..][0..degree];
            const a_block = if (use_a) a.polyConst(k)[i * degree ..][0..degree] else null;
            const b_block = if (use_b) b.polyConst(k)[i * degree ..][0..degree] else null;
            for (0..degree) |c| {
                const x: u64 = if (a_block) |block| block[c] else 0;
                const y: u64 = if (b_block) |block| block[c] else 0;
                out[c] = op(x, y, q);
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
    const level = try validatePair(ctx, a, b);
    return combine(allocator, level, a, b, mod_arith.addMod);
}

pub fn sub(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePair(ctx, a, b);
    return combine(allocator, level, a, b, mod_arith.subMod);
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
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const block = result.poly(k)[i * degree ..][0..degree];
            for (block) |*value| {
                value.* = if (value.* == 0) 0 else q - value.*;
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
    var sum = try cts[0].clone(allocator);
    errdefer sum.deinit();
    for (cts[1..]) |ct| {
        const next = try add(allocator, ctx, &sum, ct);
        sum.deinit();
        sum = next;
    }
    return sum;
}

pub fn addPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    _ = allocator;
    const level = try validate(ctx, ct);
    try validatePlain(level, plain);
    if (!std.mem.eql(u64, &ct.parms_id, &plain.parms_id)) return error.InvalidArgument;
    if (!common.areCloseF64(ct.scale, plain.scale)) return error.InvalidArgument;
    return applyPlain(level, ct, plain, true);
}

pub fn subPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    _ = allocator;
    const level = try validate(ctx, ct);
    try validatePlain(level, plain);
    if (!std.mem.eql(u64, &ct.parms_id, &plain.parms_id)) return error.InvalidArgument;
    if (!common.areCloseF64(ct.scale, plain.scale)) return error.InvalidArgument;
    return applyPlain(level, ct, plain, false);
}

fn applyPlain(
    level: *const context.ContextData,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
    comptime is_add: bool,
) errors.Error!ciphertext.Ciphertext {
    var result = try ct.clone(level.allocator);
    errdefer result.deinit();
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const block = result.poly(0)[i * degree ..][0..degree];
        const plain_block = plain.data[i * degree ..][0..degree];
        for (0..degree) |c| {
            block[c] = if (is_add)
                mod_arith.addMod(block[c], plain_block[c], q)
            else
                mod_arith.subMod(block[c], plain_block[c], q);
        }
    }
    return result;
}

/// SEAL `multiply_plain_ntt` for NTT-form plaintexts: pointwise products and
/// `scale *= plain.scale`.
pub fn multiplyPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (!common.isPositiveNormal(plain.scale)) return error.InvalidArgument;

    // SEAL `multiply_plain_inplace` would transform coefficient-form
    // plaintexts first, but that path always rejects for CKKS:
    // `transform_to_ntt_inplace` requires `is_data_valid_for`, which compares
    // the coefficients against the plain modulus - zero for CKKS - so every
    // non-empty coefficient-form plaintext fails validation. An empty one
    // would transform into an all-zero polynomial and a transparent product,
    // which the reference build rejects via SEAL_THROW_ON_TRANSPARENT_CIPHERTEXT.
    // The port rejects both up front and keeps the NTT-form fast path.
    if (!plain.isNttForm()) {
        return if (plain.coeff_count > 0) error.InvalidArgument else error.InvalidState;
    }

    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (plain.coeff_count != cms * degree) return error.InvalidArgument;
    if (!std.mem.eql(u64, &ct.parms_id, &plain.parms_id)) return error.InvalidArgument;

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    for (0..ct.size) |k| {
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const block = result.poly(k)[i * degree ..][0..degree];
            const plain_block = plain.data[i * degree ..][0..degree];
            for (0..degree) |c| {
                block[c] = mod_arith.multiplyMod(block[c], plain_block[c], q);
            }
        }
    }

    const scale = ct.scale * plain.scale;
    if (!common.isScaleWithinBoundsCkks(scale, level.total_coeff_modulus_bit_count)) {
        return error.InvalidArgument;
    }
    result.scale = scale;
    return result;
}

/// SEAL `is_transparent`: a ciphertext whose every coefficient is zero. The
/// reference build defines SEAL_THROW_ON_TRANSPARENT_CIPHERTEXT, so SEAL
/// throws logic_error for such results; the port maps it to InvalidState.
fn isTransparent(ct: *const ciphertext.Ciphertext) bool {
    for (ct.data) |value| {
        if (value != 0) return false;
    }
    return true;
}

/// SEAL `ckks_multiply`: both operands NTT-form at the same level; the
/// convolution is a per-limb pointwise product accumulation (sizes combine as
/// `s1 + s2 - 1`) and the scales multiply with a bounds check.
pub fn multiply(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    // SEAL `ckks_multiply` checks metadata and parameter match but, unlike
    // addition, does not require equal operand scales.
    const level = try validate(ctx, a);
    _ = try validate(ctx, b);
    if (!std.mem.eql(u64, &a.parms_id, &b.parms_id)) return error.InvalidArgument;
    if (a.correction_factor != 1 or b.correction_factor != 1) return error.InvalidArgument;
    if (a.size < 2 or b.size < 2) return error.InvalidArgument;
    const dest_size = a.size + b.size - 1;
    if (dest_size > limits.max_ciphertext_size) return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    // SEAL multiplies in place over a resized copy of `a`; the port copies
    // `a` into the result and applies the same update order per limb:
    // c2' = c1*d1, tmp = c1*d0, c1' = c0*d1 + tmp, c0' = c0*d0.
    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resizeWithShape(dest_size, degree, cms);
    result.parms_id = a.parms_id;
    result.is_ntt_form = true;
    result.scale = a.scale;
    result.correction_factor = 1;
    @memcpy(result.data[0..a.data.len], a.data);

    const tmp = try allocator.alloc(u64, degree);
    defer allocator.free(tmp);

    if (dest_size == 3) {
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const r0 = result.poly(0)[i * degree ..][0..degree];
            const r1 = result.poly(1)[i * degree ..][0..degree];
            const r2 = result.poly(2)[i * degree ..][0..degree];
            const d0 = b.polyConst(0)[i * degree ..][0..degree];
            const d1 = b.polyConst(1)[i * degree ..][0..degree];
            for (0..degree) |c| {
                r2[c] = mod_arith.multiplyMod(r1[c], d1[c], q);
                tmp[c] = mod_arith.multiplyMod(r1[c], d0[c], q);
                r1[c] = mod_arith.addMod(mod_arith.multiplyMod(r0[c], d1[c], q), tmp[c], q);
                r0[c] = mod_arith.multiplyMod(r0[c], d0[c], q);
            }
        }
    } else {
        for (0..dest_size) |k| {
            const u_start = if (k >= b.size) k - (b.size - 1) else 0;
            const u_end = @min(k, a.size - 1);
            for (0..cms) |i| {
                const q = level.params.coeff_modulus[i].value;
                const dst = result.poly(k)[i * degree ..][0..degree];
                // The copy of `a` occupies the first a.size polys; output
                // polys beyond that start at zero.
                for (0..degree) |c| {
                    var acc: u64 = 0;
                    var u = u_start;
                    while (u <= u_end) : (u += 1) {
                        const v = k - u;
                        const au = a.polyConst(u)[i * degree + c];
                        const bv = b.polyConst(v)[i * degree + c];
                        acc = mod_arith.addMod(acc, mod_arith.multiplyMod(au, bv, q), q);
                    }
                    dst[c] = acc;
                }
            }
        }
    }

    const scale = a.scale * b.scale;
    if (!common.isScaleWithinBoundsCkks(scale, level.total_coeff_modulus_bit_count)) {
        return error.InvalidArgument;
    }
    result.scale = scale;
    if (isTransparent(&result)) return error.InvalidState;
    return result;
}

/// SEAL `ckks_square`: for size-2 ciphertexts the dedicated path computes
/// (c1^2, 2*c0*c1, c0^2), which is byte-identical to the convolution in
/// `multiply`; other sizes take SEAL's multiply fallback.
pub fn square(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    return multiply(allocator, ctx, a, a);
}

/// CKKS relinearization: key-switch every component above the first two into
/// components 0 and 1, then resize to two. The scale is left untouched.
pub fn relinearize(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    relin_keys: *const keys.RelinKeys,
) errors.Error!ciphertext.Ciphertext {
    _ = try validate(ctx, ct);
    if (ct.size < 3) return error.InvalidArgument;
    if (!std.mem.eql(u64, &relin_keys.inner.parms_id, &ctx.keyParmsId())) {
        return error.InvalidKey;
    }

    var current = try ct.clone(allocator);
    errdefer current.deinit();
    while (current.size > 2) {
        const key_power = current.size - 1;
        const key_index = key_power - 2;
        if (key_index >= relin_keys.inner.keys.len) return error.InvalidKey;
        const next = try rlwe.keySwitch(allocator, ctx, &current, &relin_keys.inner, key_index);
        current.deinit();
        current = next;
    }
    if (isTransparent(&current)) return error.InvalidState;
    return current;
}
