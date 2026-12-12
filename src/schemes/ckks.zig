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
const mod_arith = @import("../core/mod_arith.zig");

pub fn validate(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .ckks) return error.InvalidArgument;
    if (!ct.is_ntt_form) return error.InvalidArgument;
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
