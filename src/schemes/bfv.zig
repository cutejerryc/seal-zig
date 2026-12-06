//! BFV arithmetic at the scheme level: ciphertext addition, subtraction,
//! negation, BEHZ multiplication/square, and relinearization.
//!
//! Multiplication follows SEAL `Evaluator::bfv_multiply`: lift both inputs to
//! `q U Bsk U {m_tilde}`, drop the extra multiples of `q`, tensor-multiply in
//! NTT form (Montgomery form, as in SEAL's default build), then run the
//! inverse-NTT / multiply-by-t / fast-floor / Shenoy-Kumaresan pipeline.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const context = @import("../context.zig");
const ciphertext = @import("../ciphertext.zig");
const plaintext = @import("../plaintext.zig");
const keys = @import("../keys.zig");
const ntt = @import("../core/ntt.zig");
const views = @import("../core/views.zig");
const rlwe = @import("../core/rlwe.zig");
const mod_arith = @import("../core/mod_arith.zig");

fn validate(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .bfv) return error.InvalidArgument;
    if (ct.size < 2 or ct.size > limits.max_ciphertext_size) return error.InvalidArgument;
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
    if (a.is_ntt_form != b.is_ntt_form) return error.InvalidArgument;
    if (a.scale != b.scale or a.correction_factor != b.correction_factor) {
        return error.InvalidArgument;
    }
    return level;
}

pub fn add(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePair(ctx, a, b);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const dest_size = @max(a.size, b.size);

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, a.parms_id, dest_size);
    result.is_ntt_form = a.is_ntt_form;
    result.scale = a.scale;
    result.correction_factor = a.correction_factor;

    for (0..dest_size) |k| {
        const dst = result.poly(k);
        if (k < a.size and k < b.size) {
            const ap = a.polyConst(k);
            const bp = b.polyConst(k);
            for (0..cms) |i| {
                const q = level.params.coeff_modulus[i].value;
                for (0..degree) |c| {
                    const index = i * degree + c;
                    dst[index] = mod_arith.addMod(ap[index], bp[index], q);
                }
            }
        } else if (k < a.size) {
            @memcpy(dst, a.polyConst(k));
        } else {
            @memcpy(dst, b.polyConst(k));
        }
    }
    return result;
}

pub fn sub(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePair(ctx, a, b);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const dest_size = @max(a.size, b.size);

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, a.parms_id, dest_size);
    result.is_ntt_form = a.is_ntt_form;
    result.scale = a.scale;
    result.correction_factor = a.correction_factor;

    for (0..dest_size) |k| {
        const dst = result.poly(k);
        if (k < a.size and k < b.size) {
            const ap = a.polyConst(k);
            const bp = b.polyConst(k);
            for (0..cms) |i| {
                const q = level.params.coeff_modulus[i].value;
                for (0..degree) |c| {
                    const index = i * degree + c;
                    dst[index] = mod_arith.subMod(ap[index], bp[index], q);
                }
            }
        } else if (k < a.size) {
            @memcpy(dst, a.polyConst(k));
        } else {
            const bp = b.polyConst(k);
            for (0..cms) |i| {
                const q = level.params.coeff_modulus[i].value;
                for (0..degree) |c| {
                    const index = i * degree + c;
                    dst[index] = mod_arith.negateMod(bp[index], q);
                }
            }
        }
    }
    return result;
}

pub fn negate(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, a);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, a.parms_id, a.size);
    result.is_ntt_form = a.is_ntt_form;
    result.scale = a.scale;
    result.correction_factor = a.correction_factor;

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

fn montgomeryReduce(product: u128, modulus: u64, inv_neg: u64) u64 {
    const m: u64 = @as(u64, @truncate(product)) *% inv_neg;
    const t: u128 = (product + @as(u128, m) * @as(u128, modulus)) >> 64;
    const value: u64 = @intCast(t);
    return if (value >= modulus) value - modulus else value;
}

fn inverseMod2_64(value: u64) u64 {
    var inverse: u64 = 1;
    for (0..6) |_| {
        inverse *%= 2 -% value *% inverse;
    }
    return inverse;
}

fn tensorProduct(
    out: []u64,
    a: []const u64,
    a_size: usize,
    b: []const u64,
    b_size: usize,
    coeffs: usize,
    base_size: usize,
    moduli: []const u64,
) void {
    var inv_negs_buf: [limits.max_coeff_mod_count]u64 = undefined;
    for (moduli, 0..) |q, i| inv_negs_buf[i] = 0 -% inverseMod2_64(q);
    const inv_neg = inv_negs_buf[0..base_size];

    for (0..a_size + b_size - 1) |k| {
        const i_start = if (k >= b_size) k - (b_size - 1) else 0;
        const i_end = @min(k, a_size - 1);
        for (0..base_size) |j| {
            const q = moduli[j];
            for (0..coeffs) |c| {
                var acc: u64 = 0;
                var i = i_start;
                while (i <= i_end) : (i += 1) {
                    const j2 = k - i;
                    const av = a[(i * base_size + j) * coeffs + c];
                    const bv = b[(j2 * base_size + j) * coeffs + c];
                    const product = @as(u128, av) * @as(u128, bv);
                    const reduced = montgomeryReduce(product, q, inv_neg[j]);
                    acc = mod_arith.addMod(acc, reduced, q);
                }
                out[(k * base_size + j) * coeffs + c] = acc;
            }
        }
    }
}

fn prepareInput(
    level: *const context.ContextData,
    ct: *const ciphertext.Ciphertext,
    q_buf: []u64,
    bsk_buf: []u64,
    q_size: usize,
    bsk_size: usize,
    degree: usize,
) errors.Error!void {
    const tool = &level.rns_tool;
    for (0..ct.size) |i| {
        const q_poly = q_buf[i * q_size * degree ..][0 .. q_size * degree];
        @memcpy(q_poly, ct.polyConst(i));
        for (0..q_size) |j| {
            ntt.forward(&level.ntt_tables[j], q_poly[j * degree ..][0..degree]);
        }

        const b_poly = bsk_buf[i * bsk_size * degree ..][0 .. bsk_size * degree];
        // SEAL converts the coefficient-form input to Bsk, not the NTT image;
        // `fastbconvMTildeSmMrq` only reads its input.
        const coeff_view = try views.RnsView.init(@constCast(ct.polyConst(i)), degree);
        const b_view = try views.RnsView.init(b_poly, degree);
        tool.fastbconvMTildeSmMrq(coeff_view, b_view, true);
        for (0..bsk_size) |j| {
            const q = tool.baseBsk().at(j);
            const block = b_poly[j * degree ..][0..degree];
            for (block) |*value| {
                while (value.* >= q) value.* -= q;
            }
            ntt.forward(&tool.baseBskNttTables()[j], block);
        }
    }
}

pub fn multiply(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
    b: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validatePair(ctx, a, b);
    if (a.is_ntt_form) return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;
    const q_size = level.params.coeff_modulus.len;
    const bsk_size = level.rns_tool.baseBsk().size();
    const dest_size = a.size + b.size - 1;
    if (dest_size > limits.max_ciphertext_size) return error.InvalidArgument;

    const a_q = try allocator.alloc(u64, a.size * q_size * degree);
    defer allocator.free(a_q);
    const a_bsk = try allocator.alloc(u64, a.size * bsk_size * degree);
    defer allocator.free(a_bsk);
    const b_q = try allocator.alloc(u64, b.size * q_size * degree);
    defer allocator.free(b_q);
    const b_bsk = try allocator.alloc(u64, b.size * bsk_size * degree);
    defer allocator.free(b_bsk);

    try prepareInput(level, a, a_q, a_bsk, q_size, bsk_size, degree);
    try prepareInput(level, b, b_q, b_bsk, q_size, bsk_size, degree);

    const t_q = try allocator.alloc(u64, dest_size * q_size * degree);
    defer allocator.free(t_q);
    const t_bsk = try allocator.alloc(u64, dest_size * bsk_size * degree);
    defer allocator.free(t_bsk);

    var q_moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    for (level.params.coeff_modulus, 0..) |m, i| q_moduli_buf[i] = m.value;
    var bsk_moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    for (0..bsk_size) |i| bsk_moduli_buf[i] = level.rns_tool.baseBsk().at(i);

    tensorProduct(t_q, a_q, a.size, b_q, b.size, degree, q_size, q_moduli_buf[0..q_size]);
    tensorProduct(t_bsk, a_bsk, a.size, b_bsk, b.size, degree, bsk_size, bsk_moduli_buf[0..bsk_size]);

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, a.parms_id, dest_size);
    result.is_ntt_form = false;
    result.scale = a.scale;
    result.correction_factor = a.correction_factor;

    for (0..dest_size) |k| {
        const q_view = try views.RnsView.init(t_q[k * q_size * degree ..][0 .. q_size * degree], degree);
        const bsk_view = try views.RnsView.init(t_bsk[k * bsk_size * degree ..][0 .. bsk_size * degree], degree);
        const out_view = try views.RnsView.init(result.poly(k), degree);
        level.rns_tool.inverseNttMultiplyTFastFloorFastbconvSk(
            q_view,
            bsk_view,
            level.ntt_tables,
            true,
            out_view,
        );
    }
    return result;
}

pub fn square(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    a: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    return multiply(allocator, ctx, a, a);
}

pub fn relinearize(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    relin_keys: *const keys.RelinKeys,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    _ = level;
    if (ct.is_ntt_form or ct.size < 3) return error.InvalidArgument;
    if (!std.mem.eql(u64, &ct.parms_id, &ctx.firstParmsId())) return error.InvalidArgument;
    if (!std.mem.eql(u64, &relin_keys.inner.parms_id, &ctx.keyParmsId())) {
        return error.InvalidKey;
    }

    var current = try ct.clone(allocator);
    errdefer current.deinit();
    while (current.size > 2) {
        const key_power = current.size - 1;
        if (key_power < 2) return error.InvalidKey;
        const key_index = key_power - 2;
        if (key_index >= relin_keys.inner.keys.len) return error.InvalidKey;
        const next = try rlwe.keySwitch(allocator, ctx, &current, &relin_keys.inner, key_index);
        current.deinit();
        current = next;
    }
    return current;
}

fn liftPlaintext(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
) errors.Error![]u64 {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    const threshold = level.plain_upper_half_threshold;
    const out = try allocator.alloc(u64, cms * degree);
    errdefer allocator.free(out);
    @memset(out, 0);

    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const t_mod_q = t % q;
        for (0..plain.coeff_count) |c| {
            const m = plain.data[c];
            var value = m % q;
            if (m >= threshold) value = mod_arith.subMod(value, t_mod_q, q);
            out[i * degree + c] = value;
        }
    }
    return out;
}

fn plainAddSub(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
    subtract: bool,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (ct.is_ntt_form or plain.isNttForm()) return error.InvalidArgument;
    if (plain.coeff_count > level.params.poly_modulus_degree) return error.InvalidArgument;

    var result = try ct.clone(allocator);
    errdefer result.deinit();

    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    if (t < 2) return error.InvalidArgument;
    const q_mod_t = level.coeff_modulus_mod_plain_modulus;
    const upper = level.plain_upper_half_threshold;

    for (0..plain.coeff_count) |c| {
        const m = plain.data[c];
        const numerator = @as(u128, m) * @as(u128, q_mod_t) + @as(u128, upper);
        const fix: u64 = @truncate(numerator / t);
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const scaled = mod_arith.addMod(
                mod_arith.multiplyMod(m % q, level.coeff_div_plain_modulus[i], q),
                fix % q,
                q,
            );
            const c0 = result.poly(0);
            c0[i * degree + c] = if (subtract)
                mod_arith.subMod(c0[i * degree + c], scaled, q)
            else
                mod_arith.addMod(c0[i * degree + c], scaled, q);
        }
    }
    return result;
}

pub fn addPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    return plainAddSub(allocator, ctx, ct, plain, false);
}

pub fn subPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    return plainAddSub(allocator, ctx, ct, plain, true);
}

pub fn multiplyPlain(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    plain: *const plaintext.Plaintext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    const plain_ntt = plain.isNttForm();
    if (plain_ntt) {
        if (!std.mem.eql(u64, &plain.parms_id, &ct.parms_id)) return error.InvalidArgument;
        if (plain.coeff_count != degree * cms) return error.InvalidArgument;
    } else if (plain.coeff_count > degree) {
        return error.InvalidArgument;
    }

    const ct_ntt = ct.is_ntt_form;
    var result = try ct.clone(allocator);
    errdefer result.deinit();

    var lifted: ?[]u64 = null;
    defer if (lifted) |values| allocator.free(values);
    const plain_rns: []const u64 = if (plain_ntt) plain.data else blk: {
        const values = try liftPlaintext(allocator, level, plain);
        for (0..cms) |i| {
            ntt.forward(&level.ntt_tables[i], values[i * degree ..][0..degree]);
        }
        lifted = values;
        break :blk values;
    };

    for (0..result.size) |k| {
        const poly = result.poly(k);
        if (!ct_ntt) {
            for (0..cms) |i| ntt.forward(&level.ntt_tables[i], poly[i * degree ..][0..degree]);
        }
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const block = poly[i * degree ..][0..degree];
            const plain_block = plain_rns[i * degree ..][0..degree];
            for (0..degree) |c| {
                block[c] = mod_arith.multiplyMod(block[c], plain_block[c], q);
            }
        }
        if (!ct_ntt) {
            for (0..cms) |i| ntt.inverse(&level.ntt_tables[i], poly[i * degree ..][0..degree]);
        }
    }

    if (ct_ntt or plain_ntt) result.scale = ct.scale * plain.scale;
    return result;
}

pub fn transformToNtt(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (ct.is_ntt_form) return error.InvalidState;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    for (0..result.size) |k| {
        const poly = result.poly(k);
        for (0..cms) |i| ntt.forward(&level.ntt_tables[i], poly[i * degree ..][0..degree]);
    }
    result.is_ntt_form = true;
    return result;
}

pub fn transformFromNtt(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (!ct.is_ntt_form) return error.InvalidState;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    for (0..result.size) |k| {
        const poly = result.poly(k);
        for (0..cms) |i| ntt.inverse(&level.ntt_tables[i], poly[i * degree ..][0..degree]);
    }
    result.is_ntt_form = false;
    return result;
}

pub fn modSwitchToNext(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (ct.is_ntt_form) return error.InvalidArgument;
    if (std.mem.eql(u64, &ct.parms_id, &ctx.lastParmsId())) return error.InvalidArgument;
    const next = ctx.nextContextData(ct.parms_id) orelse return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, next.parms_id, ct.size);
    result.is_ntt_form = false;
    result.scale = 1.0;
    result.correction_factor = 1;

    for (0..ct.size) |k| {
        level.rns_tool.divideAndRoundQLast(
            try views.RnsView.init(@constCast(ct.polyConst(k)), degree),
            try views.RnsView.init(result.poly(k), degree),
        );
    }
    return result;
}

test "BFV square and relinearize" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(8192);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 8192, &.{ 50, 50, 50 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var plain = try @import("../plaintext.zig").Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(1);
    plain.data[0] = 5;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var squared = try square(allocator, &ctx, &ct);
    defer squared.deinit();
    try std.testing.expectEqual(@as(usize, 3), squared.size);

    var relin = try keygen.createRelinKeys();
    defer relin.deinit();
    var reduced = try relinearize(allocator, &ctx, &squared, &relin);
    defer reduced.deinit();

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());
    var result = try dec.decrypt(&reduced);
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 1), result.coeff_count);
    try std.testing.expectEqual(@as(u64, 25), result.data[0]);
}

test "BFV add/sub/negate" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var plain = try @import("../plaintext.zig").Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(8);
    plain.data[0] = 5;
    plain.data[1] = 7;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var sum = try add(allocator, &ctx, &ct, &ct);
    defer sum.deinit();
    var diff = try sub(allocator, &ctx, &ct, &ct);
    defer diff.deinit();
    var neg = try negate(allocator, &ctx, &ct);
    defer neg.deinit();

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());
    var sum_plain = try dec.decrypt(&sum);
    defer sum_plain.deinit();
    try std.testing.expectEqual(@as(u64, 10), sum_plain.data[0]);
    try std.testing.expectEqual(@as(u64, 14), sum_plain.data[1]);

    var diff_plain = try dec.decrypt(&diff);
    defer diff_plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), diff_plain.coeff_count);
    try std.testing.expectEqual(@as(u64, 0), diff_plain.data[0]);

    var neg_plain = try dec.decrypt(&neg);
    defer neg_plain.deinit();
    try std.testing.expectEqual((65537 - 5) % 65537, neg_plain.data[0]);
    try std.testing.expectEqual((65537 - 7) % 65537, neg_plain.data[1]);
}

test "BFV add/sub/multiply plaintext" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(3);
    plain.data[0] = 3;
    plain.data[1] = 5;
    plain.data[2] = 7;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());

    var sum = try addPlain(allocator, &ctx, &ct, &plain);
    defer sum.deinit();
    var sum_plain = try dec.decrypt(&sum);
    defer sum_plain.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 6, 10, 14 }, sum_plain.data);

    var diff = try subPlain(allocator, &ctx, &ct, &plain);
    defer diff.deinit();
    var diff_plain = try dec.decrypt(&diff);
    defer diff_plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), diff_plain.coeff_count);
    try std.testing.expectEqual(@as(u64, 0), diff_plain.data[0]);

    var five = try plaintext.Plaintext.init(allocator);
    defer five.deinit();
    try five.resize(1);
    five.data[0] = 5;

    var product = try multiplyPlain(allocator, &ctx, &ct, &five);
    defer product.deinit();
    var product_plain = try dec.decrypt(&product);
    defer product_plain.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 15, 25, 35 }, product_plain.data);

    // Multiplication is negacyclic polynomial multiplication: p(x) * x shifts
    // the coefficients of p.
    var monomial = try plaintext.Plaintext.init(allocator);
    defer monomial.deinit();
    try monomial.resize(2);
    monomial.data[1] = 1;
    var shifted = try multiplyPlain(allocator, &ctx, &ct, &monomial);
    defer shifted.deinit();
    var shifted_plain = try dec.decrypt(&shifted);
    defer shifted_plain.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 0, 3, 5, 7 }, shifted_plain.data);
}

test "BFV NTT transforms roundtrip" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(3);
    plain.data[0] = 3;
    plain.data[1] = 5;
    plain.data[2] = 7;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var ntt_ct = try transformToNtt(allocator, &ctx, &ct);
    defer ntt_ct.deinit();
    try std.testing.expect(ntt_ct.is_ntt_form);

    var back = try transformFromNtt(allocator, &ctx, &ntt_ct);
    defer back.deinit();
    try std.testing.expect(!back.is_ntt_form);
    try std.testing.expectEqualSlices(u64, ct.data, back.data);

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());
    var original = try dec.decrypt(&ct);
    defer original.deinit();
    var roundtrip = try dec.decrypt(&back);
    defer roundtrip.deinit();
    try std.testing.expectEqualSlices(u64, original.data, roundtrip.data);

    try std.testing.expectError(error.InvalidState, transformToNtt(allocator, &ctx, &ntt_ct));
    try std.testing.expectError(error.InvalidState, transformFromNtt(allocator, &ctx, &ct));

    // NTT-form ciphertext times NTT-form plaintext: p(x) * 5.
    const level = ctx.getContextData(ct.parms_id).?;
    const degree = ct.poly_modulus_degree;
    const cms = ct.coeff_modulus_size;

    var five = try plaintext.Plaintext.init(allocator);
    defer five.deinit();
    try five.resize(1);
    five.data[0] = 5;

    var five_ntt = try plaintext.Plaintext.init(allocator);
    defer five_ntt.deinit();
    five_ntt.parms_id = ct.parms_id;
    five_ntt.coeff_count = degree * cms;
    five_ntt.data = try allocator.realloc(five_ntt.data, five_ntt.coeff_count);
    @memset(five_ntt.data, 0);
    const lifted = try liftPlaintext(allocator, level, &five);
    defer allocator.free(lifted);
    @memcpy(five_ntt.data, lifted);
    for (0..cms) |i| {
        ntt.forward(&level.ntt_tables[i], five_ntt.data[i * degree ..][0..degree]);
    }

    var ntt_product = try multiplyPlain(allocator, &ctx, &ntt_ct, &five_ntt);
    defer ntt_product.deinit();
    try std.testing.expect(ntt_product.is_ntt_form);
    var ntt_product_coeff = try transformFromNtt(allocator, &ctx, &ntt_product);
    defer ntt_product_coeff.deinit();
    var ntt_product_plain = try dec.decrypt(&ntt_product_coeff);
    defer ntt_product_plain.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 15, 25, 35 }, ntt_product_plain.data);
}

test "BFV mod switch to next drops a level" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(3);
    plain.data[0] = 5;
    plain.data[1] = 7;
    plain.data[2] = 9;

    // Encrypt at the key level, as the public-key encryptor does before
    // switching down to the first data level.
    var key_level_ct = try rlwe.encryptZeroSymmetric(
        allocator,
        &ctx,
        ctx.keyParmsId(),
        false,
        keygen.secretKey(),
        .{ 2, 4, 6, 8, 10, 12, 14, 16 },
    );
    defer key_level_ct.deinit();
    var marked = try addPlain(allocator, &ctx, &key_level_ct, &plain);
    defer marked.deinit();
    try std.testing.expectEqual(@as(usize, 2), marked.coeff_modulus_size);

    var switched = try modSwitchToNext(allocator, &ctx, &marked);
    defer switched.deinit();
    const first = ctx.firstParmsId();
    try std.testing.expect(std.mem.eql(u64, &first, &switched.parms_id));
    try std.testing.expectEqual(@as(usize, 1), switched.coeff_modulus_size);
    try std.testing.expect(!switched.is_ntt_form);

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());
    var result = try dec.decrypt(&switched);
    defer result.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 5, 7, 9 }, result.data);

    // The first data level is the last level in a two-modulus context.
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &ctx, &switched));

    var ntt_ct = try transformToNtt(allocator, &ctx, &marked);
    defer ntt_ct.deinit();
    try std.testing.expectError(error.InvalidArgument, modSwitchToNext(allocator, &ctx, &ntt_ct));
}
