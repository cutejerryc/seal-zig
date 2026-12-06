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
