//! Scheme-dispatching `Evaluator` facade over `schemes/bfv.zig` and
//! `schemes/bgv.zig`. P1 exposes the non-inplace BFV arithmetic operations;
//! P2 adds the inplace family and the BGV scheme.

const std = @import("std");
const errors = @import("errors.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const plaintext = @import("plaintext.zig");
const keys = @import("keys.zig");
const common = @import("common.zig");
const bfv = @import("schemes/bfv.zig");
const bgv = @import("schemes/bgv.zig");
const ckks = @import("schemes/ckks.zig");
const ntt_form = @import("schemes/ntt_form.zig");
const rlwe = @import("core/rlwe.zig");
const mod_arith = @import("core/mod_arith.zig");

pub const Evaluator = struct {
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,

    pub fn init(allocator: std.mem.Allocator, ctx: *const context.SealContext) Evaluator {
        return .{ .allocator = allocator, .ctx = ctx };
    }

    pub fn deinit(self: *Evaluator) void {
        self.* = undefined;
    }

    fn scheme(self: *const Evaluator) errors.Error!@import("params.zig").Scheme {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        return self.ctx.keyContextData().params.scheme;
    }

    pub fn add(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
        b: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.add(self.allocator, self.ctx, a, b),
            .bgv => bgv.add(self.allocator, self.ctx, a, b),
            .ckks => ckks.add(self.allocator, self.ctx, a, b),
            else => error.InvalidArgument,
        };
    }

    pub fn sub(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
        b: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.sub(self.allocator, self.ctx, a, b),
            .bgv => bgv.sub(self.allocator, self.ctx, a, b),
            .ckks => ckks.sub(self.allocator, self.ctx, a, b),
            else => error.InvalidArgument,
        };
    }

    pub fn negate(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.negate(self.allocator, self.ctx, a),
            .bgv => bgv.negate(self.allocator, self.ctx, a),
            .ckks => ckks.negate(self.allocator, self.ctx, a),
            else => error.InvalidArgument,
        };
    }

    pub fn addMany(
        self: *const Evaluator,
        cts: []const *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        if (cts.len == 0) return error.InvalidArgument;
        return switch (try self.scheme()) {
            .bfv => bfv.addMany(self.allocator, self.ctx, cts),
            .bgv => bgv.addMany(self.allocator, self.ctx, cts),
            .ckks => ckks.addMany(self.allocator, self.ctx, cts),
            else => error.InvalidArgument,
        };
    }

    pub fn multiply(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
        b: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.multiply(self.allocator, self.ctx, a, b),
            .bgv => bgv.multiply(self.allocator, self.ctx, a, b),
            .ckks => ckks.multiply(self.allocator, self.ctx, a, b),
            else => error.InvalidArgument,
        };
    }

    pub fn square(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.square(self.allocator, self.ctx, a),
            .bgv => bgv.square(self.allocator, self.ctx, a),
            .ckks => ckks.square(self.allocator, self.ctx, a),
            else => error.InvalidArgument,
        };
    }

    pub fn relinearize(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        relin_keys: *const keys.RelinKeys,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.relinearize(self.allocator, self.ctx, ct, relin_keys),
            .bgv => bgv.relinearize(self.allocator, self.ctx, ct, relin_keys),
            .ckks => ckks.relinearize(self.allocator, self.ctx, ct, relin_keys),
            else => error.InvalidArgument,
        };
    }

    pub fn addPlain(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.addPlain(self.allocator, self.ctx, ct, plain),
            .bgv => bgv.addPlain(self.allocator, self.ctx, ct, plain),
            .ckks => ckks.addPlain(self.allocator, self.ctx, ct, plain),
            else => error.InvalidArgument,
        };
    }

    pub fn subPlain(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.subPlain(self.allocator, self.ctx, ct, plain),
            .bgv => bgv.subPlain(self.allocator, self.ctx, ct, plain),
            .ckks => ckks.subPlain(self.allocator, self.ctx, ct, plain),
            else => error.InvalidArgument,
        };
    }

    pub fn multiplyPlain(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.multiplyPlain(self.allocator, self.ctx, ct, plain),
            .bgv => bgv.multiplyPlain(self.allocator, self.ctx, ct, plain),
            .ckks => ckks.multiplyPlain(self.allocator, self.ctx, ct, plain),
            else => error.InvalidArgument,
        };
    }

    pub fn transformToNtt(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return ntt_form.transformToNtt(self.allocator, self.ctx, ct);
    }

    pub fn transformFromNtt(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return ntt_form.transformFromNtt(self.allocator, self.ctx, ct);
    }

    pub fn modSwitchToNext(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return switch (try self.scheme()) {
            .bfv => bfv.modSwitchToNext(self.allocator, self.ctx, ct),
            .bgv => bgv.modSwitchToNext(self.allocator, self.ctx, ct),
            else => error.InvalidArgument,
        };
    }

    /// SEAL `Evaluator::apply_galois`: permutes a size-2 ciphertext by the
    /// automorphism `X -> X^elt` (coefficient form for BFV, NTT form for BGV)
    /// and switches the permuted `c1` back with the matching Galois key,
    /// returning `galois(c0) + keyswitch(galois(c1))`.
    pub fn applyGalois(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        elt: u32,
        gk: *const keys.GaloisKeys,
    ) errors.Error!ciphertext.Ciphertext {
        const level = try validateGalois(self.ctx, ct, elt, gk);
        const kind = level.params.scheme;
        const degree = level.params.poly_modulus_degree;
        const cms = level.params.coeff_modulus.len;
        // SEAL uses the key level's GaloisTool: its permutation tables live
        // there, and every level shares the same degree.
        const tool = &self.ctx.keyContextData().galois_tool;

        const temp_c1 = try self.allocator.alloc(u64, degree * cms);
        defer self.allocator.free(temp_c1);
        const temp_c0 = try self.allocator.alloc(u64, degree * cms);
        defer self.allocator.free(temp_c0);

        const c0 = ct.polyConst(0);
        const c1 = ct.polyConst(1);
        for (0..cms) |l| {
            const q = level.params.coeff_modulus[l].value;
            if (kind == .bfv) {
                try tool.applyGalois(
                    c1[l * degree ..][0..degree],
                    elt,
                    q,
                    temp_c1[l * degree ..][0..degree],
                );
                try tool.applyGalois(
                    c0[l * degree ..][0..degree],
                    elt,
                    q,
                    temp_c0[l * degree ..][0..degree],
                );
            } else {
                try tool.applyGaloisNtt(c1[l * degree ..][0..degree], elt, temp_c1[l * degree ..][0..degree]);
                try tool.applyGaloisNtt(c0[l * degree ..][0..degree], elt, temp_c0[l * degree ..][0..degree]);
            }
        }

        var switched = try rlwe.keySwitchPoly(
            self.allocator,
            self.ctx,
            ct.parms_id,
            temp_c1,
            &gk.inner,
            @intCast(keys.GaloisKeys.getIndex(elt)),
        );
        errdefer switched.deinit();
        switched.scale = 1.0;
        switched.is_ntt_form = ct.is_ntt_form;
        switched.correction_factor = ct.correction_factor;

        const out0 = switched.poly(0);
        for (0..cms) |l| {
            const q = level.params.coeff_modulus[l].value;
            const out = out0[l * degree ..][0..degree];
            for (out, temp_c0[l * degree ..][0..degree]) |*z, x| {
                z.* = mod_arith.addMod(z.*, x, q);
            }
        }
        return switched;
    }

    /// SEAL `Evaluator::rotate_rows`: cyclically rotates the batching row
    /// slots by `steps` (positive left, negative right). `steps == 0` returns
    /// a clone; missing keys are composed through the non-adjacent form of
    /// `steps`.
    pub fn rotateRows(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        steps: i32,
        gk: *const keys.GaloisKeys,
    ) errors.Error!ciphertext.Ciphertext {
        const level = self.ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
        if (!level.qualifiers.using_batching) return error.InvalidArgument;
        if (!std.mem.eql(u64, &gk.inner.parms_id, &self.ctx.keyParmsId())) {
            return error.InvalidArgument;
        }
        if (steps == 0) return ct.clone(self.allocator);
        return self.rotateInternal(ct, steps, gk);
    }

    /// SEAL `Evaluator::rotate_columns`: swaps the two batching rows, i.e.
    /// applies the automorphism `X -> X^(2N-1)`.
    pub fn rotateColumns(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        gk: *const keys.GaloisKeys,
    ) errors.Error!ciphertext.Ciphertext {
        const level = self.ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
        if (!level.qualifiers.using_batching) return error.InvalidArgument;
        const n: u32 = @intCast(level.params.poly_modulus_degree);
        return self.applyGalois(ct, 2 * n - 1, gk);
    }

    /// SEAL `Evaluator::rotate_internal`: applies one rotation step, either
    /// directly with its Galois key or by composing the NAF terms of `steps`.
    fn rotateInternal(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        steps: i32,
        gk: *const keys.GaloisKeys,
    ) errors.Error!ciphertext.Ciphertext {
        const level = self.ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
        const elt = try level.galois_tool.getEltFromStep(steps);
        if (gk.hasKey(elt)) {
            return self.applyGalois(ct, elt, gk);
        }

        const terms = try common.naf(self.allocator, steps);
        defer self.allocator.free(terms);
        // A single NAF term is a power-of-two rotation whose key is missing.
        if (terms.len == 1) return error.InvalidArgument;

        var current = try ct.clone(self.allocator);
        errdefer current.deinit();
        const half: i64 = @intCast(level.params.poly_modulus_degree >> 1);
        for (terms) |term| {
            // A NAF term of magnitude coeff_count / 2 rotates nothing.
            const magnitude = if (term < 0) -term else term;
            if (magnitude == half) continue;
            const step = std.math.cast(i32, term) orelse return error.InvalidArgument;
            const next = try self.rotateInternal(&current, step, gk);
            current.deinit();
            current = next;
        }
        return current;
    }
};

fn validateGalois(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    elt: u32,
    gk: *const keys.GaloisKeys,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    const kind = level.params.scheme;
    if (kind != .bfv and kind != .bgv) return error.InvalidArgument;
    if (ct.size != 2) return error.InvalidArgument;
    if (kind == .bfv and ct.is_ntt_form) return error.InvalidArgument;
    if (kind == .bgv and !ct.is_ntt_form) return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms) {
        return error.InvalidArgument;
    }
    if (ct.data.len != ct.size * degree * cms) return error.InvalidArgument;
    if (!std.mem.eql(u64, &gk.inner.parms_id, &ctx.keyParmsId())) return error.InvalidArgument;
    // Key switching requires a key level distinct from the first data level.
    if (std.mem.eql(u64, &ctx.firstParmsId(), &ctx.keyParmsId())) return error.InvalidArgument;
    const max_elt: u32 = @intCast(2 * degree);
    if ((elt & 1) == 0 or elt >= max_elt) return error.InvalidArgument;
    if (!gk.hasKey(elt)) return error.InvalidArgument;
    return level;
}

test "Evaluator plain operations and transforms" {
    const allocator = std.testing.allocator;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("key_generator.zig").KeyGenerator.init(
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

    var enc = @import("encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var evaluator = Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var dec = @import("decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());

    var sum = try evaluator.addPlain(&ct, &plain);
    defer sum.deinit();
    var sum_plain = try dec.decrypt(&sum);
    defer sum_plain.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 6, 10, 14 }, sum_plain.data);

    var five = try plaintext.Plaintext.init(allocator);
    defer five.deinit();
    try five.resize(1);
    five.data[0] = 5;

    var product = try evaluator.multiplyPlain(&ct, &five);
    defer product.deinit();
    var product_plain = try dec.decrypt(&product);
    defer product_plain.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 15, 25, 35 }, product_plain.data);

    var ntt_ct = try evaluator.transformToNtt(&ct);
    defer ntt_ct.deinit();
    var back = try evaluator.transformFromNtt(&ntt_ct);
    defer back.deinit();
    try std.testing.expectEqualSlices(u64, ct.data, back.data);

    // The first data level is the last level in a two-modulus context.
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&ct));
}

test "Evaluator rejects mismatched levels" {
    const allocator = std.testing.allocator;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var plain = try @import("plaintext.zig").Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(1);

    var enc = @import("encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var first = try enc.encryptSymmetric(&plain);
    defer first.deinit();

    var key_level = try @import("ciphertext.zig").Ciphertext.init(allocator);
    defer key_level.deinit();
    try key_level.resize(&ctx, ctx.keyParmsId(), 2);

    var evaluator = Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    try std.testing.expectError(error.InvalidArgument, evaluator.add(&first, &key_level));
    try std.testing.expectError(error.InvalidArgument, evaluator.multiply(&first, &key_level));
}

test "Evaluator dispatches BGV plaintext arithmetic" {
    const allocator = std.testing.allocator;
    const degree = 1024;
    const t: u64 = 65537;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, degree, &.{27});
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(t);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 5, 3, 1, 4, 9, 2, 6, 8 },
    );
    defer keygen.deinit();
    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    for (plain.data, 0..) |*value, i| value.* = (i * 13 + 5) % t;
    plain.data[degree - 1] = t - 1;

    var enc = @import("encryptor.zig").Encryptor.init(allocator, &ctx, .{ 7, 5, 3, 1, 8, 6, 4, 2 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var evaluator = Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();

    var direct_sum = try bgv.addPlain(allocator, &ctx, &ct, &plain);
    defer direct_sum.deinit();
    var via_sum = try evaluator.addPlain(&ct, &plain);
    defer via_sum.deinit();
    try std.testing.expectEqualSlices(u64, direct_sum.data, via_sum.data);
    try std.testing.expectEqual(direct_sum.correction_factor, via_sum.correction_factor);
    try std.testing.expectEqual(direct_sum.is_ntt_form, via_sum.is_ntt_form);

    var direct_diff = try bgv.subPlain(allocator, &ctx, &ct, &plain);
    defer direct_diff.deinit();
    var via_diff = try evaluator.subPlain(&ct, &plain);
    defer via_diff.deinit();
    try std.testing.expectEqualSlices(u64, direct_diff.data, via_diff.data);
    try std.testing.expectEqual(direct_diff.correction_factor, via_diff.correction_factor);

    var direct_product = try bgv.multiplyPlain(allocator, &ctx, &ct, &plain);
    defer direct_product.deinit();
    var via_product = try evaluator.multiplyPlain(&ct, &plain);
    defer via_product.deinit();
    try std.testing.expectEqualSlices(u64, direct_product.data, via_product.data);
    try std.testing.expectEqual(direct_product.correction_factor, via_product.correction_factor);
    try std.testing.expectEqual(direct_product.size, via_product.size);
}

test "Evaluator dispatches BGV arithmetic" {
    const allocator = std.testing.allocator;
    const degree = 1024;
    const t: u64 = 65537;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, degree, &.{27});
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(t);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 4, 8, 15, 16, 23, 42, 0, 7 },
    );
    defer keygen.deinit();
    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    for (plain.data, 0..) |*value, i| value.* = (i * 17 + 1) % t;
    plain.data[degree - 1] = t - 1;

    var enc = @import("encryptor.zig").Encryptor.init(allocator, &ctx, .{ 9, 8, 7, 6, 5, 4, 3, 2 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var evaluator = Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();

    var direct_sum = try bgv.add(allocator, &ctx, &ct, &ct);
    defer direct_sum.deinit();
    var via_sum = try evaluator.add(&ct, &ct);
    defer via_sum.deinit();
    try std.testing.expectEqualSlices(u64, direct_sum.data, via_sum.data);
    try std.testing.expectEqual(direct_sum.correction_factor, via_sum.correction_factor);
    try std.testing.expectEqual(direct_sum.is_ntt_form, via_sum.is_ntt_form);

    var direct_diff = try bgv.sub(allocator, &ctx, &ct, &direct_sum);
    defer direct_diff.deinit();
    var via_diff = try evaluator.sub(&ct, &via_sum);
    defer via_diff.deinit();
    try std.testing.expectEqualSlices(u64, direct_diff.data, via_diff.data);
    try std.testing.expectEqual(direct_diff.correction_factor, via_diff.correction_factor);

    var direct_neg = try bgv.negate(allocator, &ctx, &ct);
    defer direct_neg.deinit();
    var via_neg = try evaluator.negate(&ct);
    defer via_neg.deinit();
    try std.testing.expectEqualSlices(u64, direct_neg.data, via_neg.data);

    const cts = [_]*const ciphertext.Ciphertext{ &ct, &ct, &ct };
    var direct_many = try bgv.addMany(allocator, &ctx, cts[0..]);
    defer direct_many.deinit();
    var via_many = try evaluator.addMany(cts[0..]);
    defer via_many.deinit();
    try std.testing.expectEqualSlices(u64, direct_many.data, via_many.data);

    const empty = [_]*const ciphertext.Ciphertext{};
    try std.testing.expectError(error.InvalidArgument, evaluator.addMany(empty[0..]));
}

const EvaluatorFixture = struct {
    allocator: std.mem.Allocator,
    parms: *@import("params.zig").EncryptionParameters,
    ctx: *context.SealContext,
    keygen: *@import("key_generator.zig").KeyGenerator,
    encoder: *@import("batchencoder.zig").BatchEncoder,
    evaluator: *Evaluator,
    decryptor: *@import("decryptor.zig").Decryptor,

    fn init(allocator: std.mem.Allocator, scheme: @import("params.zig").Scheme) !EvaluatorFixture {
        const params_mod = @import("params.zig");
        const modulus = @import("modulus.zig");
        var fx: EvaluatorFixture = undefined;
        fx.allocator = allocator;
        fx.parms = try allocator.create(params_mod.EncryptionParameters);
        errdefer allocator.destroy(fx.parms);
        fx.parms.* = try params_mod.EncryptionParameters.init(allocator, scheme);
        errdefer fx.parms.deinit();
        try fx.parms.setPolyModulusDegree(2048);
        const mods = try modulus.CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
        defer allocator.free(mods);
        try fx.parms.setCoeffModulus(mods);
        try fx.parms.setPlainModulus(65537);
        fx.ctx = try allocator.create(context.SealContext);
        errdefer allocator.destroy(fx.ctx);
        fx.ctx.* = try context.SealContext.init(allocator, fx.parms, true, .tc128);

        fx.keygen = try allocator.create(@import("key_generator.zig").KeyGenerator);
        errdefer allocator.destroy(fx.keygen);
        fx.keygen.* = try @import("key_generator.zig").KeyGenerator.init(
            allocator,
            fx.ctx,
            .{ 1, 2, 3, 4, 5, 6, 7, 8 },
        );
        errdefer {
            fx.keygen.deinit();
            allocator.destroy(fx.keygen);
        }
        fx.encoder = try allocator.create(@import("batchencoder.zig").BatchEncoder);
        errdefer allocator.destroy(fx.encoder);
        fx.encoder.* = try @import("batchencoder.zig").BatchEncoder.init(allocator, fx.ctx);
        errdefer {
            fx.encoder.deinit();
            allocator.destroy(fx.encoder);
        }
        fx.evaluator = try allocator.create(Evaluator);
        errdefer allocator.destroy(fx.evaluator);
        fx.evaluator.* = Evaluator.init(allocator, fx.ctx);
        fx.decryptor = try allocator.create(@import("decryptor.zig").Decryptor);
        errdefer allocator.destroy(fx.decryptor);
        fx.decryptor.* = @import("decryptor.zig").Decryptor.init(allocator, fx.ctx, fx.keygen.secretKey());
        return fx;
    }

    fn deinit(self: *EvaluatorFixture) void {
        const allocator = self.allocator;
        self.decryptor.deinit();
        allocator.destroy(self.decryptor);
        allocator.destroy(self.evaluator);
        self.encoder.deinit();
        allocator.destroy(self.encoder);
        self.keygen.deinit();
        allocator.destroy(self.keygen);
        self.ctx.deinit();
        allocator.destroy(self.ctx);
        self.parms.deinit();
        allocator.destroy(self.parms);
        self.* = undefined;
    }
};

fn encryptFixtureValues(
    fx: *EvaluatorFixture,
    values: []const u64,
) !@import("ciphertext.zig").Ciphertext {
    var plain = try fx.encoder.encodeUnsigned(values);
    defer plain.deinit();
    var encryptor = @import("encryptor.zig").Encryptor.init(
        fx.allocator,
        fx.ctx,
        .{ 2, 4, 6, 8, 10, 12, 14, 16 },
    );
    defer encryptor.deinit();
    encryptor.setSecretKey(fx.keygen.secretKey());
    return encryptor.encryptSymmetric(&plain);
}

fn expectRotatedSlots(
    fx: *EvaluatorFixture,
    values: []const u64,
    steps: i32,
    gk: *const keys.GaloisKeys,
) !void {
    const allocator = fx.allocator;
    const slot_count = fx.encoder.slotCount();
    const width = slot_count / 2;

    var ct = try encryptFixtureValues(fx, values);
    defer ct.deinit();
    var rotated = try fx.evaluator.rotateRows(&ct, steps, gk);
    defer rotated.deinit();
    var decrypted = try fx.decryptor.decrypt(&rotated);
    defer decrypted.deinit();
    const decoded = try fx.encoder.decodeUnsigned(&decrypted);
    defer allocator.free(decoded);

    // Both 2-by-(slots/2) matrix rows must equal the input row rotated
    // cyclically by `steps` (positive left, negative right); slots beyond
    // `values.len` encode as zero.
    const expected = try allocator.alloc(u64, slot_count);
    defer allocator.free(expected);
    @memset(expected, 0);
    for (0..2) |row| {
        for (0..width) |i| {
            const column: i64 = @mod(@as(i64, @intCast(i)) + steps, @as(i64, @intCast(width)));
            const source = row * width + @as(usize, @intCast(column));
            expected[row * width + i] = if (source < values.len) values[source] else 0;
        }
    }
    try std.testing.expectEqualSlices(u64, expected, decoded);
    try std.testing.expect((try fx.decryptor.invariantNoiseBudget(&rotated)) > 0);
}

test "Evaluator rotates BFV rows directly and through NAF terms" {
    const allocator = std.testing.allocator;
    var fx = try EvaluatorFixture.init(allocator, .bfv);
    defer fx.deinit();

    var gk = try fx.keygen.createGaloisKeys(&.{ 1, 4, -1 });
    defer gk.deinit();
    const values = [_]u64{ 1, 2, 3, 4, 5, 6, 7, 8 };

    // applyGalois(ct, 3) must equal rotateRows(ct, 1) byte for byte.
    var plain = try fx.encoder.encodeUnsigned(values[0..]);
    defer plain.deinit();
    var encryptor = @import("encryptor.zig").Encryptor.init(
        allocator,
        fx.ctx,
        .{ 2, 4, 6, 8, 10, 12, 14, 16 },
    );
    defer encryptor.deinit();
    encryptor.setSecretKey(fx.keygen.secretKey());
    var ct = try encryptor.encryptSymmetric(&plain);
    defer ct.deinit();

    var rotated = try fx.evaluator.rotateRows(&ct, 1, &gk);
    defer rotated.deinit();
    var galois_ct = try fx.evaluator.applyGalois(&ct, 3, &gk);
    defer galois_ct.deinit();
    const rotated_bytes = try allocator.alloc(u8, rotated.saveSize());
    defer allocator.free(rotated_bytes);
    var writer = sealWriter(rotated_bytes);
    try rotated.save(&writer);
    const galois_bytes = try allocator.alloc(u8, galois_ct.saveSize());
    defer allocator.free(galois_bytes);
    var galois_writer = sealWriter(galois_bytes);
    try galois_ct.save(&galois_writer);
    try std.testing.expectEqualSlices(u8, rotated_bytes, galois_bytes);

    // rotateRows(0) is a clone; steps {4, -1} use their dedicated keys.
    var idle = try fx.evaluator.rotateRows(&ct, 0, &gk);
    defer idle.deinit();
    const ct_bytes = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(ct_bytes);
    var ct_writer = sealWriter(ct_bytes);
    try ct.save(&ct_writer);
    const idle_bytes = try allocator.alloc(u8, idle.saveSize());
    defer allocator.free(idle_bytes);
    var idle_writer = sealWriter(idle_bytes);
    try idle.save(&idle_writer);
    try std.testing.expectEqualSlices(u8, ct_bytes, idle_bytes);

    try expectRotatedSlots(&fx, values[0..], 4, &gk);
    try expectRotatedSlots(&fx, values[0..], -1, &gk);
    // rotateRows(3) composes NAF terms -1 and 4 because no key covers elt 27.
    try expectRotatedSlots(&fx, values[0..], 3, &gk);
}

fn sealWriter(buffer: []u8) @import("serialization.zig").Writer {
    return @import("serialization.zig").Writer.init(buffer);
}

test "Evaluator rotates BGV rows directly and through NAF terms" {
    const allocator = std.testing.allocator;
    var fx = try EvaluatorFixture.init(allocator, .bgv);
    defer fx.deinit();

    var gk = try fx.keygen.createGaloisKeys(&.{ 1, 4, -1 });
    defer gk.deinit();
    const values = [_]u64{ 9, 8, 7, 6, 5, 4, 3, 2 };

    var plain = try fx.encoder.encodeUnsigned(values[0..]);
    defer plain.deinit();
    var encryptor = @import("encryptor.zig").Encryptor.init(
        allocator,
        fx.ctx,
        .{ 2, 4, 6, 8, 10, 12, 14, 16 },
    );
    defer encryptor.deinit();
    encryptor.setSecretKey(fx.keygen.secretKey());
    var ct = try encryptor.encryptSymmetric(&plain);
    defer ct.deinit();
    try std.testing.expect(ct.is_ntt_form);

    var rotated = try fx.evaluator.rotateRows(&ct, 1, &gk);
    defer rotated.deinit();
    var galois_ct = try fx.evaluator.applyGalois(&ct, 3, &gk);
    defer galois_ct.deinit();
    try std.testing.expect(rotated.is_ntt_form);
    try std.testing.expectEqual(ct.correction_factor, rotated.correction_factor);
    // rotateRows(1) applies elt 3, so both paths must agree on every byte;
    // c1 is the key-switched permutation, not a bare permutation of ct's c1.
    try std.testing.expectEqualSlices(u64, rotated.data, galois_ct.data);

    try expectRotatedSlots(&fx, values[0..], 4, &gk);
    try expectRotatedSlots(&fx, values[0..], -1, &gk);
    try expectRotatedSlots(&fx, values[0..], 3, &gk);
}

test "Evaluator rotations reject invalid inputs" {
    const allocator = std.testing.allocator;
    var fx = try EvaluatorFixture.init(allocator, .bfv);
    defer fx.deinit();

    var gk = try fx.keygen.createGaloisKeys(&.{1});
    defer gk.deinit();

    const values = [_]u64{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var plain = try fx.encoder.encodeUnsigned(values[0..]);
    defer plain.deinit();
    var encryptor = @import("encryptor.zig").Encryptor.init(
        allocator,
        fx.ctx,
        .{ 2, 4, 6, 8, 10, 12, 14, 16 },
    );
    defer encryptor.deinit();
    encryptor.setSecretKey(fx.keygen.secretKey());
    var ct = try encryptor.encryptSymmetric(&plain);
    defer ct.deinit();

    // |steps| >= N/2 has no Galois element.
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateRows(&ct, 1024, &gk));
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateRows(&ct, -1024, &gk));
    // A power-of-two rotation without its key fails; elt 9 is not generated.
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateRows(&ct, 2, &gk));
    // Even and out-of-range elements are rejected before key lookup.
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.applyGalois(&ct, 2, &gk));
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.applyGalois(&ct, 4096, &gk));

    // Galois keys must belong to the context's key level.
    var unkeyed = try keys.GaloisKeys.init(allocator);
    defer unkeyed.deinit();
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateRows(&ct, 1, &unkeyed));
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.applyGalois(&ct, 3, &unkeyed));

    // Size-3 ciphertexts and NTT-form BFV ciphertexts are rejected.
    var wide = try ct.clone(allocator);
    defer wide.deinit();
    try wide.resize(fx.ctx, ct.parms_id, 3);
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateRows(&wide, 1, &gk));
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.applyGalois(&wide, 3, &gk));

    var ntt_ct = try fx.evaluator.transformToNtt(&ct);
    defer ntt_ct.deinit();
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateRows(&ntt_ct, 1, &gk));
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.applyGalois(&ntt_ct, 3, &gk));

    // Columns swap requires batching too.
    try std.testing.expectError(error.InvalidArgument, fx.evaluator.rotateColumns(&ntt_ct, &gk));
}

test "Evaluator rotations require batching parameters" {
    const allocator = std.testing.allocator;
    const params_mod = @import("params.zig");
    const modulus = @import("modulus.zig");

    // t = 257 admits no 2N-th primitive root, so batching is unavailable.
    var parms = try params_mod.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try modulus.CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(257);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    try std.testing.expect(!ctx.firstContextData().qualifiers.using_batching);

    var keygen = try @import("key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var gk = try keygen.createGaloisKeys(&.{1});
    defer gk.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(8);
    for (plain.data, 0..) |*value, i| value.* = i + 1;

    var encryptor = @import("encryptor.zig").Encryptor.init(
        allocator,
        &ctx,
        .{ 2, 4, 6, 8, 10, 12, 14, 16 },
    );
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var ct = try encryptor.encryptSymmetric(&plain);
    defer ct.deinit();

    var evaluator = Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    try std.testing.expectError(error.InvalidArgument, evaluator.rotateRows(&ct, 1, &gk));
    try std.testing.expectError(error.InvalidArgument, evaluator.rotateColumns(&ct, &gk));
    // steps == 0 still validates batching first.
    try std.testing.expectError(error.InvalidArgument, evaluator.rotateRows(&ct, 0, &gk));
}
