//! Scheme-dispatching `Evaluator` facade over `schemes/bfv.zig` and
//! `schemes/bgv.zig`. P1 exposes the non-inplace BFV arithmetic operations;
//! P2 adds the inplace family and the BGV scheme.

const std = @import("std");
const errors = @import("errors.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const plaintext = @import("plaintext.zig");
const keys = @import("keys.zig");
const bfv = @import("schemes/bfv.zig");
const bgv = @import("schemes/bgv.zig");
const ntt_form = @import("schemes/ntt_form.zig");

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
};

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
