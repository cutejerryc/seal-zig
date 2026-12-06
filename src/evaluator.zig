//! Thin BFV `Evaluator` facade over `schemes/bfv.zig`. P1 exposes the
//! non-inplace arithmetic operations; P2 adds the inplace family and other
//! schemes.

const std = @import("std");
const errors = @import("errors.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const plaintext = @import("plaintext.zig");
const keys = @import("keys.zig");
const bfv = @import("schemes/bfv.zig");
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

    pub fn add(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
        b: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.add(self.allocator, self.ctx, a, b);
    }

    pub fn sub(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
        b: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.sub(self.allocator, self.ctx, a, b);
    }

    pub fn negate(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.negate(self.allocator, self.ctx, a);
    }

    pub fn addMany(
        self: *const Evaluator,
        cts: []const *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.addMany(self.allocator, self.ctx, cts);
    }

    pub fn multiply(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
        b: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.multiply(self.allocator, self.ctx, a, b);
    }

    pub fn square(
        self: *const Evaluator,
        a: *const ciphertext.Ciphertext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.square(self.allocator, self.ctx, a);
    }

    pub fn relinearize(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        relin_keys: *const keys.RelinKeys,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.relinearize(self.allocator, self.ctx, ct, relin_keys);
    }

    pub fn addPlain(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.addPlain(self.allocator, self.ctx, ct, plain);
    }

    pub fn subPlain(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.subPlain(self.allocator, self.ctx, ct, plain);
    }

    pub fn multiplyPlain(
        self: *const Evaluator,
        ct: *const ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        return bfv.multiplyPlain(self.allocator, self.ctx, ct, plain);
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
        return bfv.modSwitchToNext(self.allocator, self.ctx, ct);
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
