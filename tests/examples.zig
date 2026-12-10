//! Behavior alignment with SEAL examples 1_bfv_basics, 2_encoders,
//! 3_levels, 4_bgv_basics and 6_rotations. Each test reproduces the
//! example's parameters and mathematical results with the Zig API; console
//! output is intentionally not compared.

const std = @import("std");
const seal = @import("seal");

const Seed = @import("seal").random.Seed;

fn expectSlotPrefixU(expected: []const u64, decoded: []const u64) !void {
    for (expected, 0..) |value, i| {
        if (decoded[i] != value) {
            std.debug.print("slot {d}: expected {d}, got {d}\n", .{ i, value, decoded[i] });
            return error.TestExpectedEqual;
        }
    }
}

fn expectSlotPrefixI(expected: []const i64, decoded: []const i64) !void {
    for (expected, 0..) |value, i| {
        if (decoded[i] != value) {
            std.debug.print("slot {d}: expected {d}, got {d}\n", .{ i, value, decoded[i] });
            return error.TestExpectedEqual;
        }
    }
}

test "Example 1 BFV basics computes sums, differences and products" {
    const allocator = std.testing.allocator;
    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try seal.modulus.CoeffModulus.bfvDefault(allocator, 4096, .tc128);
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    const t = try seal.modulus.PlainModulus.batching(allocator, 4096, 20);
    try parms.setPlainModulus(t.value);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    try std.testing.expect(ctx.parametersSet());

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer keygen.deinit();
    var relin = try keygen.createRelinKeys();
    defer relin.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    var encryptor = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, keygen.secretKey());

    var x_plain = try encoder.encodeUnsigned(&.{6});
    defer x_plain.deinit();
    var y_plain = try encoder.encodeUnsigned(&.{7});
    defer y_plain.deinit();
    var x = try encryptor.encryptSymmetric(&x_plain);
    defer x.deinit();
    var y = try encryptor.encryptSymmetric(&y_plain);
    defer y.deinit();

    // x + y == 13
    var sum = try evaluator.add(&x, &y);
    defer sum.deinit();
    var sum_plain = try dec.decrypt(&sum);
    defer sum_plain.deinit();
    const sum_slots = try encoder.decodeUnsigned(&sum_plain);
    defer allocator.free(sum_slots);
    try expectSlotPrefixU(&.{13}, sum_slots);
    try std.testing.expect((try dec.invariantNoiseBudget(&sum)) > 0);

    // x - y == -1 (signed) and y - x == 1
    var diff = try evaluator.sub(&x, &y);
    defer diff.deinit();
    var diff_plain = try dec.decrypt(&diff);
    defer diff_plain.deinit();
    const diff_slots = try encoder.decodeSigned(&diff_plain);
    defer allocator.free(diff_slots);
    try expectSlotPrefixI(&.{-1}, diff_slots);

    var rdiff = try evaluator.sub(&y, &x);
    defer rdiff.deinit();
    var rdiff_plain = try dec.decrypt(&rdiff);
    defer rdiff_plain.deinit();
    const rdiff_slots = try encoder.decodeUnsigned(&rdiff_plain);
    defer allocator.free(rdiff_slots);
    try expectSlotPrefixU(&.{1}, rdiff_slots);

    // x * y == 42 after relinearization
    var product = try evaluator.multiply(&x, &y);
    defer product.deinit();
    var relin_product = try evaluator.relinearize(&product, &relin);
    defer relin_product.deinit();
    var product_plain = try dec.decrypt(&relin_product);
    defer product_plain.deinit();
    const product_slots = try encoder.decodeUnsigned(&product_plain);
    defer allocator.free(product_slots);
    try expectSlotPrefixU(&.{42}, product_slots);

    // x^2 == 36 after relinearization
    var square = try evaluator.square(&x);
    defer square.deinit();
    var relin_square = try evaluator.relinearize(&square, &relin);
    defer relin_square.deinit();
    var square_plain = try dec.decrypt(&relin_square);
    defer square_plain.deinit();
    const square_slots = try encoder.decodeUnsigned(&square_plain);
    defer allocator.free(square_slots);
    try expectSlotPrefixU(&.{36}, square_slots);
    try std.testing.expect((try dec.invariantNoiseBudget(&relin_square)) > 0);
}

test "Example 2 encoders roundtrip and slotwise arithmetic" {
    const allocator = std.testing.allocator;
    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try seal.modulus.CoeffModulus.bfvDefault(allocator, 4096, .tc128);
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    const t = try seal.modulus.PlainModulus.batching(allocator, 4096, 20);
    try parms.setPlainModulus(t.value);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &ctx, .{ 3, 1, 4, 1, 5, 9, 2, 6 });
    defer keygen.deinit();
    var relin = try keygen.createRelinKeys();
    defer relin.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    var encryptor = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 5, 3, 5, 8, 9, 7, 9, 3 });
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, keygen.secretKey());

    // The 2-by-(slots/2) matrix keeps the head values 0..7 and zeros elsewhere.
    const pod_matrix = [_]u64{ 0, 1, 2, 3, 4, 5, 6, 7 };
    var encoded = try encoder.encodeUnsigned(&pod_matrix);
    defer encoded.deinit();
    const decoded = try encoder.decodeUnsigned(&encoded);
    defer allocator.free(decoded);
    try expectSlotPrefixU(&pod_matrix, decoded);

    var matrix = try encryptor.encryptSymmetric(&encoded);
    defer matrix.deinit();

    // Slotwise addition doubles every slot.
    var doubled = try evaluator.add(&matrix, &matrix);
    defer doubled.deinit();
    var doubled_plain = try dec.decrypt(&doubled);
    defer doubled_plain.deinit();
    const doubled_slots = try encoder.decodeUnsigned(&doubled_plain);
    defer allocator.free(doubled_slots);
    try expectSlotPrefixU(&.{ 0, 2, 4, 6, 8, 10, 12, 14 }, doubled_slots);

    // Slotwise multiplication squares every slot: 0, 1, 4, 9, 16, 25, 36, 49.
    var squared = try evaluator.square(&matrix);
    defer squared.deinit();
    var relin_squared = try evaluator.relinearize(&squared, &relin);
    defer relin_squared.deinit();
    var squared_plain = try dec.decrypt(&relin_squared);
    defer squared_plain.deinit();
    const squared_slots = try encoder.decodeUnsigned(&squared_plain);
    defer allocator.free(squared_slots);
    try expectSlotPrefixU(&.{ 0, 1, 4, 9, 16, 25, 36, 49 }, squared_slots);
}

test "Example 3 levels switch to the chain end without changing values" {
    const allocator = std.testing.allocator;
    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(8192);
    const mods = try seal.modulus.CoeffModulus.create(allocator, 8192, &.{ 40, 40, 40 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    const t = try seal.modulus.PlainModulus.batching(allocator, 8192, 20);
    try parms.setPlainModulus(t.value);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    try std.testing.expect(!std.mem.eql(u64, &ctx.firstParmsId(), &ctx.keyParmsId()));

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &ctx, .{ 2, 7, 1, 8, 2, 8, 1, 8 });
    defer keygen.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    var encryptor = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 6, 2, 8, 3, 1, 8, 4, 7 });
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, keygen.secretKey());

    var plain = try encoder.encodeUnsigned(&.{5});
    defer plain.deinit();
    var current = try encryptor.encryptSymmetric(&plain);
    defer current.deinit();

    // Every data level decrypts to the same value; switching past the last
    // level fails.
    var levels: usize = 0;
    while (true) {
        var plain_at_level = try dec.decrypt(&current);
        defer plain_at_level.deinit();
        const slots = try encoder.decodeUnsigned(&plain_at_level);
        defer allocator.free(slots);
        try expectSlotPrefixU(&.{5}, slots);

        const next = evaluator.modSwitchToNext(&current) catch |err| switch (err) {
            error.InvalidArgument => break,
            else => return err,
        };
        current.deinit();
        current = next;
        levels += 1;
    }
    // The chain has cms data levels below the key level, so cms - 1
    // successful switches remain after encryption at the first data level.
    const expected_levels = ctx.firstContextData().params.coeff_modulus.len - 1;
    try std.testing.expectEqual(expected_levels, levels);
}

test "Example 4 BGV basics computes sums, differences and products" {
    const allocator = std.testing.allocator;
    var parms = try seal.params.EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try seal.modulus.CoeffModulus.create(allocator, 4096, &.{ 50, 50 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &ctx, .{ 4, 6, 6, 5, 6, 2, 1, 7 });
    defer keygen.deinit();
    var relin = try keygen.createRelinKeys();
    defer relin.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    var encryptor = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 1, 3, 3, 7, 4, 2, 0, 8 });
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, keygen.secretKey());

    var x_plain = try encoder.encodeUnsigned(&.{3});
    defer x_plain.deinit();
    var y_plain = try encoder.encodeUnsigned(&.{4});
    defer y_plain.deinit();
    var x = try encryptor.encryptSymmetric(&x_plain);
    defer x.deinit();
    var y = try encryptor.encryptSymmetric(&y_plain);
    defer y.deinit();
    try std.testing.expect(x.is_ntt_form);

    // x + y == 7
    var sum = try evaluator.add(&x, &y);
    defer sum.deinit();
    var sum_plain = try dec.decrypt(&sum);
    defer sum_plain.deinit();
    const sum_slots = try encoder.decodeUnsigned(&sum_plain);
    defer allocator.free(sum_slots);
    try expectSlotPrefixU(&.{7}, sum_slots);

    // x - y == -1 signed
    var diff = try evaluator.sub(&x, &y);
    defer diff.deinit();
    var diff_plain = try dec.decrypt(&diff);
    defer diff_plain.deinit();
    const diff_slots = try encoder.decodeSigned(&diff_plain);
    defer allocator.free(diff_slots);
    try expectSlotPrefixI(&.{-1}, diff_slots);

    // x * y == 12 and x^2 == 9 after relinearization
    var product = try evaluator.multiply(&x, &y);
    defer product.deinit();
    var relin_product = try evaluator.relinearize(&product, &relin);
    defer relin_product.deinit();
    var product_plain = try dec.decrypt(&relin_product);
    defer product_plain.deinit();
    const product_slots = try encoder.decodeUnsigned(&product_plain);
    defer allocator.free(product_slots);
    try expectSlotPrefixU(&.{12}, product_slots);

    var square = try evaluator.square(&x);
    defer square.deinit();
    var relin_square = try evaluator.relinearize(&square, &relin);
    defer relin_square.deinit();
    var square_plain = try dec.decrypt(&relin_square);
    defer square_plain.deinit();
    const square_slots = try encoder.decodeUnsigned(&square_plain);
    defer allocator.free(square_slots);
    try expectSlotPrefixU(&.{9}, square_slots);
    try std.testing.expect((try dec.invariantNoiseBudget(&relin_square)) > 0);
}

test "Example 6 rotations move row and column slots" {
    const allocator = std.testing.allocator;
    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(8192);
    const mods = try seal.modulus.CoeffModulus.bfvDefault(allocator, 8192, .tc128);
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    const t = try seal.modulus.PlainModulus.batching(allocator, 8192, 20);
    try parms.setPlainModulus(t.value);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &ctx, .{ 8, 6, 7, 5, 3, 0, 9, 1 });
    defer keygen.deinit();
    var gk = try keygen.createGaloisKeys(&.{ 1, -1, 4, -4, 0 });
    defer gk.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    const width = encoder.slotCount() / 2;
    var encryptor = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 7, 7, 4, 5, 3, 4, 1, 2 });
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, keygen.secretKey());

    // A 2-by-width matrix holding 0..7 at the head of row 0.
    const matrix = try allocator.alloc(u64, encoder.slotCount());
    defer allocator.free(matrix);
    @memset(matrix, 0);
    for (matrix[0..8], 0..) |*value, i| value.* = i;
    var plain = try encoder.encodeUnsigned(matrix);
    defer plain.deinit();
    var ct = try encryptor.encryptSymmetric(&plain);
    defer ct.deinit();

    // rotateRows(3) composes the NAF terms -1 and 4; head becomes 3,4,5,6,7.
    var rotated = try evaluator.rotateRows(&ct, 3, &gk);
    defer rotated.deinit();
    var rotated_plain = try dec.decrypt(&rotated);
    defer rotated_plain.deinit();
    const rotated_slots = try encoder.decodeUnsigned(&rotated_plain);
    defer allocator.free(rotated_slots);
    try expectSlotPrefixU(&.{ 3, 4, 5, 6, 7, 0, 0, 0 }, rotated_slots);
    try std.testing.expect((try dec.invariantNoiseBudget(&rotated)) > 0);

    // rotateColumns swaps the two rows.
    var columns = try evaluator.rotateColumns(&ct, &gk);
    defer columns.deinit();
    var columns_plain = try dec.decrypt(&columns);
    defer columns_plain.deinit();
    const columns_slots = try encoder.decodeUnsigned(&columns_plain);
    defer allocator.free(columns_slots);
    try expectSlotPrefixU(&.{ 0, 0, 0, 0, 0, 0, 0, 0 }, columns_slots[0..8]);
    try expectSlotPrefixU(&.{ 0, 1, 2, 3, 4, 5, 6, 7 }, columns_slots[width .. width + 8]);

    // rotateRows(-4) moves the head four slots to the right.
    var right = try evaluator.rotateRows(&ct, -4, &gk);
    defer right.deinit();
    var right_plain = try dec.decrypt(&right);
    defer right_plain.deinit();
    const right_slots = try encoder.decodeUnsigned(&right_plain);
    defer allocator.free(right_slots);
    try expectSlotPrefixU(&.{ 0, 0, 0, 0, 0, 1, 2, 3 }, right_slots[0..8]);
    // Row 1 holds no data, so its rotation stays all zero.
    try expectSlotPrefixU(&.{ 0, 0, 0, 0, 0, 0, 0, 0 }, right_slots[width .. width + 8]);
}
