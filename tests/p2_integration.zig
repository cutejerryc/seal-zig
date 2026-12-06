//! P2 KAT loading tests. Later P2 tasks append functional tests to this file.

const std = @import("std");
const seal = @import("seal");
const p2 = @import("kat/p2_loader.zig");

const seal_commit = "61cc4c779e4fac2ef13f8d3daab716298d345e2e";

fn expectParmsIdNonZero(parms_id: [4]u64) !void {
    var nonzero = false;
    for (parms_id) |word| {
        nonzero = nonzero or word != 0;
    }
    try std.testing.expect(nonzero);
}

test "P2 BGV basic KAT parses" {
    var raw = try p2.loadBgvBasic(std.testing.allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 4096), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(u8, 3), raw.scheme);
    try std.testing.expectEqualSlices(u64, &.{ 1125899906629633, 1125899906826241 }, raw.coeff_modulus);
    try std.testing.expectEqual(@as(u64, 65537), raw.plain_modulus);
    try std.testing.expectEqual(@as(u64, 0x0123456789abcdef), raw.seed[0]);
    try std.testing.expectEqual(@as(u64, 0x6666666666666666), raw.seed[7]);
    try expectParmsIdNonZero(raw.parms_id);

    try std.testing.expectEqual(@as(usize, 4096), raw.slots.len);
    try std.testing.expectEqual(@as(u64, 0), raw.slots[0]);
    try std.testing.expectEqual(@as(u64, 1), raw.slots[1]);
    try std.testing.expectEqual(@as(u64, 0), raw.slots[17]);
    try std.testing.expect(raw.params_bytes.len > 0);
    try std.testing.expect(raw.secret_key.len > 0);
    try std.testing.expect(raw.public_key.len > 0);
    try std.testing.expect(raw.relin_keys.len > 0);
    try std.testing.expect(raw.galois_keys.len > 0);
    try std.testing.expect(raw.plaintext.len > 0);
    try std.testing.expect(raw.ciphertext.len > 0);
    try std.testing.expect(raw.decrypted_plaintext.len > 0);
    try std.testing.expectEqual(@as(usize, 4096), raw.decrypted_slots.len);
    try std.testing.expectEqual(@as(u32, 29), raw.noise_budget);
    try std.testing.expect(raw.add.len > 0);
    try std.testing.expect(raw.decrypted_add_plaintext.len > 0);
    try std.testing.expect(raw.add_plain.len > 0);
    try std.testing.expect(raw.sub_plain.len > 0);
    try std.testing.expect(raw.multiply_plain.len > 0);
    try std.testing.expect(raw.product.len > 0);
    try std.testing.expect(raw.square.len > 0);
    try std.testing.expect(raw.relin.len > 0);
    try std.testing.expect(raw.decrypted_product_plaintext.len > 0);
    try std.testing.expectEqual(@as(usize, 4096), raw.decrypted_product_slots.len);
    try std.testing.expectEqual(@as(u32, 5), raw.noise_budget_product_relin);
    try std.testing.expect(raw.rotate_rows_1.len > 0);
    try std.testing.expect(raw.rotate_columns.len > 0);
    try std.testing.expectEqual(@as(usize, 4096), raw.decrypted_rotate_rows_slots.len);
    try std.testing.expectEqual(@as(usize, 4096), raw.decrypted_rotate_columns_slots.len);
    try std.testing.expectEqual(@as(u32, 24), raw.noise_budget_rotate_rows);
    try std.testing.expectEqual(@as(u32, 24), raw.noise_budget_rotate_columns);
}

test "P2 BGV modswitch KAT parses" {
    var raw = try p2.loadBgvModswitch(std.testing.allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 4096), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(u8, 3), raw.scheme);
    try std.testing.expectEqual(@as(usize, 3), raw.coeff_modulus.len);
    try std.testing.expectEqual(@as(u64, 536977409), raw.coeff_modulus[1]);
    try std.testing.expectEqual(@as(u64, 65537), raw.plain_modulus);
    try expectParmsIdNonZero(raw.parms_id);
    try expectParmsIdNonZero(raw.first_parms_id);

    try std.testing.expect(raw.params_bytes.len > 0);
    try std.testing.expect(raw.secret_key.len > 0);
    try std.testing.expect(raw.ciphertext.len > 0);
    try std.testing.expect(raw.switched.len > 0);
    try std.testing.expect(raw.decrypted_switched_plaintext.len > 0);
    try std.testing.expectEqual(@as(u32, 36), raw.noise_budget_switched);
    try std.testing.expectEqual(@as(u64, 65535), raw.correction_factor_switched);
    try std.testing.expect(raw.product.len > 0);
    try std.testing.expect(raw.sum_balanced.len > 0);
    try std.testing.expect(raw.decrypted_sum_plaintext.len > 0);
    try std.testing.expectEqual(@as(u32, 5), raw.noise_budget_sum);
    try std.testing.expectEqual(@as(u64, 4), raw.correction_factor_sum);
}

test "P2 BFV batching KAT parses" {
    var raw = try p2.loadBatchBfv(std.testing.allocator, @embedFile("kat/p2_batch_bfv.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 2048), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(u8, 1), raw.scheme);
    try std.testing.expectEqualSlices(u64, &.{ 134111233, 134176769 }, raw.coeff_modulus);
    try std.testing.expectEqual(@as(u64, 65537), raw.plain_modulus);
    try std.testing.expectEqual(@as(u64, 0x0123456789abcdef), raw.seed[0]);

    try std.testing.expectEqual(@as(usize, 2048), raw.slots.len);
    try std.testing.expectEqual(@as(u64, 0), raw.slots[0]);
    try std.testing.expectEqual(@as(u64, 1), raw.slots[1]);
    try std.testing.expect(raw.encoded.len > 0);
    try std.testing.expectEqual(@as(usize, 2048), raw.decoded.len);
    try std.testing.expectEqualSlices(u64, raw.slots, raw.decoded);

    try std.testing.expectEqual(@as(usize, 2048), raw.signed_values.len);
    try std.testing.expectEqual(@as(i64, 0), raw.signed_values[0]);
    try std.testing.expectEqual(@as(i64, 1), raw.signed_values[1]);
    try std.testing.expectEqual(@as(i64, -1), raw.signed_values[2]);
    try std.testing.expectEqual(@as(i64, 32768), raw.signed_values[3]);
    try std.testing.expectEqual(@as(i64, -32768), raw.signed_values[4]);
    try std.testing.expectEqual(@as(i64, 12345), raw.signed_values[5]);
    try std.testing.expectEqual(@as(i64, -12345), raw.signed_values[6]);
    try std.testing.expect(raw.signed_encoded.len > 0);
    try std.testing.expectEqual(@as(usize, 2048), raw.signed_decoded.len);
    try std.testing.expectEqualSlices(i64, raw.signed_values, raw.signed_decoded);
}

test "P2 BFV Galois KAT parses" {
    var raw = try p2.loadGaloisBfv(std.testing.allocator, @embedFile("kat/p2_galois_bfv.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 2048), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(u8, 1), raw.scheme);
    try std.testing.expectEqualSlices(u64, &.{ 134111233, 134176769 }, raw.coeff_modulus);
    try std.testing.expectEqual(@as(u64, 65537), raw.plain_modulus);
    try std.testing.expectEqual(@as(u64, 0x0123456789abcdef), raw.seed[0]);
    try expectParmsIdNonZero(raw.parms_id);

    try std.testing.expect(raw.params_bytes.len > 0);
    try std.testing.expect(raw.secret_key.len > 0);
    try std.testing.expect(raw.galois_keys.len > 0);
    try std.testing.expectEqual(@as(usize, 2048), raw.slots.len);
    try std.testing.expectEqual(@as(u64, 0), raw.slots[0]);
    try std.testing.expectEqual(@as(u64, 1), raw.slots[1]);
    try std.testing.expect(raw.plaintext.len > 0);
    try std.testing.expect(raw.ciphertext.len > 0);
    try std.testing.expect(raw.rotate_rows_1.len > 0);
    try std.testing.expect(raw.rotate_columns.len > 0);
    try std.testing.expectEqual(@as(usize, 2048), raw.decrypted_rotate_rows_slots.len);
    try std.testing.expectEqual(@as(usize, 2048), raw.decrypted_rotate_columns_slots.len);
    try std.testing.expectEqual(@as(u32, 2), raw.noise_budget_rotate_rows);
    try std.testing.expectEqual(@as(u32, 1), raw.noise_budget_rotate_columns);
}

test "P2 BGV basic KAT parms_id and params bytes match" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| {
        mods[i] = try seal.modulus.Modulus.init(value);
    }
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);

    try std.testing.expectEqualSlices(u64, &raw.parms_id, &parms.parmsId());

    const buffer = try allocator.alloc(u8, parms.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try parms.save(&writer);
    try std.testing.expectEqual(raw.params_bytes.len, writer.pos);
    try std.testing.expectEqualSlices(u8, raw.params_bytes, buffer);
}

test "P2 BGV modswitch KAT first level parms_id matches" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| {
        mods[i] = try seal.modulus.Modulus.init(value);
    }
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);

    try std.testing.expectEqualSlices(u64, &raw.parms_id, &parms.parmsId());

    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    try std.testing.expect(ctx.parametersSet());
    try std.testing.expectEqualSlices(u64, &raw.parms_id, &ctx.keyParmsId());
    try std.testing.expectEqualSlices(u64, &raw.first_parms_id, &ctx.firstParmsId());
}

test "P2 BGV modswitch KAT matches modTAndDivideQLastNtt" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| {
        mods[i] = try seal.modulus.Modulus.init(value);
    }
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);

    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var ciphertext = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ciphertext.deinit();
    var switched = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.switched);
    defer switched.deinit();

    try std.testing.expectEqualSlices(u64, &raw.first_parms_id, &ciphertext.parms_id);
    try std.testing.expect(ciphertext.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), ciphertext.size);
    try std.testing.expectEqual(@as(usize, 2), ciphertext.coeff_modulus_size);
    try std.testing.expect(switched.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 1), switched.coeff_modulus_size);
    try std.testing.expectEqual(@as(u64, 65535), switched.correction_factor);

    const first = ctx.firstContextData();
    const tool = &first.rns_tool;
    const degree = first.params.poly_modulus_degree;
    const output_data = try allocator.alloc(u64, degree);
    defer allocator.free(output_data);

    for (0..ciphertext.size) |k| {
        const input = try seal.core.views.RnsView.init(ciphertext.poly(k), degree);
        const output = try seal.core.views.RnsView.initWithBase(output_data, degree, 1);
        try tool.modTAndDivideQLastNtt(input, first.ntt_tables, output);
        try std.testing.expectEqualSlices(u64, switched.polyConst(k), output_data);
    }
}

test "P2 loaders reject truncated JSON" {
    const allocator = std.testing.allocator;

    const basic = @embedFile("kat/p2_bgv_basic.json");
    try std.testing.expectError(error.InvalidArgument, p2.loadBgvBasic(allocator, basic[0 .. basic.len / 2]));

    const modswitch = @embedFile("kat/p2_bgv_modswitch.json");
    try std.testing.expectError(
        error.InvalidArgument,
        p2.loadBgvModswitch(allocator, modswitch[0 .. modswitch.len / 2]),
    );

    const batch = @embedFile("kat/p2_batch_bfv.json");
    try std.testing.expectError(error.InvalidArgument, p2.loadBatchBfv(allocator, batch[0 .. batch.len / 2]));

    const galois = @embedFile("kat/p2_galois_bfv.json");
    try std.testing.expectError(
        error.InvalidArgument,
        p2.loadGaloisBfv(allocator, galois[0 .. galois.len / 2]),
    );

    try std.testing.expectError(error.InvalidArgument, p2.loadBgvBasic(allocator, "[]"));
    try std.testing.expectError(error.InvalidArgument, p2.loadBgvBasic(allocator, "{\"seal_commit\":\"abc\"}"));
}
