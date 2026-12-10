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

const BgvFixture = struct {
    parms: seal.params.EncryptionParameters,
    ctx: seal.context.SealContext,

    fn deinit(self: *BgvFixture) void {
        self.ctx.deinit();
        self.parms.deinit();
    }
};

fn bgvFixture(
    allocator: std.mem.Allocator,
    degree: usize,
    coeff_modulus: []const seal.modulus.Modulus,
    plain_modulus: u64,
) !BgvFixture {
    var parms = try seal.params.EncryptionParameters.init(allocator, .bgv);
    errdefer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    try parms.setCoeffModulus(coeff_modulus);
    try parms.setPlainModulus(plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    errdefer ctx.deinit();
    return .{ .parms = parms, .ctx = ctx };
}

fn bgvFixtureBits(
    allocator: std.mem.Allocator,
    degree: usize,
    coeff_bits: []const u8,
    plain_modulus: u64,
) !BgvFixture {
    const mods = try seal.modulus.CoeffModulus.create(allocator, degree, coeff_bits);
    defer allocator.free(mods);
    return bgvFixture(allocator, degree, mods, plain_modulus);
}

fn bgvFixtureModuli(
    allocator: std.mem.Allocator,
    degree: usize,
    coeff_modulus: []const u64,
    plain_modulus: u64,
) !BgvFixture {
    const mods = try allocator.alloc(seal.modulus.Modulus, coeff_modulus.len);
    defer allocator.free(mods);
    for (coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    return bgvFixture(allocator, degree, mods, plain_modulus);
}

fn fillTestPlaintext(plain: *seal.plaintext.Plaintext, plain_modulus: u64) !void {
    const degree = plain.data.len;
    for (plain.data, 0..) |*value, i| value.* = (i * 7 + 3) % plain_modulus;
    plain.data[0] = 0;
    plain.data[1] = 1;
    plain.data[2] = plain_modulus / 2;
    plain.data[3] = plain_modulus - 1;
    plain.data[degree - 1] = plain_modulus - 1;
}

test "P2 BGV modswitch KAT ciphertext roundtrips and rejects invalid correction factors" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var switched = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.switched);
    defer switched.deinit();
    try std.testing.expectEqual(raw.correction_factor_switched, switched.correction_factor);

    const buffer = try allocator.alloc(u8, switched.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try switched.save(&writer);
    try std.testing.expectEqualSlices(u8, raw.switched, buffer);

    // The correction factor sits after the header, parms_id, form byte, size,
    // degree, coeff modulus size, and scale.
    var mutated = try allocator.dupe(u8, raw.switched);
    defer allocator.free(mutated);
    std.mem.writeInt(u64, mutated[81..][0..8], 0, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    std.mem.writeInt(u64, mutated[81..][0..8], raw.plain_modulus, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    std.mem.writeInt(u64, mutated[81..][0..8], raw.plain_modulus + 1, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
}

test "P2 BGV symmetric encryption roundtrip" {
    const allocator = std.testing.allocator;
    var fx = try bgvFixtureBits(allocator, 4096, &.{ 50, 50 }, 65537);
    defer fx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer keygen.deinit();

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(4096);
    try fillTestPlaintext(&plain, 65537);

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    try std.testing.expect(ct.is_ntt_form);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);
    try std.testing.expectEqualSlices(u64, &fx.ctx.firstParmsId(), &ct.parms_id);
    try std.testing.expectEqual(fx.ctx.firstContextData().params.coeff_modulus.len, ct.coeff_modulus_size);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, keygen.secretKey());
    var decrypted = try dec.decrypt(&ct);
    defer decrypted.deinit();
    try std.testing.expectEqual(plain.coeff_count, decrypted.coeff_count);
    try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);
}

test "P2 BGV public key encryption roundtrip" {
    const allocator = std.testing.allocator;
    var fx = try bgvFixtureBits(allocator, 4096, &.{ 50, 50 }, 65537);
    defer fx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, .{ 8, 7, 6, 5, 4, 3, 2, 1 });
    defer keygen.deinit();

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(4096);
    try fillTestPlaintext(&plain, 65537);

    var pk = try keygen.createPublicKey();
    defer pk.deinit();

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 9, 10, 11, 12, 13, 14, 15, 16 });
    defer enc.deinit();
    enc.setPublicKey(&pk);
    var ct = try enc.encrypt(&plain);
    defer ct.deinit();

    try std.testing.expect(ct.is_ntt_form);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);
    try std.testing.expectEqualSlices(u64, &fx.ctx.firstParmsId(), &ct.parms_id);
    // Asymmetric BGV encryption is generated at the key level and switched
    // down to the first data level.
    try std.testing.expectEqual(fx.ctx.firstContextData().params.coeff_modulus.len, ct.coeff_modulus_size);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, keygen.secretKey());
    var decrypted = try dec.decrypt(&ct);
    defer decrypted.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);

    var relin = try keygen.createRelinKeys();
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 1), relin.inner.keys.len);
    try std.testing.expectEqual(fx.ctx.firstContextData().params.coeff_modulus.len, relin.inner.keys[0].len);
    try std.testing.expect(relin.inner.keys[0][0].ct.is_ntt_form);
    try std.testing.expectEqualSlices(u64, &fx.ctx.keyParmsId(), &relin.inner.parms_id);
}

test "P2 BGV basic KAT decryption and noise budget" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();
    var expected = try seal.plaintext.Plaintext.load(allocator, &fx.ctx, raw.decrypted_plaintext);
    defer expected.deinit();

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var actual = try dec.decrypt(&ct);
    defer actual.deinit();
    try std.testing.expectEqual(expected.coeff_count, actual.coeff_count);
    try std.testing.expectEqualSlices(u64, expected.data, actual.data);

    const buffer = try allocator.alloc(u8, actual.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try actual.save(&writer);
    try std.testing.expectEqualSlices(u8, raw.decrypted_plaintext, buffer);

    try std.testing.expectEqual(@as(u32, 29), raw.noise_budget);
    try std.testing.expectEqual(raw.noise_budget, try dec.invariantNoiseBudget(&ct));
}

test "P2 BGV modswitch KAT decryption and noise budget" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var switched = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.switched);
    defer switched.deinit();
    var expected = try seal.plaintext.Plaintext.load(allocator, &fx.ctx, raw.decrypted_switched_plaintext);
    defer expected.deinit();

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var actual = try dec.decrypt(&switched);
    defer actual.deinit();
    try std.testing.expectEqual(expected.coeff_count, actual.coeff_count);
    try std.testing.expectEqualSlices(u64, expected.data, actual.data);

    try std.testing.expectEqual(@as(u32, 36), raw.noise_budget_switched);
    try std.testing.expectEqual(raw.noise_budget_switched, try dec.invariantNoiseBudget(&switched));
}

test "P2 BGV negative paths" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);

    // BGV decryption and noise estimation require NTT form.
    var coefficient_ct = try evaluator.transformFromNtt(&ct);
    defer coefficient_ct.deinit();
    try std.testing.expect(!coefficient_ct.is_ntt_form);
    try std.testing.expectError(error.InvalidArgument, dec.decrypt(&coefficient_ct));
    try std.testing.expectError(error.InvalidArgument, dec.invariantNoiseBudget(&coefficient_ct));

    // BGV encryption rejects an NTT-form plaintext.
    var ntt_plain = try seal.plaintext.Plaintext.init(allocator);
    defer ntt_plain.deinit();
    try ntt_plain.resize(4);
    ntt_plain.parms_id = fx.ctx.firstParmsId();
    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 1, 1, 1, 1, 1, 1, 1, 1 });
    defer enc.deinit();
    enc.setSecretKey(&secret);
    try std.testing.expectError(error.InvalidArgument, enc.encryptSymmetric(&ntt_plain));

    // P1 regression: BFV noise estimation rejects NTT-form ciphertexts.
    var bfv_parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer bfv_parms.deinit();
    try bfv_parms.setPolyModulusDegree(2048);
    const bfv_mods = try seal.modulus.CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(bfv_mods);
    try bfv_parms.setCoeffModulus(bfv_mods);
    try bfv_parms.setPlainModulus(65537);
    var bfv_ctx = try seal.context.SealContext.init(allocator, &bfv_parms, true, .tc128);
    defer bfv_ctx.deinit();

    var bfv_keygen = try seal.key_generator.KeyGenerator.init(allocator, &bfv_ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer bfv_keygen.deinit();
    var bfv_plain = try seal.plaintext.Plaintext.init(allocator);
    defer bfv_plain.deinit();
    try bfv_plain.resize(4);
    bfv_plain.data[0] = 5;

    var bfv_enc = seal.encryptor.Encryptor.init(allocator, &bfv_ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer bfv_enc.deinit();
    bfv_enc.setSecretKey(bfv_keygen.secretKey());
    var bfv_ct = try bfv_enc.encryptSymmetric(&bfv_plain);
    defer bfv_ct.deinit();

    var bfv_evaluator = seal.evaluator.Evaluator.init(allocator, &bfv_ctx);
    defer bfv_evaluator.deinit();
    var bfv_ntt_ct = try bfv_evaluator.transformToNtt(&bfv_ct);
    defer bfv_ntt_ct.deinit();

    var bfv_dec = seal.decryptor.Decryptor.init(allocator, &bfv_ctx, bfv_keygen.secretKey());
    try std.testing.expectError(error.InvalidArgument, bfv_dec.invariantNoiseBudget(&bfv_ntt_ct));
    try std.testing.expectError(error.InvalidArgument, bfv_dec.decrypt(&bfv_ntt_ct));
}

fn savedCiphertextBytes(
    allocator: std.mem.Allocator,
    ct: *const seal.ciphertext.Ciphertext,
) ![]u8 {
    const buffer = try allocator.alloc(u8, ct.saveSize());
    errdefer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try ct.save(&writer);
    return buffer;
}

test "P2 BGV basic KAT plaintext arithmetic matches SEAL" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();
    var plain = try seal.plaintext.Plaintext.load(allocator, &fx.ctx, raw.plaintext);
    defer plain.deinit();
    try std.testing.expect(!plain.isNttForm());
    try std.testing.expectEqual(raw.poly_modulus_degree, plain.coeff_count);

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();

    var added = try evaluator.addPlain(&ct, &plain);
    defer added.deinit();
    const add_bytes = try savedCiphertextBytes(allocator, &added);
    defer allocator.free(add_bytes);
    try std.testing.expectEqual(raw.add_plain.len, add_bytes.len);
    try std.testing.expectEqualSlices(u8, raw.add_plain, add_bytes);

    var subtracted = try evaluator.subPlain(&ct, &plain);
    defer subtracted.deinit();
    const sub_bytes = try savedCiphertextBytes(allocator, &subtracted);
    defer allocator.free(sub_bytes);
    try std.testing.expectEqual(raw.sub_plain.len, sub_bytes.len);
    try std.testing.expectEqualSlices(u8, raw.sub_plain, sub_bytes);

    var multiplied = try evaluator.multiplyPlain(&ct, &plain);
    defer multiplied.deinit();
    const mul_bytes = try savedCiphertextBytes(allocator, &multiplied);
    defer allocator.free(mul_bytes);
    try std.testing.expectEqual(raw.multiply_plain.len, mul_bytes.len);
    try std.testing.expectEqualSlices(u8, raw.multiply_plain, mul_bytes);

    // The evaluator dispatch must match the direct scheme functions exactly.
    var direct_add = try seal.bgv.addPlain(allocator, &fx.ctx, &ct, &plain);
    defer direct_add.deinit();
    const direct_add_bytes = try savedCiphertextBytes(allocator, &direct_add);
    defer allocator.free(direct_add_bytes);
    try std.testing.expectEqualSlices(u8, add_bytes, direct_add_bytes);

    var direct_sub = try seal.bgv.subPlain(allocator, &fx.ctx, &ct, &plain);
    defer direct_sub.deinit();
    const direct_sub_bytes = try savedCiphertextBytes(allocator, &direct_sub);
    defer allocator.free(direct_sub_bytes);
    try std.testing.expectEqualSlices(u8, sub_bytes, direct_sub_bytes);

    var direct_mul = try seal.bgv.multiplyPlain(allocator, &fx.ctx, &ct, &plain);
    defer direct_mul.deinit();
    const direct_mul_bytes = try savedCiphertextBytes(allocator, &direct_mul);
    defer allocator.free(direct_mul_bytes);
    try std.testing.expectEqualSlices(u8, mul_bytes, direct_mul_bytes);
}

test "P2 computePhaseBgv returns the NTT phase of c0 only" {
    const allocator = std.testing.allocator;
    var fx = try bgvFixtureModuli(allocator, 1024, &.{40961}, 12289);
    defer fx.deinit();

    const level = fx.ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const q = level.params.coeff_modulus[0].value;
    const t = level.params.plain_modulus.value;

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(5);
    plain.data[0] = 0;
    plain.data[1] = 1;
    plain.data[2] = (t - 1) / 2;
    plain.data[3] = (t + 1) / 2;
    plain.data[4] = t - 1;

    const lifted = try seal.bgv.liftPlaintext(allocator, level, &plain);
    defer allocator.free(lifted);
    try std.testing.expectEqual(@as(u64, 0), lifted[0]);
    try std.testing.expectEqual(@as(u64, 1), lifted[1]);
    try std.testing.expectEqual((t - 1) / 2, lifted[2]);
    try std.testing.expectEqual(q - (t - 1) / 2, lifted[3]);
    try std.testing.expectEqual(q - 1, lifted[4]);

    var ct = try seal.ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&fx.ctx, fx.ctx.firstParmsId(), 2);
    ct.is_ntt_form = true;
    @memcpy(ct.poly(0), lifted);
    for (0..cms) |i| {
        seal.core.ntt.forward(&level.ntt_tables[i], ct.poly(0)[i * degree ..][0..degree]);
    }

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, .{ 3, 1, 4, 1, 5, 9, 2, 6 });
    defer keygen.deinit();

    const phase = try seal.core.rlwe.computePhaseBgv(allocator, &fx.ctx, &ct, keygen.secretKey());
    defer allocator.free(phase);
    try std.testing.expectEqual(degree * cms, phase.len);

    for (0..cms) |i| {
        seal.core.ntt.inverse(&level.ntt_tables[i], phase[i * degree ..][0..degree]);
    }
    try std.testing.expectEqualSlices(u64, lifted, phase);
}

test "P2 BGV t-scaled noise cancels modulo t" {
    const allocator = std.testing.allocator;
    var fx = try bgvFixtureBits(allocator, 4096, &.{ 50, 50 }, 65537);
    defer fx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, .{ 6, 5, 4, 3, 2, 1, 0, 9 });
    defer keygen.deinit();

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(4096);
    try fillTestPlaintext(&plain, 65537);

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 0, 1, 2, 3, 4, 5, 6, 7 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    const level = fx.ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const phase = try seal.core.rlwe.computePhaseBgv(allocator, &fx.ctx, &ct, keygen.secretKey());
    defer allocator.free(phase);
    try std.testing.expectEqual(degree * cms, phase.len);

    for (0..cms) |i| {
        seal.core.ntt.inverse(&level.ntt_tables[i], phase[i * degree ..][0..degree]);
    }
    const decrypted = try allocator.alloc(u64, degree);
    defer allocator.free(decrypted);
    try level.rns_tool.decryptModt(
        try seal.core.views.RnsView.init(phase, degree),
        try seal.core.views.PolyView.init(decrypted, degree),
    );
    try std.testing.expectEqualSlices(u64, plain.data, decrypted);
}

test "P2 BGV basic KAT addition matches SEAL" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var sum = try evaluator.add(&ct, &ct);
    defer sum.deinit();

    try std.testing.expect(sum.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), sum.scale);
    try std.testing.expectEqual(@as(u64, 1), sum.correction_factor);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &sum.parms_id);

    const buffer = try allocator.alloc(u8, sum.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try sum.save(&writer);
    try std.testing.expectEqualSlices(u8, raw.add, buffer);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var decrypted = try dec.decrypt(&sum);
    defer decrypted.deinit();
    const plain_buffer = try allocator.alloc(u8, decrypted.saveSize());
    defer allocator.free(plain_buffer);
    var plain_writer = seal.serialization.Writer.init(plain_buffer);
    try decrypted.save(&plain_writer);
    try std.testing.expectEqualSlices(u8, raw.decrypted_add_plaintext, plain_buffer);

    // The Evaluator dispatch must match the direct scheme function exactly.
    var direct = try seal.bgv.add(allocator, &fx.ctx, &ct, &ct);
    defer direct.deinit();
    const direct_buffer = try allocator.alloc(u8, direct.saveSize());
    defer allocator.free(direct_buffer);
    var direct_writer = seal.serialization.Writer.init(direct_buffer);
    try direct.save(&direct_writer);
    try std.testing.expectEqualSlices(u8, buffer, direct_buffer);
}

fn savedPlaintextBytes(
    allocator: std.mem.Allocator,
    plain: *const seal.plaintext.Plaintext,
) ![]u8 {
    const buffer = try allocator.alloc(u8, plain.saveSize());
    errdefer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try plain.save(&writer);
    return buffer;
}

fn expectBgvPlaintextMetadata(
    result: *const seal.ciphertext.Ciphertext,
    input: *const seal.ciphertext.Ciphertext,
) !void {
    try std.testing.expectEqualSlices(u64, &input.parms_id, &result.parms_id);
    try std.testing.expectEqual(input.size, result.size);
    try std.testing.expect(result.is_ntt_form);
    try std.testing.expectEqual(input.correction_factor, result.correction_factor);
    try std.testing.expectEqual(input.scale, result.scale);
    try std.testing.expectEqual(input.poly_modulus_degree, result.poly_modulus_degree);
    try std.testing.expectEqual(input.coeff_modulus_size, result.coeff_modulus_size);
}

fn trimmedCoeffCount(values: []const u64) usize {
    var count = values.len;
    while (count > 0 and values[count - 1] == 0) count -= 1;
    return @max(count, 1);
}

fn expectDecryptedModuloT(
    decrypted: *const seal.plaintext.Plaintext,
    expected: []const u64,
) !void {
    const count = trimmedCoeffCount(expected);
    try std.testing.expectEqual(count, decrypted.coeff_count);
    try std.testing.expectEqualSlices(u64, expected[0..count], decrypted.data[0..count]);
}

test "P2 BGV plaintext arithmetic on a two-limb KAT ciphertext" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();

    try std.testing.expect(ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), ct.coeff_modulus_size);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);
    try std.testing.expectEqualSlices(u64, &raw.first_parms_id, &ct.parms_id);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);

    // The first-level ciphertext and the mod-switched KAT ciphertext carry the
    // same message, so the serialized switched plaintext is an exact oracle.
    var m = try dec.decrypt(&ct);
    defer m.deinit();
    const m_bytes = try savedPlaintextBytes(allocator, &m);
    defer allocator.free(m_bytes);
    try std.testing.expectEqualSlices(u8, raw.decrypted_switched_plaintext, m_bytes);

    const n = raw.poly_modulus_degree;
    const t = raw.plain_modulus;
    try std.testing.expect(m.coeff_count <= n);

    var p = try seal.plaintext.Plaintext.init(allocator);
    defer p.deinit();
    try p.resize(n);
    for (p.data, 0..) |*value, i| {
        value.* = (@as(u64, @intCast(i)) * 11 + 5) % t;
    }
    try std.testing.expect(!p.isNttForm());

    const expected_add = try allocator.alloc(u64, n);
    defer allocator.free(expected_add);
    const expected_sub = try allocator.alloc(u64, n);
    defer allocator.free(expected_sub);
    const expected_mul = try allocator.alloc(u64, n);
    defer allocator.free(expected_mul);
    for (0..n) |i| {
        const mi = if (i < m.coeff_count) m.data[i] else 0;
        const pi = p.data[i];
        expected_add[i] = (mi + pi) % t;
        expected_sub[i] = (mi + t - pi) % t;
    }
    // BGV multiply_plain is a polynomial product in R_t: the plaintext is
    // signed-lifted and NTT-transformed, so decryption yields the negacyclic
    // convolution m(X) * p(X) mod (X^N + 1, t), not a coefficient-wise product.
    for (0..n) |k| {
        var acc: i128 = 0;
        for (0..n) |i| {
            const mi = if (i < m.coeff_count) m.data[i] else 0;
            if (mi == 0) continue;
            const term: i128 = @intCast(mi * p.data[if (k >= i) k - i else k + n - i]);
            acc += if (k >= i) term else -term;
        }
        expected_mul[k] = @intCast(@mod(acc, @as(i128, @intCast(t))));
    }

    var added = try seal.bgv.addPlain(allocator, &fx.ctx, &ct, &p);
    defer added.deinit();
    try expectBgvPlaintextMetadata(&added, &ct);
    var dec_added = try dec.decrypt(&added);
    defer dec_added.deinit();
    try expectDecryptedModuloT(&dec_added, expected_add);

    var subtracted = try seal.bgv.subPlain(allocator, &fx.ctx, &ct, &p);
    defer subtracted.deinit();
    try expectBgvPlaintextMetadata(&subtracted, &ct);
    var dec_subtracted = try dec.decrypt(&subtracted);
    defer dec_subtracted.deinit();
    try expectDecryptedModuloT(&dec_subtracted, expected_sub);

    var multiplied = try seal.bgv.multiplyPlain(allocator, &fx.ctx, &ct, &p);
    defer multiplied.deinit();
    try expectBgvPlaintextMetadata(&multiplied, &ct);
    var dec_multiplied = try dec.decrypt(&multiplied);
    defer dec_multiplied.deinit();
    try expectDecryptedModuloT(&dec_multiplied, expected_mul);

    // An NTT-form plaintext must produce byte-identical output to the
    // coefficient-form one.
    const level = fx.ctx.firstContextData();
    const cms = level.params.coeff_modulus.len;
    try std.testing.expectEqual(@as(usize, 2), cms);
    const lifted = try seal.bgv.liftPlaintext(allocator, level, &p);
    defer allocator.free(lifted);
    for (0..cms) |i| {
        seal.core.ntt.forward(&level.ntt_tables[i], lifted[i * n ..][0..n]);
    }
    var p_ntt = try seal.plaintext.Plaintext.init(allocator);
    defer p_ntt.deinit();
    try p_ntt.resize(n * cms);
    @memcpy(p_ntt.data, lifted);
    p_ntt.parms_id = ct.parms_id;

    var multiplied_ntt = try seal.bgv.multiplyPlain(allocator, &fx.ctx, &ct, &p_ntt);
    defer multiplied_ntt.deinit();
    try expectBgvPlaintextMetadata(&multiplied_ntt, &ct);
    const multiplied_bytes = try savedCiphertextBytes(allocator, &multiplied);
    defer allocator.free(multiplied_bytes);
    const multiplied_ntt_bytes = try savedCiphertextBytes(allocator, &multiplied_ntt);
    defer allocator.free(multiplied_ntt_bytes);
    try std.testing.expectEqualSlices(u8, multiplied_bytes, multiplied_ntt_bytes);

    // A correction factor of two exercises the multi-limb `cf != 1` path:
    // decryption sees 2*m and rescales by 2^-1 mod t.
    var ct2 = try ct.clone(allocator);
    defer ct2.deinit();
    for (0..ct2.size) |k| {
        const scaled = try seal.bgv.multiplyPolyScalarBalanced(allocator, level, ct.polyConst(k), 2);
        defer allocator.free(scaled);
        @memcpy(ct2.poly(k), scaled);
    }
    ct2.correction_factor = 2;
    try std.testing.expectEqual(@as(usize, 2), ct2.coeff_modulus_size);

    var dec2 = try dec.decrypt(&ct2);
    defer dec2.deinit();
    try std.testing.expectEqual(m.coeff_count, dec2.coeff_count);
    try std.testing.expectEqualSlices(u64, m.data, dec2.data);

    var added2 = try seal.bgv.addPlain(allocator, &fx.ctx, &ct2, &p);
    defer added2.deinit();
    try expectBgvPlaintextMetadata(&added2, &ct2);
    try std.testing.expectEqual(@as(u64, 2), added2.correction_factor);
    var dec_added2 = try dec.decrypt(&added2);
    defer dec_added2.deinit();
    try expectDecryptedModuloT(&dec_added2, expected_add);
}

fn bgvFixtureBitsNone(
    allocator: std.mem.Allocator,
    degree: usize,
    coeff_bits: []const u8,
    plain_modulus: u64,
) !BgvFixture {
    const mods = try seal.modulus.CoeffModulus.create(allocator, degree, coeff_bits);
    defer allocator.free(mods);
    var parms = try seal.params.EncryptionParameters.init(allocator, .bgv);
    errdefer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .none);
    errdefer ctx.deinit();
    return .{ .parms = parms, .ctx = ctx };
}

/// Negacyclic product `lhs * rhs mod (X^N + 1, t)` with inputs in `[0, t)`.
fn expectedNegacyclicProduct(
    allocator: std.mem.Allocator,
    degree: usize,
    lhs: []const u64,
    rhs: []const u64,
    t: u64,
) ![]u64 {
    const out = try allocator.alloc(u64, degree);
    errdefer allocator.free(out);
    const t_i: i128 = @intCast(t);
    for (0..degree) |k| {
        var acc: i128 = 0;
        for (0..degree) |i| {
            const li: i128 = if (i < lhs.len) @intCast(lhs[i]) else 0;
            if (li == 0) continue;
            const rj_index = if (k >= i) k - i else k + degree - i;
            const rj: i128 = if (rj_index < rhs.len) @intCast(rhs[rj_index]) else 0;
            const term = li * rj;
            acc += if (k >= i) term else -term;
        }
        out[k] = @intCast(@mod(acc, t_i));
    }
    return out;
}

test "P2 BGV basic KAT multiplication, square, relinearization and noise budget" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();
    const ct_snapshot = try allocator.dupe(u64, ct.data);
    defer allocator.free(ct_snapshot);

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();

    var product = try evaluator.multiply(&ct, &ct);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    try std.testing.expect(product.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), product.scale);
    try std.testing.expectEqual(@as(u64, 1), product.correction_factor);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &product.parms_id);
    const product_bytes = try savedCiphertextBytes(allocator, &product);
    defer allocator.free(product_bytes);
    try std.testing.expectEqualSlices(u8, raw.product, product_bytes);

    var squared = try evaluator.square(&ct);
    defer squared.deinit();
    const square_bytes = try savedCiphertextBytes(allocator, &squared);
    defer allocator.free(square_bytes);
    try std.testing.expectEqualSlices(u8, raw.square, square_bytes);
    try std.testing.expectEqualSlices(u8, product_bytes, square_bytes);

    var direct_product = try seal.bgv.multiply(allocator, &fx.ctx, &ct, &ct);
    defer direct_product.deinit();
    const direct_bytes = try savedCiphertextBytes(allocator, &direct_product);
    defer allocator.free(direct_bytes);
    try std.testing.expectEqualSlices(u8, product_bytes, direct_bytes);

    var relin_keys = try seal.keys.RelinKeys.load(allocator, &fx.ctx, raw.relin_keys);
    defer relin_keys.deinit();
    var relin = try evaluator.relinearize(&product, &relin_keys);
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 2), relin.size);
    try std.testing.expect(relin.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), relin.scale);
    try std.testing.expectEqual(@as(u64, 1), relin.correction_factor);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &relin.parms_id);
    const relin_bytes = try savedCiphertextBytes(allocator, &relin);
    defer allocator.free(relin_bytes);
    try std.testing.expectEqualSlices(u8, raw.relin, relin_bytes);

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var decrypted = try dec.decrypt(&relin);
    defer decrypted.deinit();
    const plain_bytes = try savedPlaintextBytes(allocator, &decrypted);
    defer allocator.free(plain_bytes);
    try std.testing.expectEqualSlices(u8, raw.decrypted_product_plaintext, plain_bytes);
    try std.testing.expectEqual(raw.noise_budget_product_relin, try dec.invariantNoiseBudget(&relin));

    // The input is untouched by multiplication and relinearization.
    try std.testing.expectEqualSlices(u64, ct_snapshot, ct.data);
}

test "P2 BGV multi-limb multiplication and relinearization" {
    const allocator = std.testing.allocator;
    const degree = 2048;
    const t: u64 = 65537;
    var fx = try bgvFixtureBitsNone(allocator, degree, &.{ 50, 50, 50 }, t);
    defer fx.deinit();
    try std.testing.expectEqual(@as(usize, 2), fx.ctx.firstContextData().params.coeff_modulus.len);
    try std.testing.expectEqual(@as(usize, 3), fx.ctx.keyContextData().params.coeff_modulus.len);

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, .{ 4, 1, 5, 9, 2, 6, 5, 3 });
    defer keygen.deinit();

    var message_a = try seal.plaintext.Plaintext.init(allocator);
    defer message_a.deinit();
    try message_a.resize(degree);
    for (message_a.data, 0..) |*value, i| value.* = (i * 7 + 3) % t;

    var message_b = try seal.plaintext.Plaintext.init(allocator);
    defer message_b.deinit();
    try message_b.resize(degree);
    for (message_b.data, 0..) |*value, i| value.* = (i * 13 + 5) % t;

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 2, 7, 1, 8, 2, 8, 1, 8 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct_a = try enc.encryptSymmetric(&message_a);
    defer ct_a.deinit();
    var ct_b = try enc.encryptSymmetric(&message_b);
    defer ct_b.deinit();
    try std.testing.expectEqual(@as(usize, 2), ct_a.coeff_modulus_size);

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    const square_expected = try expectedNegacyclicProduct(
        allocator,
        degree,
        message_a.data[0..degree],
        message_a.data[0..degree],
        t,
    );
    defer allocator.free(square_expected);

    var product = try evaluator.multiply(&ct_a, &ct_a);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    try std.testing.expect(product.is_ntt_form);
    const product_snapshot = try allocator.dupe(u64, product.data);
    defer allocator.free(product_snapshot);

    var dec_product = try dec.decrypt(&product);
    defer dec_product.deinit();
    try expectDecryptedModuloT(&dec_product, square_expected);

    var relin_keys = try keygen.createRelinKeys();
    defer relin_keys.deinit();
    var relin = try evaluator.relinearize(&product, &relin_keys);
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 2), relin.size);
    try std.testing.expect(relin.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), relin.scale);
    try std.testing.expectEqual(@as(u64, 1), relin.correction_factor);
    try std.testing.expectEqualSlices(u64, &product.parms_id, &relin.parms_id);
    try std.testing.expectEqualSlices(u64, product_snapshot, product.data);

    var dec_relin = try dec.decrypt(&relin);
    defer dec_relin.deinit();
    try expectDecryptedModuloT(&dec_relin, square_expected);
    const budget = try dec.invariantNoiseBudget(&relin);
    try std.testing.expect(budget > 0);

    // Multiplication commutes byte-for-byte, and square matches multiply(a,a).
    var ab = try evaluator.multiply(&ct_a, &ct_b);
    defer ab.deinit();
    var ba = try evaluator.multiply(&ct_b, &ct_a);
    defer ba.deinit();
    const ab_bytes = try savedCiphertextBytes(allocator, &ab);
    defer allocator.free(ab_bytes);
    const ba_bytes = try savedCiphertextBytes(allocator, &ba);
    defer allocator.free(ba_bytes);
    try std.testing.expectEqualSlices(u8, ab_bytes, ba_bytes);

    var aa = try evaluator.multiply(&ct_a, &ct_a);
    defer aa.deinit();
    var squared = try evaluator.square(&ct_a);
    defer squared.deinit();
    const aa_bytes = try savedCiphertextBytes(allocator, &aa);
    defer allocator.free(aa_bytes);
    const squared_bytes = try savedCiphertextBytes(allocator, &squared);
    defer allocator.free(squared_bytes);
    try std.testing.expectEqualSlices(u8, aa_bytes, squared_bytes);
    try std.testing.expectEqualSlices(u64, product.data, aa.data);

    // The product of two distinct fresh ciphertexts decrypts to the
    // negacyclic product of the two messages.
    const product_expected = try expectedNegacyclicProduct(
        allocator,
        degree,
        message_a.data[0..degree],
        message_b.data[0..degree],
        t,
    );
    defer allocator.free(product_expected);
    var dec_ab = try dec.decrypt(&ab);
    defer dec_ab.deinit();
    try expectDecryptedModuloT(&dec_ab, product_expected);
}

test "P2 BGV relinearization negative paths" {
    const allocator = std.testing.allocator;
    const degree = 2048;
    const t: u64 = 65537;
    var fx = try bgvFixtureBits(allocator, degree, &.{ 27, 27 }, t);
    defer fx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, .{ 9, 8, 7, 6, 5, 4, 3, 2 });
    defer keygen.deinit();

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    for (plain.data, 0..) |*value, i| value.* = (i * 17 + 1) % t;

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 3, 1, 4, 1, 5, 9, 2, 6 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var product = try seal.bgv.multiply(allocator, &fx.ctx, &ct, &ct);
    defer product.deinit();
    var relin_keys = try keygen.createRelinKeys();
    defer relin_keys.deinit();

    // Valid input succeeds and reduces to size 2.
    var valid = try seal.bgv.relinearize(allocator, &fx.ctx, &product, &relin_keys);
    defer valid.deinit();
    try std.testing.expectEqual(@as(usize, 2), valid.size);

    // Non-NTT BGV ciphertext.
    var coefficient_product = try product.clone(allocator);
    defer coefficient_product.deinit();
    coefficient_product.is_ntt_form = false;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.relinearize(allocator, &fx.ctx, &coefficient_product, &relin_keys),
    );

    // Size below three.
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.relinearize(allocator, &fx.ctx, &ct, &relin_keys),
    );

    // Not at the first data level.
    var key_level = try seal.ciphertext.Ciphertext.init(allocator);
    defer key_level.deinit();
    try key_level.resize(&fx.ctx, fx.ctx.keyParmsId(), 3);
    key_level.is_ntt_form = true;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.relinearize(allocator, &fx.ctx, &key_level, &relin_keys),
    );

    // Wrong key level and a missing key group.
    var empty_relin = try seal.keys.RelinKeys.init(allocator);
    defer empty_relin.deinit();
    try std.testing.expectError(
        error.InvalidKey,
        seal.bgv.relinearize(allocator, &fx.ctx, &product, &empty_relin),
    );

    var short_group = try seal.keys.RelinKeys.init(allocator);
    defer short_group.deinit();
    short_group.inner.parms_id = fx.ctx.keyParmsId();
    allocator.free(short_group.inner.keys);
    short_group.inner.keys = try allocator.alloc([]seal.keys.PublicKey, 1);
    short_group.inner.keys[0] = try allocator.alloc(seal.keys.PublicKey, 0);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.relinearize(allocator, &fx.ctx, &product, &short_group),
    );

    // Invalid scale and correction factor.
    var bad_scale = try product.clone(allocator);
    defer bad_scale.deinit();
    bad_scale.scale = 2.0;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.relinearize(allocator, &fx.ctx, &bad_scale, &relin_keys),
    );
    bad_scale.scale = 1.0;
    bad_scale.correction_factor = 0;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.relinearize(allocator, &fx.ctx, &bad_scale, &relin_keys),
    );
}

test "P2 BGV modswitch KAT matches modSwitchToNext" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var ciphertext = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ciphertext.deinit();
    try std.testing.expectEqual(@as(usize, 2), ciphertext.coeff_modulus_size);
    try std.testing.expectEqual(@as(u64, 1), ciphertext.correction_factor);
    const snapshot = try allocator.dupe(u64, ciphertext.data);
    defer allocator.free(snapshot);

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var switched = try evaluator.modSwitchToNext(&ciphertext);
    defer switched.deinit();

    try std.testing.expect(switched.is_ntt_form);
    try std.testing.expectEqual(@as(f64, 1.0), switched.scale);
    try std.testing.expectEqual(@as(usize, 2), switched.size);
    try std.testing.expectEqual(@as(usize, 1), switched.coeff_modulus_size);
    try std.testing.expectEqual(raw.correction_factor_switched, switched.correction_factor);
    try std.testing.expectEqual(@as(u64, 65535), switched.correction_factor);
    const next = fx.ctx.nextContextData(ciphertext.parms_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u64, &next.parms_id, &switched.parms_id);

    const switched_bytes = try savedCiphertextBytes(allocator, &switched);
    defer allocator.free(switched_bytes);
    try std.testing.expectEqualSlices(u8, raw.switched, switched_bytes);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var decrypted = try dec.decrypt(&switched);
    defer decrypted.deinit();
    const plaintext_bytes = try savedPlaintextBytes(allocator, &decrypted);
    defer allocator.free(plaintext_bytes);
    try std.testing.expectEqualSlices(u8, raw.decrypted_switched_plaintext, plaintext_bytes);
    try std.testing.expectEqual(raw.noise_budget_switched, try dec.invariantNoiseBudget(&switched));

    // The Evaluator dispatch must match the direct scheme function exactly.
    var direct = try seal.bgv.modSwitchToNext(allocator, &fx.ctx, &ciphertext);
    defer direct.deinit();
    const direct_bytes = try savedCiphertextBytes(allocator, &direct);
    defer allocator.free(direct_bytes);
    try std.testing.expectEqualSlices(u8, switched_bytes, direct_bytes);

    // The input ciphertext is untouched.
    try std.testing.expectEqualSlices(u64, snapshot, ciphertext.data);
}

test "P2 BGV continuous modulus switching to the last level" {
    const allocator = std.testing.allocator;
    const degree = 8192;
    const t: u64 = 65537;
    var fx = try bgvFixtureBits(allocator, degree, &.{ 36, 36, 36, 36 }, t);
    defer fx.deinit();
    try std.testing.expectEqual(@as(usize, 4), fx.ctx.keyContextData().params.coeff_modulus.len);
    const first = fx.ctx.firstContextData();
    try std.testing.expectEqual(@as(usize, 3), first.params.coeff_modulus.len);
    try std.testing.expectEqual(@as(usize, 1), fx.ctx.lastContextData().params.coeff_modulus.len);

    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(degree);
    try fillTestPlaintext(&plain, t);

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();
    try std.testing.expectEqualSlices(u64, &first.parms_id, &ct.parms_id);
    try std.testing.expectEqual(@as(usize, 3), ct.coeff_modulus_size);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    var current = try ct.clone(allocator);
    defer current.deinit();
    var level = first;

    var step: usize = 0;
    while (step < 2) : (step += 1) {
        const next = fx.ctx.nextContextData(current.parms_id) orelse
            return error.TestUnexpectedResult;
        const expected_cf = seal.core.mod_arith.multiplyMod(
            current.correction_factor,
            level.rns_tool.inv_q_last_mod_t,
            level.params.plain_modulus.value,
        );

        const switched = try seal.bgv.modSwitchToNext(allocator, &fx.ctx, &current);
        current.deinit();
        current = switched;

        try std.testing.expectEqualSlices(u64, &next.parms_id, &current.parms_id);
        try std.testing.expectEqual(next.params.coeff_modulus.len, current.coeff_modulus_size);
        try std.testing.expect(current.is_ntt_form);
        try std.testing.expectEqual(@as(f64, 1.0), current.scale);
        try std.testing.expectEqual(expected_cf, current.correction_factor);
        try std.testing.expectEqual(@as(usize, 2), current.size);

        var decrypted = try dec.decrypt(&current);
        defer decrypted.deinit();
        try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);

        level = next;
    }

    try std.testing.expectEqual(@as(usize, 1), current.coeff_modulus_size);
    try std.testing.expectEqualSlices(u64, &fx.ctx.lastParmsId(), &current.parms_id);

    // The last level cannot be switched further.
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.modSwitchToNext(allocator, &fx.ctx, &current),
    );
}

test "P2 BGV modswitch KAT product and balanced sum match SEAL" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var switched = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.switched);
    defer switched.deinit();
    try std.testing.expectEqual(raw.correction_factor_switched, switched.correction_factor);
    try std.testing.expectEqual(@as(u64, 65535), switched.correction_factor);
    try std.testing.expectEqual(@as(usize, 1), switched.coeff_modulus_size);

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();

    var product = try evaluator.multiply(&switched, &switched);
    defer product.deinit();
    try std.testing.expect(product.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 3), product.size);
    try std.testing.expectEqual(@as(usize, 1), product.coeff_modulus_size);
    try std.testing.expectEqualSlices(u64, &switched.parms_id, &product.parms_id);
    const expected_product_cf = seal.core.mod_arith.multiplyMod(
        switched.correction_factor,
        switched.correction_factor,
        raw.plain_modulus,
    );
    try std.testing.expectEqual(expected_product_cf, product.correction_factor);
    try std.testing.expect(product.correction_factor != switched.correction_factor);
    const product_bytes = try savedCiphertextBytes(allocator, &product);
    defer allocator.free(product_bytes);
    try std.testing.expectEqualSlices(u8, raw.product, product_bytes);

    var sum_balanced = try evaluator.add(&switched, &product);
    defer sum_balanced.deinit();
    try std.testing.expect(sum_balanced.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 3), sum_balanced.size);
    try std.testing.expectEqual(@as(usize, 1), sum_balanced.coeff_modulus_size);
    try std.testing.expectEqual(raw.correction_factor_sum, sum_balanced.correction_factor);
    try std.testing.expect(sum_balanced.correction_factor != switched.correction_factor);
    const sum_bytes = try savedCiphertextBytes(allocator, &sum_balanced);
    defer allocator.free(sum_bytes);
    try std.testing.expectEqualSlices(u8, raw.sum_balanced, sum_bytes);

    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var decrypted = try dec.decrypt(&sum_balanced);
    defer decrypted.deinit();
    const plaintext_bytes = try savedPlaintextBytes(allocator, &decrypted);
    defer allocator.free(plaintext_bytes);
    try std.testing.expectEqualSlices(u8, raw.decrypted_sum_plaintext, plaintext_bytes);
    try std.testing.expectEqual(raw.noise_budget_sum, try dec.invariantNoiseBudget(&sum_balanced));
}

test "P2 BGV modswitched ciphertext save/load roundtrips" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var ciphertext = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ciphertext.deinit();
    var switched = try seal.bgv.modSwitchToNext(allocator, &fx.ctx, &ciphertext);
    defer switched.deinit();
    try std.testing.expectEqual(raw.correction_factor_switched, switched.correction_factor);
    try std.testing.expect(switched.correction_factor != 1);

    const first_bytes = try savedCiphertextBytes(allocator, &switched);
    defer allocator.free(first_bytes);
    var loaded = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, first_bytes);
    defer loaded.deinit();

    try std.testing.expectEqual(switched.correction_factor, loaded.correction_factor);
    try std.testing.expectEqual(switched.size, loaded.size);
    try std.testing.expectEqual(switched.coeff_modulus_size, loaded.coeff_modulus_size);
    try std.testing.expectEqual(switched.is_ntt_form, loaded.is_ntt_form);
    try std.testing.expectEqualSlices(u64, &switched.parms_id, &loaded.parms_id);

    const second_bytes = try savedCiphertextBytes(allocator, &loaded);
    defer allocator.free(second_bytes);
    try std.testing.expectEqualSlices(u8, first_bytes, second_bytes);
}

test "P2 BGV modswitch negative paths" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvModswitch(allocator, @embedFile("kat/p2_bgv_modswitch.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();

    var ciphertext = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ciphertext.deinit();
    var coefficient = try ciphertext.clone(allocator);
    defer coefficient.deinit();
    coefficient.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&coefficient));
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.modSwitchToNext(allocator, &fx.ctx, &coefficient),
    );

    // The KAT switched ciphertext is already at the last level.
    var last = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.switched);
    defer last.deinit();
    try std.testing.expectEqualSlices(u64, &fx.ctx.lastParmsId(), &last.parms_id);
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&last));
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.modSwitchToNext(allocator, &fx.ctx, &last),
    );

    // A single-modulus context has first level == last level.
    var single_fx = try bgvFixtureBits(allocator, 1024, &.{27}, 65537);
    defer single_fx.deinit();
    try std.testing.expectEqualSlices(u64, &single_fx.ctx.firstParmsId(), &single_fx.ctx.lastParmsId());
    var single = try seal.ciphertext.Ciphertext.init(allocator);
    defer single.deinit();
    try single.resize(&single_fx.ctx, single_fx.ctx.firstParmsId(), 2);
    single.is_ntt_form = true;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bgv.modSwitchToNext(allocator, &single_fx.ctx, &single),
    );
}

test "P2 BFV modswitch regression through the Evaluator" {
    const allocator = std.testing.allocator;
    const degree = 4096;
    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    const mods = try seal.modulus.CoeffModulus.create(allocator, degree, &.{ 50, 40, 18 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    try std.testing.expectEqual(@as(usize, 3), ctx.keyContextData().params.coeff_modulus.len);
    const first = ctx.firstContextData();
    try std.testing.expectEqual(@as(usize, 2), first.params.coeff_modulus.len);

    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &ctx,
        .{ 8, 7, 6, 5, 4, 3, 2, 1 },
    );
    defer keygen.deinit();
    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(4);
    plain.data[0] = 5;
    plain.data[1] = 7;
    plain.data[2] = 9;
    plain.data[3] = 11;

    var enc = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();
    try std.testing.expectEqualSlices(u64, &first.parms_id, &ct.parms_id);
    try std.testing.expectEqual(@as(usize, 2), ct.coeff_modulus_size);
    try std.testing.expect(!ct.is_ntt_form);

    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    defer evaluator.deinit();
    var via = try evaluator.modSwitchToNext(&ct);
    defer via.deinit();
    try std.testing.expect(!via.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 1), via.coeff_modulus_size);
    try std.testing.expectEqualSlices(u64, &ctx.lastParmsId(), &via.parms_id);
    try std.testing.expectEqual(@as(u64, 1), via.correction_factor);

    var direct = try seal.bfv.modSwitchToNext(allocator, &ctx, &ct);
    defer direct.deinit();
    const via_bytes = try savedCiphertextBytes(allocator, &via);
    defer allocator.free(via_bytes);
    const direct_bytes = try savedCiphertextBytes(allocator, &direct);
    defer allocator.free(direct_bytes);
    try std.testing.expectEqualSlices(u8, via_bytes, direct_bytes);

    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, keygen.secretKey());
    var decrypted = try dec.decrypt(&via);
    defer decrypted.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);

    // BFV NTT-form ciphertexts are rejected by the Evaluator dispatch.
    var ntt_ct = try evaluator.transformToNtt(&ct);
    defer ntt_ct.deinit();
    try std.testing.expect(ntt_ct.is_ntt_form);
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&ntt_ct));
}

test "P2 BGV keySwitchPoly negative paths" {
    const allocator = std.testing.allocator;
    var fx = try bgvFixtureBits(allocator, 1024, &.{27}, 65537);
    defer fx.deinit();
    const level = fx.ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const decomp = level.params.coeff_modulus.len;
    try std.testing.expectEqual(@as(usize, 1), decomp);

    const target = try allocator.alloc(u64, degree * decomp);
    defer allocator.free(target);
    @memset(target, 0);

    var valid_shape = try seal.keys.KSwitchKeys.init(allocator);
    defer valid_shape.deinit();
    valid_shape.parms_id = fx.ctx.keyParmsId();
    allocator.free(valid_shape.keys);
    valid_shape.keys = try allocator.alloc([]seal.keys.PublicKey, 1);
    valid_shape.keys[0] = try allocator.alloc(seal.keys.PublicKey, 1);
    valid_shape.keys[0][0] = try seal.keys.PublicKey.init(allocator);

    // Wrong data level (key level instead of first data level).
    try std.testing.expectError(
        error.InvalidArgument,
        seal.core.rlwe.keySwitchPoly(allocator, &fx.ctx, fx.ctx.keyParmsId(), target, &valid_shape, 0),
    );

    // Key index out of range.
    try std.testing.expectError(
        error.InvalidArgument,
        seal.core.rlwe.keySwitchPoly(allocator, &fx.ctx, fx.ctx.firstParmsId(), target, &valid_shape, 1),
    );

    // Target length must be N * decomp.
    try std.testing.expectError(
        error.InvalidArgument,
        seal.core.rlwe.keySwitchPoly(
            allocator,
            &fx.ctx,
            fx.ctx.firstParmsId(),
            target[0 .. target.len - 1],
            &valid_shape,
            0,
        ),
    );

    // Wrong key set level.
    var wrong_level = try seal.keys.KSwitchKeys.init(allocator);
    defer wrong_level.deinit();
    wrong_level.parms_id = fx.ctx.firstParmsId();
    try std.testing.expectError(
        error.InvalidArgument,
        seal.core.rlwe.keySwitchPoly(allocator, &fx.ctx, fx.ctx.firstParmsId(), target, &wrong_level, 0),
    );

    // Key group shorter than the decomposition modulus count.
    var short_group = try seal.keys.KSwitchKeys.init(allocator);
    defer short_group.deinit();
    short_group.parms_id = fx.ctx.keyParmsId();
    allocator.free(short_group.keys);
    short_group.keys = try allocator.alloc([]seal.keys.PublicKey, 1);
    short_group.keys[0] = try allocator.alloc(seal.keys.PublicKey, 0);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.core.rlwe.keySwitchPoly(allocator, &fx.ctx, fx.ctx.firstParmsId(), target, &short_group, 0),
    );

    // Well-formed sizes reach public-key validation, which rejects the empty
    // public key.
    try std.testing.expectError(
        error.InvalidArgument,
        seal.core.rlwe.keySwitchPoly(allocator, &fx.ctx, fx.ctx.firstParmsId(), target, &valid_shape, 0),
    );
}

fn bfvFixtureModuli(
    allocator: std.mem.Allocator,
    degree: usize,
    coeff_modulus: []const u64,
    plain_modulus: u64,
) !BgvFixture {
    const mods = try allocator.alloc(seal.modulus.Modulus, coeff_modulus.len);
    defer allocator.free(mods);
    for (coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    errdefer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    errdefer ctx.deinit();
    return .{ .parms = parms, .ctx = ctx };
}

test "P2 BFV batching KAT matches BatchEncoder" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBatchBfv(allocator, @embedFile("kat/p2_batch_bfv.json"));
    defer raw.deinit();
    var fx = try bfvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();
    try std.testing.expectEqual(raw.poly_modulus_degree, encoder.slotCount());
    try std.testing.expectEqual(raw.poly_modulus_degree, encoder.roots.len);
    try std.testing.expectEqual(raw.poly_modulus_degree, encoder.index_map.len);
    const tables = fx.ctx.firstContextData().plain_ntt_tables orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(tables.root, encoder.roots[0]);

    var encoded = try encoder.encodeUnsigned(raw.slots);
    defer encoded.deinit();
    try std.testing.expect(!encoded.isNttForm());
    try std.testing.expectEqual(@as(usize, raw.poly_modulus_degree), encoded.coeff_count);
    try std.testing.expectEqual(@as(f64, 1.0), encoded.scale);
    try std.testing.expectEqualSlices(u64, &seal.context.parms_id_zero, &encoded.parms_id);
    const encoded_bytes = try savedPlaintextBytes(allocator, &encoded);
    defer allocator.free(encoded_bytes);
    try std.testing.expectEqualSlices(u8, raw.encoded, encoded_bytes);

    var loaded = try seal.plaintext.Plaintext.load(allocator, &fx.ctx, raw.encoded);
    defer loaded.deinit();
    const loaded_snapshot = try allocator.dupe(u64, loaded.data);
    defer allocator.free(loaded_snapshot);
    const decoded = try encoder.decodeUnsigned(&loaded);
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(u64, raw.decoded, decoded);
    try std.testing.expectEqualSlices(u64, loaded_snapshot, loaded.data);

    var signed_encoded = try encoder.encodeSigned(raw.signed_values);
    defer signed_encoded.deinit();
    const signed_bytes = try savedPlaintextBytes(allocator, &signed_encoded);
    defer allocator.free(signed_bytes);
    try std.testing.expectEqualSlices(u8, raw.signed_encoded, signed_bytes);

    var signed_loaded = try seal.plaintext.Plaintext.load(allocator, &fx.ctx, raw.signed_encoded);
    defer signed_loaded.deinit();
    const signed_decoded = try encoder.decodeSigned(&signed_loaded);
    defer allocator.free(signed_decoded);
    try std.testing.expectEqualSlices(i64, raw.signed_decoded, signed_decoded);
}

test "P2 BGV BatchEncoder encodes and decodes unsigned and signed slots" {
    const allocator = std.testing.allocator;
    const degree = 4096;
    const t: u64 = 65537;
    var fx = try bgvFixtureBits(allocator, degree, &.{ 50, 50 }, t);
    defer fx.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();
    try std.testing.expectEqual(degree, encoder.slotCount());
    try std.testing.expectEqual(degree, encoder.roots.len);
    try std.testing.expectEqual(degree, encoder.index_map.len);
    const tables = fx.ctx.firstContextData().plain_ntt_tables orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(tables.root, encoder.roots[0]);

    const unsigned = try allocator.alloc(u64, degree);
    defer allocator.free(unsigned);
    for (unsigned, 0..) |*value, i| value.* = (i * 1237 + 5) % t;
    unsigned[0] = 0;
    unsigned[1] = t - 1;
    unsigned[2] = t / 2;
    unsigned[3] = t / 2 - 1;

    var encoded = try encoder.encodeUnsigned(unsigned);
    defer encoded.deinit();
    try std.testing.expect(!encoded.isNttForm());
    try std.testing.expectEqual(@as(usize, degree), encoded.coeff_count);
    try std.testing.expectEqual(@as(f64, 1.0), encoded.scale);
    try std.testing.expectEqualSlices(u64, &seal.context.parms_id_zero, &encoded.parms_id);
    const decoded = try encoder.decodeUnsigned(&encoded);
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(u64, unsigned, decoded);

    const signed = try allocator.alloc(i64, degree);
    defer allocator.free(signed);
    for (signed, 0..) |*value, i| {
        const magnitude: i64 = @intCast((i * 977) % 32769);
        value.* = if (i % 2 == 0) magnitude else -magnitude;
    }
    signed[0] = 0;
    signed[1] = 32768; // t / 2
    signed[2] = -32768; // -t / 2
    signed[3] = 32767;
    signed[4] = -32767;

    var signed_encoded = try encoder.encodeSigned(signed);
    defer signed_encoded.deinit();
    const signed_decoded = try encoder.decodeSigned(&signed_encoded);
    defer allocator.free(signed_decoded);
    try std.testing.expectEqualSlices(i64, signed, signed_decoded);

    // Partial vectors leave the remaining slots zero.
    var partial = try encoder.encodeUnsigned(unsigned[0..5]);
    defer partial.deinit();
    const partial_decoded = try encoder.decodeUnsigned(&partial);
    defer allocator.free(partial_decoded);
    try std.testing.expectEqualSlices(u64, unsigned[0..5], partial_decoded[0..5]);
    for (partial_decoded[5..]) |value| try std.testing.expectEqual(@as(u64, 0), value);

    var partial_signed = try encoder.encodeSigned(signed[0..5]);
    defer partial_signed.deinit();
    const partial_signed_decoded = try encoder.decodeSigned(&partial_signed);
    defer allocator.free(partial_signed_decoded);
    try std.testing.expectEqualSlices(i64, signed[0..5], partial_signed_decoded[0..5]);
    for (partial_signed_decoded[5..]) |value| try std.testing.expectEqual(@as(i64, 0), value);
}

test "P2 BGV basic KAT BatchEncoder decodes decrypted slots" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();
    var plain = try dec.decrypt(&ct);
    defer plain.deinit();
    const slots = try encoder.decodeUnsigned(&plain);
    defer allocator.free(slots);
    try std.testing.expectEqualSlices(u64, raw.decrypted_slots, slots);

    // R26: Task 8 deferred the slots-square check until BatchEncoder existed.
    var relin = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.relin);
    defer relin.deinit();
    var product_plain = try dec.decrypt(&relin);
    defer product_plain.deinit();
    const product_slots = try encoder.decodeUnsigned(&product_plain);
    defer allocator.free(product_slots);
    try std.testing.expectEqualSlices(u64, raw.decrypted_product_slots, product_slots);
}

test "P2 BatchEncoder negative paths" {
    const allocator = std.testing.allocator;

    // t = 12289 has no primitive 2N = 8192-th root of unity, so batching is off.
    var non_batch_fx = try bgvFixtureBits(allocator, 4096, &.{ 50, 50 }, 12289);
    defer non_batch_fx.deinit();
    try std.testing.expect(!non_batch_fx.ctx.firstContextData().qualifiers.using_batching);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.batchencoder.BatchEncoder.init(allocator, &non_batch_fx.ctx),
    );

    const degree = 4096;
    const t: u64 = 65537;
    var fx = try bgvFixtureBits(allocator, degree, &.{ 50, 50 }, t);
    defer fx.deinit();
    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();

    const too_many = try allocator.alloc(u64, degree + 1);
    defer allocator.free(too_many);
    @memset(too_many, 0);
    try std.testing.expectError(error.InvalidArgument, encoder.encodeUnsigned(too_many));
    const too_many_signed = try allocator.alloc(i64, degree + 1);
    defer allocator.free(too_many_signed);
    @memset(too_many_signed, 0);
    try std.testing.expectError(error.InvalidArgument, encoder.encodeSigned(too_many_signed));

    // Values must be smaller than the plain modulus...
    try std.testing.expectError(error.InvalidArgument, encoder.encodeUnsigned(&.{t}));
    try std.testing.expectError(error.InvalidArgument, encoder.encodeUnsigned(&.{ 0, t + 1 }));

    // ... and signed magnitudes at most t / 2.
    try std.testing.expectError(error.InvalidArgument, encoder.encodeSigned(&.{@as(i64, 32769)}));
    try std.testing.expectError(error.InvalidArgument, encoder.encodeSigned(&.{@as(i64, -32769)}));
    try std.testing.expectError(
        error.InvalidArgument,
        encoder.encodeSigned(&.{@as(i64, std.math.minInt(i64))}),
    );

    // NTT-form plaintexts cannot be decoded.
    var ntt_plain = try seal.plaintext.Plaintext.init(allocator);
    defer ntt_plain.deinit();
    try ntt_plain.resize(degree);
    ntt_plain.parms_id = fx.ctx.firstParmsId();
    try std.testing.expectError(error.InvalidArgument, encoder.decodeUnsigned(&ntt_plain));
    try std.testing.expectError(error.InvalidArgument, encoder.decodeSigned(&ntt_plain));

    // A coefficient count above the slot count is rejected.
    var oversized = try seal.plaintext.Plaintext.init(allocator);
    defer oversized.deinit();
    try oversized.resize(degree + 1);
    try std.testing.expectError(error.InvalidArgument, encoder.decodeUnsigned(&oversized));
    try std.testing.expectError(error.InvalidArgument, encoder.decodeSigned(&oversized));

    // A data buffer shorter than the declared coefficient count is rejected.
    var inconsistent = try seal.plaintext.Plaintext.init(allocator);
    defer inconsistent.deinit();
    try inconsistent.resize(10);
    inconsistent.coeff_count = 20;
    try std.testing.expectError(error.InvalidArgument, encoder.decodeUnsigned(&inconsistent));
    try std.testing.expectError(error.InvalidArgument, encoder.decodeSigned(&inconsistent));

    // A coefficient-form value at or above the plain modulus is rejected.
    var out_of_range = try seal.plaintext.Plaintext.init(allocator);
    defer out_of_range.deinit();
    try out_of_range.resize(4);
    out_of_range.data[2] = t;
    try std.testing.expectError(error.InvalidArgument, encoder.decodeUnsigned(&out_of_range));
    try std.testing.expectError(error.InvalidArgument, encoder.decodeSigned(&out_of_range));
}

fn expectKatGaloisKeys(ctx: *const seal.context.SealContext, raw: []const u8) !void {
    const allocator = std.testing.allocator;
    const n: u32 = @intCast(ctx.keyContextData().params.poly_modulus_degree);
    const degree: usize = n;
    const decomp = ctx.firstContextData().params.coeff_modulus.len;

    var gk = try seal.keys.GaloisKeys.load(allocator, ctx, raw);
    defer gk.deinit();
    try std.testing.expectEqual(degree, gk.inner.keys.len);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &gk.inner.parms_id);

    // SEAL writes the exact same nested KSwitchKeys layout; resaving must be
    // byte-identical to the KAT blob.
    try std.testing.expectEqual(raw.len, gk.saveSize());
    const bytes = try allocator.alloc(u8, gk.saveSize());
    defer allocator.free(bytes);
    var writer = seal.serialization.Writer.init(bytes);
    try gk.save(&writer);
    try std.testing.expectEqualSlices(u8, raw, bytes);

    // Steps {1, 0} generate only the elements 3 and 2N - 1.
    try std.testing.expect(gk.hasKey(3));
    try std.testing.expect(gk.hasKey(2 * n - 1));
    try std.testing.expect(!gk.hasKey(5));
    try std.testing.expectEqual(decomp, (try gk.key(3)).len);
    try std.testing.expectEqual(decomp, (try gk.key(2 * n - 1)).len);

    for (gk.inner.keys, 0..) |group, index| {
        if (index == 1 or index == degree - 1) {
            try std.testing.expectEqual(decomp, group.len);
            for (group) |*pk| {
                try std.testing.expect(pk.ct.is_ntt_form);
                try std.testing.expectEqual(@as(usize, 2), pk.ct.size);
                try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &pk.ct.parms_id);
            }
        } else {
            try std.testing.expectEqual(@as(usize, 0), group.len);
        }
    }
}

test "P2 BFV Galois KAT matches GaloisKeys serialization" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadGaloisBfv(allocator, @embedFile("kat/p2_galois_bfv.json"));
    defer raw.deinit();
    var fx = try bfvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();
    try expectKatGaloisKeys(&fx.ctx, raw.galois_keys);
}

test "P2 BGV basic KAT Galois keys match serialization" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();
    try expectKatGaloisKeys(&fx.ctx, raw.galois_keys);
}

fn expectTwoStepGaloisKeys(keygen: *seal.key_generator.KeyGenerator) !void {
    const allocator = std.testing.allocator;
    const ctx = keygen.ctx;
    const degree: usize = ctx.keyContextData().params.poly_modulus_degree;
    const n: u32 = @intCast(degree);
    const decomp = ctx.firstContextData().params.coeff_modulus.len;

    var gk = try keygen.createGaloisKeys(&.{ 1, 0 });
    defer gk.deinit();
    try std.testing.expectEqual(degree, gk.inner.keys.len);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &gk.inner.parms_id);
    try std.testing.expect(gk.hasKey(3));
    try std.testing.expect(gk.hasKey(2 * n - 1));
    try std.testing.expect(!gk.hasKey(5));
    try std.testing.expectEqual(decomp, (try gk.key(3)).len);
    try std.testing.expectEqual(decomp, (try gk.key(2 * n - 1)).len);

    var nonempty: usize = 0;
    for (gk.inner.keys) |group| {
        if (group.len != 0) nonempty += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), nonempty);

    // Save/load byte roundtrip.
    const bytes = try allocator.alloc(u8, gk.saveSize());
    defer allocator.free(bytes);
    var writer = seal.serialization.Writer.init(bytes);
    try gk.save(&writer);
    var loaded = try seal.keys.GaloisKeys.load(allocator, ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqualSlices(u64, &gk.inner.parms_id, &loaded.inner.parms_id);
    try std.testing.expectEqual(degree, loaded.inner.keys.len);
    try std.testing.expect(loaded.hasKey(3));
    try std.testing.expect(loaded.hasKey(2 * n - 1));
    const resaved = try allocator.alloc(u8, loaded.saveSize());
    defer allocator.free(resaved);
    var resaved_writer = seal.serialization.Writer.init(resaved);
    try loaded.save(&resaved_writer);
    try std.testing.expectEqualSlices(u8, bytes, resaved);

    // Duplicate steps reuse the generated group instead of adding a new one.
    var duplicate = try keygen.createGaloisKeys(&.{ 1, 0, 1, 0, 1 });
    defer duplicate.deinit();
    nonempty = 0;
    for (duplicate.inner.keys) |group| {
        if (group.len != 0) nonempty += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), nonempty);
    try std.testing.expect(duplicate.hasKey(3));
    try std.testing.expect(duplicate.hasKey(2 * n - 1));
}

test "P2 generated BFV Galois keys expose and roundtrip steps 1 and 0" {
    const allocator = std.testing.allocator;
    var fx = try bfvFixtureModuli(allocator, 2048, &.{ 134111233, 134176769 }, 65537);
    defer fx.deinit();
    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    try expectTwoStepGaloisKeys(&keygen);
}

test "P2 generated BGV Galois keys expose and roundtrip steps 1 and 0" {
    const allocator = std.testing.allocator;
    var fx = try bgvFixtureBits(allocator, 4096, &.{ 50, 50 }, 65537);
    defer fx.deinit();
    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    try expectTwoStepGaloisKeys(&keygen);
}

test "P2 createGaloisKeysAll covers every getEltsAll element" {
    const allocator = std.testing.allocator;
    var fx = try bfvFixtureModuli(allocator, 2048, &.{ 134111233, 134176769 }, 65537);
    defer fx.deinit();
    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    const degree: usize = fx.ctx.keyContextData().params.poly_modulus_degree;
    const decomp = fx.ctx.firstContextData().params.coeff_modulus.len;

    var gk = try keygen.createGaloisKeysAll();
    defer gk.deinit();
    try std.testing.expectEqual(degree, gk.inner.keys.len);
    try std.testing.expectEqualSlices(u64, &fx.ctx.keyParmsId(), &gk.inner.parms_id);

    var tool = try seal.galois.GaloisTool.init(allocator, degree);
    defer tool.deinit();
    const elts = try tool.getEltsAll(allocator);
    defer allocator.free(elts);
    try std.testing.expectEqual(@as(usize, 21), elts.len);
    try std.testing.expectEqual(@as(u32, 4095), elts[0]);

    // The first element is 2N - 1 and occupies the last group.
    try std.testing.expectEqual(@as(u32, 4095), 2 * @as(u32, @intCast(degree)) - 1);
    try std.testing.expect(gk.hasKey(4095));
    try std.testing.expect(gk.hasKey(3));
    try std.testing.expect(gk.hasKey(2731)); // 3^-1 mod 4096
    try std.testing.expect(gk.inner.keys[degree - 1].len != 0);
    for (elts) |elt| {
        try std.testing.expect(gk.hasKey(elt));
        try std.testing.expectEqual(decomp, (try gk.key(elt)).len);
    }

    // getEltsAll returns 2*logN - 1 entries, but the last positive and
    // negative powers coincide: 3^512 = 3^-512 = 2049 (mod 4096). SEAL's
    // has_key dedup therefore yields 2*logN - 2 distinct groups.
    var distinct: usize = 0;
    for (elts, 0..) |elt, i| {
        var seen = false;
        for (elts[0..i]) |previous| {
            if (previous == elt) {
                seen = true;
                break;
            }
        }
        if (!seen) distinct += 1;
    }
    try std.testing.expectEqual(@as(usize, 20), distinct);
    var nonempty: usize = 0;
    for (gk.inner.keys) |group| {
        if (group.len != 0) {
            nonempty += 1;
            try std.testing.expectEqual(decomp, group.len);
        }
    }
    try std.testing.expectEqual(distinct, nonempty);
}

test "P2 Galois key negative paths" {
    const allocator = std.testing.allocator;
    var fx = try bfvFixtureModuli(allocator, 2048, &.{ 134111233, 134176769 }, 65537);
    defer fx.deinit();
    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    // Steps must satisfy |step| < N/2.
    try std.testing.expectError(error.InvalidArgument, keygen.createGaloisKeys(&.{1024}));
    try std.testing.expectError(error.InvalidArgument, keygen.createGaloisKeys(&.{-1024}));
    try std.testing.expectError(
        error.InvalidArgument,
        keygen.createGaloisKeys(&.{std.math.maxInt(i32)}),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        keygen.createGaloisKeys(&.{std.math.minInt(i32)}),
    );

    var gk = try keygen.createGaloisKeys(&.{ 1, 0 });
    defer gk.deinit();
    try std.testing.expect(!gk.hasKey(0));
    try std.testing.expect(!gk.hasKey(2));
    try std.testing.expect(!gk.hasKey(4096));
    try std.testing.expect(!gk.hasKey(4097));
    try std.testing.expect(!gk.hasKey(5));
    try std.testing.expect(!gk.hasKey(std.math.maxInt(u32)));
    try std.testing.expectError(error.InvalidArgument, gk.key(0));
    try std.testing.expectError(error.InvalidArgument, gk.key(5));
    try std.testing.expectError(error.InvalidArgument, gk.key(4097));

    const bytes = try allocator.alloc(u8, gk.saveSize());
    defer allocator.free(bytes);
    var writer = seal.serialization.Writer.init(bytes);
    try gk.save(&writer);

    const tampered = try allocator.dupe(u8, bytes);
    defer allocator.free(tampered);
    // dim1 is at header (16) + parms_id (32).
    std.mem.writeInt(u64, tampered[16 + 32 ..][0..8], 1, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.keys.GaloisKeys.load(allocator, &fx.ctx, tampered),
    );
    std.mem.writeInt(u64, tampered[16 + 32 ..][0..8], 2048, .little);

    std.mem.writeInt(u64, tampered[16..][0..8], 0, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.keys.GaloisKeys.load(allocator, &fx.ctx, tampered),
    );

    try std.testing.expectError(
        error.InvalidArgument,
        seal.keys.GaloisKeys.load(allocator, &fx.ctx, bytes[0 .. bytes.len - 1]),
    );

    // A single coefficient modulus provides no keyswitching levels.
    var single_fx = try bgvFixtureBits(allocator, 2048, &.{27}, 65537);
    defer single_fx.deinit();
    try std.testing.expectEqualSlices(u64, &single_fx.ctx.firstParmsId(), &single_fx.ctx.keyParmsId());
    var single_keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &single_fx.ctx,
        .{ 9, 9, 9, 9, 9, 9, 9, 9 },
    );
    defer single_keygen.deinit();
    try std.testing.expectError(
        error.InvalidArgument,
        single_keygen.createGaloisKeys(&.{1}),
    );
}

fn expectKatRotation(
    allocator: std.mem.Allocator,
    evaluator: *seal.evaluator.Evaluator,
    dec: *seal.decryptor.Decryptor,
    encoder: *seal.batchencoder.BatchEncoder,
    gk: *const seal.keys.GaloisKeys,
    ct: *const seal.ciphertext.Ciphertext,
    steps: ?i32,
    raw_ct: []const u8,
    raw_slots: []const u64,
    raw_budget: u32,
) !void {
    var rotated = if (steps) |s|
        try evaluator.rotateRows(ct, s, gk)
    else
        try evaluator.rotateColumns(ct, gk);
    defer rotated.deinit();

    try std.testing.expectEqual(raw_ct.len, rotated.saveSize());
    const buffer = try allocator.alloc(u8, rotated.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try rotated.save(&writer);
    try std.testing.expectEqualSlices(u8, raw_ct, buffer);

    var decrypted = try dec.decrypt(&rotated);
    defer decrypted.deinit();
    const slots = try encoder.decodeUnsigned(&decrypted);
    defer allocator.free(slots);
    try std.testing.expectEqualSlices(u64, raw_slots, slots);
    try std.testing.expectEqual(raw_budget, try dec.invariantNoiseBudget(&rotated));
}

test "P2 BFV Galois KAT matches rotateRows and rotateColumns" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadGaloisBfv(allocator, @embedFile("kat/p2_galois_bfv.json"));
    defer raw.deinit();
    var fx = try bfvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var gk = try seal.keys.GaloisKeys.load(allocator, &fx.ctx, raw.galois_keys);
    defer gk.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();

    try expectKatRotation(
        allocator,
        &evaluator,
        &dec,
        &encoder,
        &gk,
        &ct,
        1,
        raw.rotate_rows_1,
        raw.decrypted_rotate_rows_slots,
        raw.noise_budget_rotate_rows,
    );
    try expectKatRotation(
        allocator,
        &evaluator,
        &dec,
        &encoder,
        &gk,
        &ct,
        null,
        raw.rotate_columns,
        raw.decrypted_rotate_columns_slots,
        raw.noise_budget_rotate_columns,
    );

    // applyGalois with the step-1 element must equal rotateRows(1) exactly.
    var via_elt = try evaluator.applyGalois(&ct, 3, &gk);
    defer via_elt.deinit();
    var rows = try evaluator.rotateRows(&ct, 1, &gk);
    defer rows.deinit();
    try std.testing.expectEqualSlices(u64, rows.data, via_elt.data);
    try std.testing.expectEqual(rows.correction_factor, via_elt.correction_factor);
}

test "P2 BGV basic KAT matches rotateRows and rotateColumns" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var gk = try seal.keys.GaloisKeys.load(allocator, &fx.ctx, raw.galois_keys);
    defer gk.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();

    try expectKatRotation(
        allocator,
        &evaluator,
        &dec,
        &encoder,
        &gk,
        &ct,
        1,
        raw.rotate_rows_1,
        raw.decrypted_rotate_rows_slots,
        raw.noise_budget_rotate_rows,
    );
    try expectKatRotation(
        allocator,
        &evaluator,
        &dec,
        &encoder,
        &gk,
        &ct,
        null,
        raw.rotate_columns,
        raw.decrypted_rotate_columns_slots,
        raw.noise_budget_rotate_columns,
    );

    var via_elt = try evaluator.applyGalois(&ct, 3, &gk);
    defer via_elt.deinit();
    var rows = try evaluator.rotateRows(&ct, 1, &gk);
    defer rows.deinit();
    try std.testing.expectEqualSlices(u64, rows.data, via_elt.data);
    try std.testing.expectEqual(rows.correction_factor, via_elt.correction_factor);
}

test "P2 BFV rotation composes NAF steps on generated keys" {
    const allocator = std.testing.allocator;
    const mods = try seal.modulus.CoeffModulus.create(allocator, 4096, &.{ 50, 50 });
    defer allocator.free(mods);
    const moduli = try allocator.alloc(u64, mods.len);
    defer allocator.free(moduli);
    for (mods, 0..) |m, i| moduli[i] = m.value;
    var fx = try bfvFixtureModuli(allocator, 4096, moduli, 65537);
    defer fx.deinit();

    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &fx.ctx,
        .{ 9, 7, 5, 3, 1, 2, 4, 6 },
    );
    defer keygen.deinit();
    var gk = try keygen.createGaloisKeys(&.{ 1, 4, -1, -4, 0 });
    defer gk.deinit();
    try std.testing.expect(gk.hasKey(3));
    try std.testing.expect(gk.hasKey(2 * 4096 - 1));
    try std.testing.expect(gk.hasKey(81));
    try std.testing.expect(gk.hasKey(try (fx.ctx.keyContextData().galois_tool).getEltFromStep(-4)));

    var encoder = try seal.batchencoder.BatchEncoder.init(allocator, &fx.ctx);
    defer encoder.deinit();
    const width = encoder.slotCount() / 2;

    // Values 0..7 fill the head of row 0; every other slot encodes as zero.
    const values = try allocator.alloc(u64, width);
    defer allocator.free(values);
    for (values, 0..) |*value, i| value.* = if (i < 8) i else 0;
    var plain = try encoder.encodeUnsigned(values);
    defer plain.deinit();
    var encryptor = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer encryptor.deinit();
    encryptor.setSecretKey(keygen.secretKey());
    var ct = try encryptor.encryptSymmetric(&plain);
    defer ct.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    // rotateRows(3): no key covers elt 27, so the NAF terms -1 and 4 compose.
    var rotated = try evaluator.rotateRows(&ct, 3, &gk);
    defer rotated.deinit();
    var decrypted = try dec.decrypt(&rotated);
    defer decrypted.deinit();
    const slots = try encoder.decodeUnsigned(&decrypted);
    defer allocator.free(slots);
    for (0..8) |i| {
        try std.testing.expectEqual(values[(i + 3) % width], slots[i]);
    }
    // Slots past the rotated head stay zero; the wrap carries values 0..3.
    for (slots[8 .. width - 3]) |slot| try std.testing.expectEqual(@as(u64, 0), slot);
    try std.testing.expectEqual(values[0], slots[width - 3]);
    try std.testing.expectEqual(values[1], slots[width - 2]);
    try std.testing.expectEqual(values[2], slots[width - 1]);
    try std.testing.expect((try dec.invariantNoiseBudget(&rotated)) > 0);

    // rotateRows(-4) rotates right through its dedicated key.
    var right = try evaluator.rotateRows(&ct, -4, &gk);
    defer right.deinit();
    var right_decrypted = try dec.decrypt(&right);
    defer right_decrypted.deinit();
    const right_slots = try encoder.decodeUnsigned(&right_decrypted);
    defer allocator.free(right_slots);
    for (0..8) |i| {
        const column: usize = @intCast(@mod(@as(i64, @intCast(i)) - 4, @as(i64, @intCast(width))));
        try std.testing.expectEqual(values[column], right_slots[i]);
    }

    // rotateRows(0) is a byte-identical clone.
    var idle = try evaluator.rotateRows(&ct, 0, &gk);
    defer idle.deinit();
    try std.testing.expectEqual(ct.saveSize(), idle.saveSize());
    const ct_bytes = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(ct_bytes);
    var ct_writer = seal.serialization.Writer.init(ct_bytes);
    try ct.save(&ct_writer);
    const idle_bytes = try allocator.alloc(u8, idle.saveSize());
    defer allocator.free(idle_bytes);
    var idle_writer = seal.serialization.Writer.init(idle_bytes);
    try idle.save(&idle_writer);
    try std.testing.expectEqualSlices(u8, ct_bytes, idle_bytes);
}

test "P2 negative matrix across schemes, forms and levels" {
    const allocator = std.testing.allocator;
    var raw = try p2.loadBgvBasic(allocator, @embedFile("kat/p2_bgv_basic.json"));
    defer raw.deinit();
    var fx = try bgvFixtureModuli(allocator, raw.poly_modulus_degree, raw.coeff_modulus, raw.plain_modulus);
    defer fx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    var relin = try seal.keys.RelinKeys.load(allocator, &fx.ctx, raw.relin_keys);
    defer relin.deinit();
    var gk = try seal.keys.GaloisKeys.load(allocator, &fx.ctx, raw.galois_keys);
    defer gk.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(8);
    for (plain.data, 0..) |*value, i| value.* = i + 1;

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);

    // Coefficient-form BGV ciphertexts are rejected by every BGV entry point.
    var coeff_ct = try evaluator.transformFromNtt(&ct);
    defer coeff_ct.deinit();
    try std.testing.expectError(error.InvalidArgument, evaluator.add(&coeff_ct, &ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.sub(&coeff_ct, &ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.multiply(&coeff_ct, &ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.square(&coeff_ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.relinearize(&coeff_ct, &relin));
    try std.testing.expectError(error.InvalidArgument, evaluator.addPlain(&coeff_ct, &plain));
    try std.testing.expectError(error.InvalidArgument, evaluator.subPlain(&coeff_ct, &plain));
    try std.testing.expectError(error.InvalidArgument, evaluator.multiplyPlain(&coeff_ct, &plain));
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&coeff_ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.applyGalois(&coeff_ct, 3, &gk));
    try std.testing.expectError(error.InvalidArgument, evaluator.rotateRows(&coeff_ct, 1, &gk));
    try std.testing.expectError(error.InvalidArgument, evaluator.rotateColumns(&coeff_ct, &gk));
    try std.testing.expectError(error.InvalidArgument, dec.decrypt(&coeff_ct));
    try std.testing.expectError(error.InvalidArgument, dec.invariantNoiseBudget(&coeff_ct));

    // Different correction factors add with balancing; a zero factor is invalid.
    var cf2 = try ct.clone(allocator);
    defer cf2.deinit();
    cf2.correction_factor = 2;
    var balanced = try evaluator.add(&ct, &cf2);
    defer balanced.deinit();
    cf2.correction_factor = 0;
    try std.testing.expectError(error.InvalidArgument, evaluator.add(&ct, &cf2));
    try std.testing.expectError(error.InvalidArgument, evaluator.sub(&ct, &cf2));

    // NTT-form plaintexts are only accepted by multiplyPlain.
    var ntt_plain = try seal.plaintext.Plaintext.init(allocator);
    defer ntt_plain.deinit();
    try ntt_plain.resize(8);
    ntt_plain.parms_id = fx.ctx.firstParmsId();
    try std.testing.expectError(error.InvalidArgument, evaluator.addPlain(&ct, &ntt_plain));
    try std.testing.expectError(error.InvalidArgument, evaluator.subPlain(&ct, &ntt_plain));

    // The two-prime KAT context has a single data level, already last.
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&ct));

    // Pure key-level ciphertexts are not evaluable.
    var key_ct = try seal.ciphertext.Ciphertext.init(allocator);
    defer key_ct.deinit();
    try key_ct.resize(&fx.ctx, fx.ctx.keyParmsId(), 2);
    try std.testing.expectError(error.InvalidArgument, evaluator.add(&key_ct, &ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.multiply(&key_ct, &ct));
    try std.testing.expectError(error.InvalidArgument, evaluator.modSwitchToNext(&key_ct));
    try std.testing.expectError(error.InvalidArgument, dec.decrypt(&key_ct));

    // The KAT Galois keys cover elts {3, 2N-1}; elt 9 is missing.
    try std.testing.expectError(error.InvalidArgument, evaluator.applyGalois(&ct, 9, &gk));

    // ---- BFV branch ----
    var bfv_fx = try bfvFixtureModuli(allocator, 2048, &.{ 134111233, 134176769 }, 65537);
    defer bfv_fx.deinit();
    var keygen = try seal.key_generator.KeyGenerator.init(
        allocator,
        &bfv_fx.ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var bfv_relin = try keygen.createRelinKeys();
    defer bfv_relin.deinit();
    var bfv_gk = try keygen.createGaloisKeys(&.{1});
    defer bfv_gk.deinit();

    var bfv_plain = try seal.plaintext.Plaintext.init(allocator);
    defer bfv_plain.deinit();
    try bfv_plain.resize(8);
    for (bfv_plain.data, 0..) |*value, i| value.* = i + 1;
    var enc = seal.encryptor.Encryptor.init(allocator, &bfv_fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var bfv_ct = try enc.encryptSymmetric(&bfv_plain);
    defer bfv_ct.deinit();

    var bfv_evaluator = seal.evaluator.Evaluator.init(allocator, &bfv_fx.ctx);
    defer bfv_evaluator.deinit();
    var bfv_dec = seal.decryptor.Decryptor.init(allocator, &bfv_fx.ctx, keygen.secretKey());

    // A BFV evaluator rejects ciphertexts of another context or scheme.
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.add(&ct, &ct));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.multiply(&ct, &ct));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.modSwitchToNext(&ct));

    // NTT-form BFV ciphertexts only support transforms and same-form addition.
    var bfv_ntt = try bfv_evaluator.transformToNtt(&bfv_ct);
    defer bfv_ntt.deinit();
    try std.testing.expectError(error.InvalidArgument, bfv_dec.decrypt(&bfv_ntt));
    try std.testing.expectError(error.InvalidArgument, bfv_dec.invariantNoiseBudget(&bfv_ntt));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.multiply(&bfv_ntt, &bfv_ntt));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.square(&bfv_ntt));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.relinearize(&bfv_ntt, &bfv_relin));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.addPlain(&bfv_ntt, &bfv_plain));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.subPlain(&bfv_ntt, &bfv_plain));
    // SEAL multiply_plain accepts every form combination, including an
    // NTT-form ciphertext with a coefficient-form plaintext.
    var ntt_product = try bfv_evaluator.multiplyPlain(&bfv_ntt, &bfv_plain);
    defer ntt_product.deinit();
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.rotateRows(&bfv_ntt, 1, &bfv_gk));
    try std.testing.expectError(error.InvalidArgument, bfv_evaluator.applyGalois(&bfv_ntt, 3, &bfv_gk));
}
