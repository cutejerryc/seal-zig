const std = @import("std");
const seal = @import("seal");
const kat = @import("kat/loader.zig");

const Fixture = struct {
    raw: kat.RawScenario,
    parms: seal.params.EncryptionParameters,
    ctx: seal.context.SealContext,

    fn deinit(self: *Fixture) void {
        self.ctx.deinit();
        self.parms.deinit();
        self.raw.deinit();
    }
};

fn loadFixture(allocator: std.mem.Allocator) !Fixture {
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    errdefer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    errdefer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);

    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    errdefer ctx.deinit();
    return .{ .raw = raw, .parms = parms, .ctx = ctx };
}

fn expectSavedBytes(allocator: std.mem.Allocator, obj: anytype, expected: []const u8) !void {
    const buffer = try allocator.alloc(u8, obj.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try obj.save(&writer);
    try std.testing.expectEqual(expected.len, writer.pos);
    try std.testing.expectEqualSlices(u8, expected, buffer);
}

test "integration harness is wired" {
    try std.testing.expect(true);
}

test "P1 KAT parses" {
    var raw = try kat.load(std.testing.allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings("61cc4c779e4fac2ef13f8d3daab716298d345e2e", raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 2048), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(usize, 2), raw.coeff_modulus.len);
    try std.testing.expectEqual(@as(usize, 4), raw.parms_id.len);
    try std.testing.expectEqual(@as(usize, 2048), raw.ntt_input.len);
    try std.testing.expectEqual(@as(usize, 2048), raw.ntt_output.len);
}

test "NTT matches SEAL KAT" {
    var raw = try kat.load(std.testing.allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var tables = try seal.core.ntt.NttTables.init(
        std.testing.allocator,
        raw.ntt_modulus,
        raw.poly_modulus_degree,
    );
    defer tables.deinit();

    const actual = try std.testing.allocator.dupe(u64, raw.ntt_input);
    defer std.testing.allocator.free(actual);

    seal.core.ntt.forward(&tables, actual);
    try std.testing.expectEqualSlices(u64, raw.ntt_output, actual);
}

test {
    _ = @import("rnstool_kat.zig");
}

test "EncryptionParameters matches SEAL KAT bytes and parms_id" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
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

test "SealContext matches SEAL KAT key level" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);

    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    try std.testing.expectEqualSlices(u64, &raw.parms_id, &ctx.keyParmsId());
    try std.testing.expect(!std.mem.eql(u64, &ctx.keyParmsId(), &ctx.firstParmsId()));
    try std.testing.expectEqual(ctx.firstParmsId(), ctx.lastParmsId());

    const key_data = ctx.keyContextData();
    try std.testing.expectEqual(@as(usize, 2), key_data.params.coeff_modulus.len);
    try std.testing.expectEqual(raw.coeff_modulus[0], key_data.params.coeff_modulus[0].value);
    try std.testing.expectEqual(raw.coeff_modulus[1], key_data.params.coeff_modulus[1].value);
    try std.testing.expectEqual(@as(usize, 1), ctx.firstContextData().params.coeff_modulus.len);
    try std.testing.expectEqual(raw.coeff_modulus[0], ctx.firstContextData().params.coeff_modulus[0].value);
    try std.testing.expect(key_data.qualifiers.using_ntt);
    try std.testing.expect(key_data.qualifiers.using_batching);
    try std.testing.expect(key_data.qualifiers.using_fast_plain_lift);

    const q0 = raw.coeff_modulus[0];
    const q1 = raw.coeff_modulus[1];
    const product: u128 = @as(u128, q0) * q1;
    const t: u128 = raw.plain_modulus;
    const delta = product / t;
    try std.testing.expectEqual(@as(u64, @intCast(delta % q0)), key_data.coeff_div_plain_modulus[0]);
    try std.testing.expectEqual(@as(u64, @intCast(delta % q1)), key_data.coeff_div_plain_modulus[1]);
    try std.testing.expectEqual(@as(u64, @intCast(product % t)), key_data.coeff_modulus_mod_plain_modulus);
    try std.testing.expectEqual((raw.plain_modulus + 1) / 2, key_data.plain_upper_half_threshold);
    try std.testing.expectEqual(q0 - raw.plain_modulus, key_data.plain_upper_half_increment[0]);
    try std.testing.expectEqual(q1 - raw.plain_modulus, key_data.plain_upper_half_increment[1]);
}

test "Plaintext load/save matches SEAL KAT bytes" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var plain = try seal.plaintext.Plaintext.load(allocator, &ctx, raw.plaintext);
    defer plain.deinit();
    try std.testing.expect(!plain.isNttForm());
    try std.testing.expectEqual(raw.poly_modulus_degree, plain.coeff_count);
    try std.testing.expectEqual(@as(f64, 1.0), plain.scale);

    const buffer = try allocator.alloc(u8, plain.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try plain.save(&writer);
    try std.testing.expectEqual(raw.plaintext.len, writer.pos);
    try std.testing.expectEqualSlices(u8, raw.plaintext, buffer);
}

test "Ciphertext load/save matches SEAL KAT bytes" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct.deinit();
    try std.testing.expect(!ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), ct.size);
    try std.testing.expectEqual(raw.poly_modulus_degree, ct.poly_modulus_degree);
    try std.testing.expectEqual(@as(usize, 1), ct.coeff_modulus_size);
    try std.testing.expectEqual(@as(f64, 1.0), ct.scale);
    try std.testing.expectEqual(@as(u64, 1), ct.correction_factor);
    try std.testing.expectEqualSlices(u64, &ctx.firstParmsId(), &ct.parms_id);
    try std.testing.expectEqual(@as(usize, 2 * 2048), ct.data.len);

    const buffer = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try ct.save(&writer);
    try std.testing.expectEqual(raw.ciphertext.len, writer.pos);
    try std.testing.expectEqualSlices(u8, raw.ciphertext, buffer);
}

test "SecretKey/PublicKey/RelinKeys match SEAL KAT bytes" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer secret.deinit();
    try std.testing.expectEqual(@as(usize, 2), secret.coeff_modulus_size);
    try std.testing.expectEqual(@as(usize, 2 * 2048), secret.data.len);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &secret.parms_id);
    const secret_buf = try allocator.alloc(u8, secret.saveSize());
    defer allocator.free(secret_buf);
    var secret_writer = seal.serialization.Writer.init(secret_buf);
    try secret.save(&secret_writer);
    try std.testing.expectEqual(raw.secret_key.len, secret_writer.pos);
    try std.testing.expectEqualSlices(u8, raw.secret_key, secret_buf);

    var public = try seal.keys.PublicKey.load(allocator, &ctx, raw.public_key);
    defer public.deinit();
    try std.testing.expect(public.ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), public.ct.size);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &public.ct.parms_id);
    const public_buf = try allocator.alloc(u8, public.saveSize());
    defer allocator.free(public_buf);
    var public_writer = seal.serialization.Writer.init(public_buf);
    try public.save(&public_writer);
    try std.testing.expectEqual(raw.public_key.len, public_writer.pos);
    try std.testing.expectEqualSlices(u8, raw.public_key, public_buf);

    var relin = try seal.keys.RelinKeys.load(allocator, &ctx, raw.relin_keys);
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 1), relin.inner.keys.len);
    try std.testing.expectEqual(@as(usize, 1), relin.inner.keys[0].len);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &relin.inner.parms_id);
    try std.testing.expect(relin.inner.keys[0][0].ct.is_ntt_form);
    const relin_buf = try allocator.alloc(u8, relin.saveSize());
    defer allocator.free(relin_buf);
    var relin_writer = seal.serialization.Writer.init(relin_buf);
    try relin.save(&relin_writer);
    try std.testing.expectEqual(raw.relin_keys.len, relin_writer.pos);
    try std.testing.expectEqualSlices(u8, raw.relin_keys, relin_buf);
}

test "BFV decryption matches SEAL KAT plaintext" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer secret.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct.deinit();
    var expected = try seal.plaintext.Plaintext.load(allocator, &ctx, raw.plaintext);
    defer expected.deinit();

    var actual = try seal.core.rlwe.decryptBfv(allocator, &ctx, &ct, &secret);
    defer actual.deinit();
    try std.testing.expectEqual(expected.coeff_count, actual.coeff_count);
    try std.testing.expectEqualSlices(u64, expected.data, actual.data);
}

test "Encryptor roundtrip matches KAT plaintext" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer secret.deinit();
    var public = try seal.keys.PublicKey.load(allocator, &ctx, raw.public_key);
    defer public.deinit();
    var plain = try seal.plaintext.Plaintext.load(allocator, &ctx, raw.plaintext);
    defer plain.deinit();

    var enc = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &secret);

    enc.setSecretKey(&secret);
    var sym = try enc.encryptSymmetric(&plain);
    defer sym.deinit();
    var sym_plain = try dec.decrypt(&sym);
    defer sym_plain.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, sym_plain.data);

    enc.setPublicKey(&public);
    var asym = try enc.encrypt(&plain);
    defer asym.deinit();
    var asym_plain = try dec.decrypt(&asym);
    defer asym_plain.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, asym_plain.data);
}

test "noise budget matches SEAL KAT" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var secret = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer secret.deinit();
    var ct = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct.deinit();

    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &secret);
    try std.testing.expectEqual(raw.noise_budget, try dec.invariantNoiseBudget(&ct));
}

test "BFV add and multiply match SEAL KAT" {
    const allocator = std.testing.allocator;
    var raw = try kat.load(allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(raw.plain_modulus);
    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var ct1 = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct1.deinit();
    var ct2 = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct2.deinit();

    var sum = try seal.bfv.add(allocator, &ctx, &ct1, &ct2);
    defer sum.deinit();
    try std.testing.expectEqual(raw.sum.len, sum.saveSize());
    const sum_buf = try allocator.alloc(u8, sum.saveSize());
    defer allocator.free(sum_buf);
    var sum_writer = seal.serialization.Writer.init(sum_buf);
    try sum.save(&sum_writer);
    try std.testing.expectEqualSlices(u8, raw.sum, sum_buf);

    var product = try seal.bfv.multiply(allocator, &ctx, &ct1, &ct2);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    const product_buf = try allocator.alloc(u8, product.saveSize());
    defer allocator.free(product_buf);
    var product_writer = seal.serialization.Writer.init(product_buf);
    try product.save(&product_writer);
    try std.testing.expectEqualSlices(u8, raw.product, product_buf);

    var relin = try seal.keys.RelinKeys.load(allocator, &ctx, raw.relin_keys);
    defer relin.deinit();
    var relin_product = try seal.bfv.relinearize(allocator, &ctx, &product, &relin);
    defer relin_product.deinit();
    try std.testing.expectEqual(@as(usize, 2), relin_product.size);
    const relin_buf = try allocator.alloc(u8, relin_product.saveSize());
    defer allocator.free(relin_buf);
    var relin_writer = seal.serialization.Writer.init(relin_buf);
    try relin_product.save(&relin_writer);
    try std.testing.expectEqualSlices(u8, raw.product_relin, relin_buf);

    var secret = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer secret.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &secret);
    var decrypted = try dec.decrypt(&relin_product);
    defer decrypted.deinit();
    try std.testing.expectEqualSlices(u64, raw.decrypted_product_relin, decrypted.data);
}

test "P1 BFV end-to-end" {
    const allocator = std.testing.allocator;
    var fx = try loadFixture(allocator);
    defer fx.deinit();
    const raw = &fx.raw;

    // Parameters, parms_id, and the PRNG prefix are fixed by the KAT.
    try std.testing.expectEqualSlices(u64, &raw.parms_id, &fx.parms.parmsId());
    try expectSavedBytes(allocator, fx.parms, raw.params_bytes);

    var prng = seal.random.Blake2xbPrng.init(raw.seed);
    var prefix: [128]u8 = undefined;
    prng.fill(&prefix);
    try std.testing.expectEqualSlices(u8, raw.prng_prefix, &prefix);

    // Every KAT object round-trips byte-for-byte.
    var secret = try seal.keys.SecretKey.load(allocator, &fx.ctx, raw.secret_key);
    defer secret.deinit();
    try expectSavedBytes(allocator, secret, raw.secret_key);

    var public = try seal.keys.PublicKey.load(allocator, &fx.ctx, raw.public_key);
    defer public.deinit();
    try expectSavedBytes(allocator, public, raw.public_key);

    var relin_keys = try seal.keys.RelinKeys.load(allocator, &fx.ctx, raw.relin_keys);
    defer relin_keys.deinit();
    try expectSavedBytes(allocator, relin_keys, raw.relin_keys);

    var plain = try seal.plaintext.Plaintext.load(allocator, &fx.ctx, raw.plaintext);
    defer plain.deinit();
    try expectSavedBytes(allocator, plain, raw.plaintext);

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct.deinit();
    try expectSavedBytes(allocator, ct, raw.ciphertext);

    // KAT decryption and noise budget.
    var dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, &secret);
    var decrypted = try dec.decrypt(&ct);
    defer decrypted.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);
    try std.testing.expectEqual(raw.noise_budget, try dec.invariantNoiseBudget(&ct));

    // Deterministic arithmetic is byte-identical to SEAL, including
    // relinearization with the KAT keys.
    var ct2 = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, raw.ciphertext);
    defer ct2.deinit();
    var sum = try seal.bfv.add(allocator, &fx.ctx, &ct, &ct2);
    defer sum.deinit();
    try expectSavedBytes(allocator, sum, raw.sum);

    var product = try seal.bfv.multiply(allocator, &fx.ctx, &ct, &ct2);
    defer product.deinit();
    try expectSavedBytes(allocator, product, raw.product);

    var relin_product = try seal.bfv.relinearize(allocator, &fx.ctx, &product, &relin_keys);
    defer relin_product.deinit();
    try expectSavedBytes(allocator, relin_product, raw.product_relin);

    var product_plain = try dec.decrypt(&relin_product);
    defer product_plain.deinit();
    try std.testing.expectEqualSlices(u64, raw.decrypted_product_relin, product_plain.data);

    // Keys regenerated from a seed are only checked functionally: SEAL's
    // ternary sampling bytes are not a P1 gate.
    var keygen = try seal.key_generator.KeyGenerator.init(allocator, &fx.ctx, raw.seed);
    defer keygen.deinit();
    var generated_public = try keygen.createPublicKey();
    defer generated_public.deinit();

    var enc = seal.encryptor.Encryptor.init(allocator, &fx.ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    var generated_dec = seal.decryptor.Decryptor.init(allocator, &fx.ctx, keygen.secretKey());

    enc.setSecretKey(keygen.secretKey());
    var sym = try enc.encryptSymmetric(&plain);
    defer sym.deinit();
    var sym_plain = try generated_dec.decrypt(&sym);
    defer sym_plain.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, sym_plain.data);

    enc.setPublicKey(&generated_public);
    var asym = try enc.encrypt(&plain);
    defer asym.deinit();
    var asym_plain = try generated_dec.decrypt(&asym);
    defer asym_plain.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, asym_plain.data);
}

test "P1 rejects malformed serialized ciphertext" {
    const allocator = std.testing.allocator;
    var fx = try loadFixture(allocator);
    defer fx.deinit();
    const bytes = fx.raw.ciphertext;

    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, bytes[0 .. bytes.len - 1]),
    );

    var mutated = try allocator.dupe(u8, bytes);
    defer allocator.free(mutated);

    // Wrong magic.
    mutated[0] = 0;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    mutated[0] = bytes[0];

    // Unknown format minor version.
    mutated[4] = 9;
    try std.testing.expectError(
        error.Unsupported,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    mutated[4] = bytes[4];

    // Oversized header size.
    std.mem.writeInt(u64, mutated[8..16], @as(u64, bytes.len) * 2, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    std.mem.writeInt(u64, mutated[8..16], @as(u64, bytes.len), .little);

    // Wrong parms_id.
    mutated[16] ^= 1;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    mutated[16] = bytes[16];

    // Invalid is_ntt_form byte.
    mutated[16 + 32] = 2;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    mutated[16 + 32] = bytes[16 + 32];

    // Corrupted nested DynArray header.
    mutated[89] = 0;
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
    mutated[89] = bytes[89];

    // Corrupted nested element count.
    std.mem.writeInt(u64, mutated[105..113], 1, .little);
    try std.testing.expectError(
        error.InvalidArgument,
        seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, mutated),
    );
}

test "P1 negative matrix" {
    const allocator = std.testing.allocator;

    // Invalid polynomial degree.
    {
        var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
        defer parms.deinit();
        parms.poly_modulus_degree = 4097;
        const m = try seal.modulus.Modulus.init(12289);
        try parms.setCoeffModulus(&.{m});
        try parms.setPlainModulus(65537);
        try std.testing.expectError(
            error.InvalidParameters,
            seal.context.SealContext.init(allocator, &parms, true, .tc128),
        );
    }

    // Coefficient modulus not NTT-friendly for the degree.
    {
        var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
        defer parms.deinit();
        try parms.setPolyModulusDegree(2048);
        const m = try seal.modulus.Modulus.init(65539);
        try parms.setCoeffModulus(&.{m});
        try parms.setPlainModulus(65537);
        try std.testing.expectError(
            error.InvalidParameters,
            seal.context.SealContext.init(allocator, &parms, true, .tc128),
        );
    }

    // Parameters above the tc128 bound.
    {
        var parms = try seal.params.EncryptionParameters.init(allocator, .bfv);
        defer parms.deinit();
        try parms.setPolyModulusDegree(1024);
        const a = try seal.modulus.Modulus.init(134111233);
        const b = try seal.modulus.Modulus.init(134176769);
        try parms.setCoeffModulus(&.{ a, b });
        try parms.setPlainModulus(65537);
        try std.testing.expectError(
            error.InvalidParameters,
            seal.context.SealContext.init(allocator, &parms, true, .tc128),
        );
    }

    var fx = try loadFixture(allocator);
    defer fx.deinit();

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &fx.ctx, fx.raw.ciphertext);
    defer ct.deinit();

    // Evaluator rejects a ciphertext at the key level.
    var key_level = try seal.ciphertext.Ciphertext.init(allocator);
    defer key_level.deinit();
    try key_level.resize(&fx.ctx, fx.ctx.keyParmsId(), 2);
    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    defer evaluator.deinit();
    try std.testing.expectError(error.InvalidArgument, evaluator.add(&ct, &key_level));

    // Relinearization without keys.
    var empty_relin = try seal.keys.RelinKeys.init(allocator);
    defer empty_relin.deinit();
    var wide = try seal.ciphertext.Ciphertext.init(allocator);
    defer wide.deinit();
    try wide.resize(&fx.ctx, fx.ctx.firstParmsId(), 3);
    try std.testing.expectError(
        error.InvalidKey,
        seal.bfv.relinearize(allocator, &fx.ctx, &wide, &empty_relin),
    );

    // Plaintext form mismatches.
    var ntt_plain = try seal.plaintext.Plaintext.init(allocator);
    defer ntt_plain.deinit();
    ntt_plain.parms_id = fx.ctx.firstParmsId();
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bfv.addPlain(allocator, &fx.ctx, &ct, &ntt_plain),
    );

    // Ciphertext form mismatches.
    var ntt_ct = try seal.bfv.transformToNtt(allocator, &fx.ctx, &ct);
    defer ntt_ct.deinit();
    try std.testing.expectError(
        error.InvalidState,
        seal.bfv.transformToNtt(allocator, &fx.ctx, &ntt_ct),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        seal.bfv.modSwitchToNext(allocator, &fx.ctx, &ntt_ct),
    );

    // valcheck agrees with the negative cases.
    try std.testing.expect(seal.valcheck.isMetadataValidForCiphertext(&ct, &fx.ctx));
    try std.testing.expect(seal.valcheck.isBufferValid(&ct));
    try std.testing.expect(seal.valcheck.isDataValidFor(&ct, &fx.ctx));
    try std.testing.expect(!seal.valcheck.isMetadataValidForCiphertext(&key_level, &fx.ctx));
}

test {
    _ = @import("p2_integration.zig");
    _ = @import("p3_integration.zig");
    _ = @import("examples.zig");
}
