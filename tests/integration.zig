const std = @import("std");
const seal = @import("seal");
const kat = @import("kat/loader.zig");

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
