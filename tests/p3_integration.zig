//! P3 CKKS KAT loading tests. Later P3 tasks append functional tests to this
//! file.

const std = @import("std");
const seal = @import("seal");
const p3 = @import("kat/p3_loader.zig");

const seal_commit = "61cc4c779e4fac2ef13f8d3daab716298d345e2e";

fn expectParmsIdNonZero(parms_id: [4]u64) !void {
    var nonzero = false;
    for (parms_id) |word| {
        nonzero = nonzero or word != 0;
    }
    try std.testing.expect(nonzero);
}

test "P3 CKKS parameters match SEAL KAT bytes and parms_id" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksBasic(allocator, @embedFile("kat/p3_ckks_basic.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .ckks);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);
    // CKKS leaves the plain modulus unset.

    try std.testing.expectEqualSlices(u64, &raw.parms_id, &parms.parmsId());

    const buffer = try allocator.alloc(u8, parms.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try parms.save(&writer);
    try std.testing.expectEqual(raw.params_bytes.len, writer.pos);
    try std.testing.expectEqualSlices(u8, raw.params_bytes, buffer);
}

test "P3 CKKS context matches SEAL KAT chain ids" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksBasic(allocator, @embedFile("kat/p3_ckks_basic.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .ckks);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);

    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    try std.testing.expectEqualSlices(u64, &raw.key_parms_id, &ctx.keyParmsId());
    try std.testing.expectEqualSlices(u64, &raw.first_parms_id, &ctx.firstParmsId());
    try std.testing.expectEqualSlices(u64, &raw.key_parms_id, &ctx.keyParmsId());
    // SEAL 4.7: first_parms_id != key_parms_id whenever the special prime
    // exists, so key switching is available.
    try std.testing.expect(!std.mem.eql(u64, &ctx.firstParmsId(), &ctx.keyParmsId()));
}

test "P3 CKKS encoder parameters match SEAL KAT bytes" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksEncoder(allocator, @embedFile("kat/p3_ckks_encoder.json"));
    defer raw.deinit();

    var parms = try seal.params.EncryptionParameters.init(allocator, .ckks);
    defer parms.deinit();
    try parms.setPolyModulusDegree(raw.poly_modulus_degree);
    const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
    defer allocator.free(mods);
    for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
    try parms.setCoeffModulus(mods);

    try std.testing.expectEqualSlices(u64, &raw.parms_id, &parms.parmsId());

    const buffer = try allocator.alloc(u8, parms.saveSize());
    defer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try parms.save(&writer);
    try std.testing.expectEqual(raw.params_bytes.len, writer.pos);
    try std.testing.expectEqualSlices(u8, raw.params_bytes, buffer);
}

test "P3 CKKS FFT root tables match SEAL KAT within 2 ulp" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksEncoder(allocator, @embedFile("kat/p3_ckks_encoder.json"));
    defer raw.deinit();

    const coeff_count = raw.poly_modulus_degree;
    var complex_roots = try seal.core.ckks_fft.ComplexRoots.init(allocator, 2 * coeff_count);
    defer complex_roots.deinit();

    const forward = try seal.core.ckks_fft.rootPowers(allocator, &complex_roots, coeff_count);
    defer allocator.free(forward);
    const inverse = try seal.core.ckks_fft.invRootPowers(allocator, &complex_roots, coeff_count);
    defer allocator.free(inverse);

    // The KAT stores flat (re, im) f64 bit patterns; index 0 is (0, 0).
    // Zig's std.math cos/sin may differ from the oracle's libm by 1 ulp on
    // individual angles (recorded in the P3 plan); anything beyond a couple of
    // ulps would indicate an ordering/conjugation bug instead.
    const tolerance = 2.0 * std.math.floatEps(f64);
    for (0..coeff_count) |i| {
        try std.testing.expectApproxEqAbs(raw.root_powers[2 * i], forward[i].re, tolerance);
        try std.testing.expectApproxEqAbs(raw.root_powers[2 * i + 1], forward[i].im, tolerance);
        try std.testing.expectApproxEqAbs(raw.inv_root_powers[2 * i], inverse[i].re, tolerance);
        try std.testing.expectApproxEqAbs(raw.inv_root_powers[2 * i + 1], inverse[i].im, tolerance);
    }
}

test "P3 CKKS basic KAT parses" {
    var raw = try p3.loadCkksBasic(std.testing.allocator, @embedFile("kat/p3_ckks_basic.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 8192), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(u8, 2), raw.scheme);
    try std.testing.expectEqualSlices(u64, &.{
        1152921504606748673, 1099510890497, 1099511480321, 1152921504606830593,
    }, raw.coeff_modulus);
    try std.testing.expectEqual(@as(u64, 0), raw.plain_modulus);
    try std.testing.expectEqual(@as(f64, 1099511627776.0), raw.scale);
    try expectParmsIdNonZero(raw.parms_id);
    try expectParmsIdNonZero(raw.first_parms_id);
    try expectParmsIdNonZero(raw.key_parms_id);

    try std.testing.expectEqual(@as(usize, 8), raw.vector_values_re.len);
    try std.testing.expectEqual(@as(f64, 1.0), raw.vector_values_re[0]);
    try std.testing.expectEqual(@as(f64, 0.0), raw.vector_values_im[0]);

    // Decoded slots hold N/2 entries and reproduce the encoded values within
    // decryption noise.
    try std.testing.expectEqual(@as(usize, 4096), raw.decoded_re.len);
    try std.testing.expectEqual(raw.decoded_re.len, raw.decoded_im.len);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), raw.decoded_re[0], 1e-4);
    try std.testing.expectApproxEqAbs(@as(f64, 2.0), raw.decoded_re[1], 1e-4);
    try std.testing.expectApproxEqAbs(@as(f64, 0.0), raw.decoded_im[0], 1e-4);

    try std.testing.expectEqual(@as(usize, 4096), raw.sum_decoded_re.len);
    try std.testing.expectApproxEqAbs(@as(f64, 2.0), raw.sum_decoded_re[0], 1e-4);
    try std.testing.expectApproxEqAbs(@as(f64, 4.0), raw.sum_decoded_re[1], 1e-4);

    // The rescaled product holds value^2 slots.
    try std.testing.expectEqual(@as(usize, 4096), raw.rescaled_decoded_re.len);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), raw.rescaled_decoded_re[0], 1e-3);
    try std.testing.expectApproxEqAbs(@as(f64, 4.0), raw.rescaled_decoded_re[1], 1e-3);
}

test "P3 CKKS encoder KAT parses" {
    var raw = try p3.loadCkksEncoder(std.testing.allocator, @embedFile("kat/p3_ckks_encoder.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 4096), raw.poly_modulus_degree);
    try std.testing.expectEqualSlices(u64, &.{
        1099511480321, 1073668097, 1073692673,
    }, raw.coeff_modulus);
    try std.testing.expectEqual(@as(u64, 0), raw.plain_modulus);
    try std.testing.expectEqual(@as(f64, 1073741824.0), raw.scale);

    // root_powers/inv_root_powers are flat (re, im) pairs for indices 0..N-1;
    // index 0 is written as (0, 0) by the oracle.
    try std.testing.expectEqual(@as(usize, 2 * 4096), raw.root_powers.len);
    try std.testing.expectEqual(raw.root_powers.len, raw.inv_root_powers.len);
    try std.testing.expectEqual(@as(usize, 4096), raw.matrix_reps_index_map.len);

    try std.testing.expectEqual(@as(usize, 6), raw.complex_values_re.len);
    try std.testing.expectEqual(@as(f64, 1.0), raw.complex_values_re[0]);
    try std.testing.expectEqual(@as(f64, 1.0), raw.complex_values_im[0]);
    try std.testing.expectEqual(@as(usize, 2048), raw.complex_decoded_re.len);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), raw.complex_decoded_re[0], 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), raw.complex_decoded_im[0], 1e-6);

    try std.testing.expectEqual(@as(usize, 2048), raw.plain_modswitch_decoded_re.len);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), raw.plain_modswitch_decoded_re[0], 1e-4);
}

test "P3 CKKS rotation KAT parses" {
    var raw = try p3.loadCkksRotation(std.testing.allocator, @embedFile("kat/p3_ckks_rotation.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings(seal_commit, raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 8192), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(f64, 1099511627776.0), raw.scale);
    try std.testing.expectEqual(@as(usize, 16), raw.vector_values_re.len);

    try std.testing.expectEqual(@as(usize, 4096), raw.rotated_1_decoded_re.len);
    // Slot 0 after rotate_vector(1) holds the original slot 1 value.
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), raw.rotated_1_decoded_re[0], 1e-3);
    try std.testing.expectApproxEqAbs(@as(f64, 0.125), raw.rotated_1_decoded_im[0], 1e-3);
    // Slot 0 after rotate_vector(-1) holds the original slot 4095 value (0).
    try std.testing.expectApproxEqAbs(@as(f64, 0.0), raw.rotated_m1_decoded_re[0], 1e-3);

    // After multiply + relin + rescale, rotation carries the squared values:
    // slot 0 holds squared[1] = (1.0 + 0.125i)^2 = 0.984375 + 0.25i.
    try std.testing.expectEqual(@as(usize, 4096), raw.rescaled_rotated_decoded_re.len);
    try std.testing.expectApproxEqAbs(@as(f64, 0.984375), raw.rescaled_rotated_decoded_re[0], 1e-2);
    // Complex conjugation maps (a + bi) to (a - bi).
    try std.testing.expectApproxEqAbs(@as(f64, -0.125), raw.conjugated_decoded_im[1], 1e-3);
}

test "P3 loaders reject malformed input" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidArgument, p3.loadCkksBasic(allocator, "not json"));
    try std.testing.expectError(error.InvalidArgument, p3.loadCkksBasic(allocator, "[]"));
    try std.testing.expectError(error.InvalidArgument, p3.loadCkksEncoder(allocator, "{}"));
    try std.testing.expectError(error.InvalidArgument, p3.loadCkksRotation(allocator, "{}"));
}
