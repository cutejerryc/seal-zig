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

fn saveBytes(allocator: std.mem.Allocator, plain: *const seal.plaintext.Plaintext) ![]u8 {
    const buffer = try allocator.alloc(u8, plain.saveSize());
    errdefer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try plain.save(&writer);
    std.debug.assert(writer.pos == buffer.len);
    return buffer;
}

const CkksFixture = struct {
    allocator: std.mem.Allocator,
    parms: seal.params.EncryptionParameters,
    ctx: seal.context.SealContext,
    encoder: seal.ckksencoder.CkksEncoder,

    /// The context and encoder are heap-stable: the encoder borrows the
    /// context, so the whole fixture is boxed.
    fn create(allocator: std.mem.Allocator, raw: *p3.RawCkksBasic) !*CkksFixture {
        const fixture = try allocator.create(CkksFixture);
        errdefer allocator.destroy(fixture);

        fixture.allocator = allocator;
        fixture.parms = try seal.params.EncryptionParameters.init(allocator, .ckks);
        errdefer fixture.parms.deinit();
        try fixture.parms.setPolyModulusDegree(raw.poly_modulus_degree);
        const mods = try allocator.alloc(seal.modulus.Modulus, raw.coeff_modulus.len);
        defer allocator.free(mods);
        for (raw.coeff_modulus, 0..) |value, i| mods[i] = try seal.modulus.Modulus.init(value);
        try fixture.parms.setCoeffModulus(mods);

        fixture.ctx = try seal.context.SealContext.init(allocator, &fixture.parms, true, .tc128);
        errdefer fixture.ctx.deinit();
        fixture.encoder = try seal.ckksencoder.CkksEncoder.init(allocator, &fixture.ctx);
        errdefer fixture.encoder.deinit();

        return fixture;
    }

    fn destroy(self: *CkksFixture) void {
        const allocator = self.allocator;
        self.encoder.deinit();
        self.ctx.deinit();
        self.parms.deinit();
        allocator.destroy(self);
    }
};

test "P3 CKKS encoder reproduces SEAL int64 and scalar encodes byte for byte" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksBasic(allocator, @embedFile("kat/p3_ckks_basic.json"));
    defer raw.deinit();

    const fixture = try CkksFixture.create(allocator, &raw);
    defer fixture.destroy();
    const encoder = &fixture.encoder;
    try std.testing.expectEqual(@as(usize, 4096), encoder.slotCount());

    var plain_int64 = try seal.plaintext.Plaintext.init(allocator);
    defer plain_int64.deinit();
    try encoder.encodeInt64(5, raw.first_parms_id, &plain_int64);
    try std.testing.expect(plain_int64.isNttForm());
    {
        const bytes = try saveBytes(allocator, &plain_int64);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_int64, bytes);
    }

    var plain_scalar = try seal.plaintext.Plaintext.init(allocator);
    defer plain_scalar.deinit();
    try encoder.encodeScalar(-2.5, raw.first_parms_id, raw.scale, &plain_scalar);
    try std.testing.expect(plain_scalar.isNttForm());
    try std.testing.expectEqual(raw.scale, plain_scalar.scale);
    {
        const bytes = try saveBytes(allocator, &plain_scalar);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_scalar, bytes);
    }
}

test "P3 CKKS encoder decodes SEAL plaintexts within tolerance" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksBasic(allocator, @embedFile("kat/p3_ckks_basic.json"));
    defer raw.deinit();

    const fixture = try CkksFixture.create(allocator, &raw);
    defer fixture.destroy();
    const encoder = &fixture.encoder;

    var plain = try seal.plaintext.Plaintext.load(allocator, &fixture.ctx, raw.decrypted);
    defer plain.deinit();

    const slots = try allocator.alloc(seal.core.ckks_fft.Complex, encoder.slotCount());
    defer allocator.free(slots);
    try encoder.decode(&plain, slots);

    for (raw.vector_values_re, 0..) |expected, i| {
        try std.testing.expectApproxEqAbs(expected, slots[i].re, 1e-4);
        try std.testing.expectApproxEqAbs(raw.vector_values_im[i], slots[i].im, 1e-4);
    }
    // The remaining slots are zero.
    for (raw.vector_values_re.len..slots.len) |i| {
        try std.testing.expectApproxEqAbs(@as(f64, 0.0), slots[i].re, 1e-4);
        try std.testing.expectApproxEqAbs(@as(f64, 0.0), slots[i].im, 1e-4);
    }
}

test "P3 CKKS encoder vector encode matches SEAL plaintext bytes" {
    const allocator = std.testing.allocator;
    var raw = try p3.loadCkksBasic(allocator, @embedFile("kat/p3_ckks_basic.json"));
    defer raw.deinit();

    const fixture = try CkksFixture.create(allocator, &raw);
    defer fixture.destroy();
    const encoder = &fixture.encoder;

    const values = try allocator.alloc(seal.core.ckks_fft.Complex, raw.vector_values_re.len);
    defer allocator.free(values);
    for (values, 0..) |*value, i| {
        value.* = .{ .re = raw.vector_values_re[i], .im = raw.vector_values_im[i] };
    }

    var plain = try seal.plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try encoder.encodeVector(values, raw.first_parms_id, raw.scale, &plain);
    try std.testing.expectEqual(raw.scale, plain.scale);

    const bytes = try saveBytes(allocator, &plain);
    defer allocator.free(bytes);
    try std.testing.expectEqualSlices(u8, raw.plaintext_vector, bytes);
}

test "P3 CKKS encoder KAT from the encoder scenario" {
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

    var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    var encoder = try seal.ckksencoder.CkksEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    try std.testing.expectEqual(@as(usize, 2048), encoder.slotCount());

    // The root tables and index map were already validated bit-close in the
    // FFT KAT; here the encoded plaintexts are compared byte for byte.
    var plain_complex = try seal.plaintext.Plaintext.init(allocator);
    defer plain_complex.deinit();
    const values = try allocator.alloc(seal.core.ckks_fft.Complex, raw.complex_values_re.len);
    defer allocator.free(values);
    for (values, 0..) |*value, i| {
        value.* = .{ .re = raw.complex_values_re[i], .im = raw.complex_values_im[i] };
    }
    try encoder.encodeVector(values, ctx.firstParmsId(), raw.scale, &plain_complex);
    {
        const bytes = try saveBytes(allocator, &plain_complex);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_complex, bytes);
        // Decode our own encoding and compare against the C++ reference slots.
        const decoded = try allocator.alloc(seal.core.ckks_fft.Complex, encoder.slotCount());
        defer allocator.free(decoded);
        try encoder.decode(&plain_complex, decoded);
        for (0..raw.complex_values_re.len) |i| {
            try std.testing.expectApproxEqAbs(raw.complex_decoded_re[i], decoded[i].re, 1e-9);
            try std.testing.expectApproxEqAbs(raw.complex_decoded_im[i], decoded[i].im, 1e-9);
        }
    }

    var plain_padded = try seal.plaintext.Plaintext.init(allocator);
    defer plain_padded.deinit();
    // The oracle pads a different vector than complex_values.
    const padded_values = [_]seal.core.ckks_fft.Complex{
        .{ .re = 0.25, .im = 0.0 },
        .{ .re = -1.0, .im = 2.0 },
        .{ .re = 1.0, .im = 0.0 },
    };
    try encoder.encodeVector(&padded_values, ctx.firstParmsId(), raw.scale, &plain_padded);
    {
        const bytes = try saveBytes(allocator, &plain_padded);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_padded, bytes);
    }

    var plain_neg = try seal.plaintext.Plaintext.init(allocator);
    defer plain_neg.deinit();
    try encoder.encodeScalar(-0.75, ctx.firstParmsId(), raw.scale, &plain_neg);
    {
        const bytes = try saveBytes(allocator, &plain_neg);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_neg_scalar, bytes);
    }

    var plain_big = try seal.plaintext.Plaintext.init(allocator);
    defer plain_big.deinit();
    try encoder.encodeScalar(2e11, ctx.firstParmsId(), raw.scale, &plain_big);
    {
        const bytes = try saveBytes(allocator, &plain_big);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_big_scalar, bytes);
    }

    var plain_int64 = try seal.plaintext.Plaintext.init(allocator);
    defer plain_int64.deinit();
    try encoder.encodeInt64(-123456789, ctx.firstParmsId(), &plain_int64);
    try std.testing.expectEqual(@as(f64, 1.0), plain_int64.scale);
    {
        const bytes = try saveBytes(allocator, &plain_int64);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.plaintext_int64, bytes);
    }

    // Decode the C++ plaintext and compare against the C++ decoded reference.
    var loaded = try seal.plaintext.Plaintext.load(allocator, &ctx, raw.plaintext_complex);
    defer loaded.deinit();
    const slots = try allocator.alloc(seal.core.ckks_fft.Complex, encoder.slotCount());
    defer allocator.free(slots);
    try encoder.decode(&loaded, slots);
    for (0..raw.complex_values_re.len) |i| {
        try std.testing.expectApproxEqAbs(raw.complex_decoded_re[i], slots[i].re, 1e-9);
        try std.testing.expectApproxEqAbs(raw.complex_decoded_im[i], slots[i].im, 1e-9);
    }

    // The mod-switched plaintext decodes to the same slots at the deeper level.
    var loaded_modswitch = try seal.plaintext.Plaintext.load(allocator, &ctx, raw.plain_modswitch);
    defer loaded_modswitch.deinit();
    try encoder.decode(&loaded_modswitch, slots);
    for (0..raw.complex_values_re.len) |i| {
        try std.testing.expectApproxEqAbs(raw.plain_modswitch_decoded_re[i], slots[i].re, 1e-4);
        try std.testing.expectApproxEqAbs(raw.plain_modswitch_decoded_im[i], slots[i].im, 1e-4);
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

test "P3 CKKS secret key decrypts SEAL ciphertexts to exact bytes" {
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

    var sk = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer sk.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &sk);

    const cases = [_]struct { name: []const u8, bytes: []const u8 }{
        .{ .name = "ciphertext", .bytes = raw.ciphertext },
        .{ .name = "sum", .bytes = raw.sum },
        .{ .name = "product", .bytes = raw.product },
        .{ .name = "square", .bytes = raw.square },
        .{ .name = "relin", .bytes = raw.relin },
        .{ .name = "rescaled", .bytes = raw.rescaled },
        .{ .name = "switched", .bytes = raw.switched },
    };
    const expected = [_][]const u8{
        raw.decrypted,       raw.sum_decrypted,      raw.product_decrypted,  raw.square_decrypted,
        raw.relin_decrypted, raw.rescaled_decrypted, raw.switched_decrypted,
    };
    for (cases, expected) |case, want| {
        var ct = try seal.ciphertext.Ciphertext.load(allocator, &ctx, case.bytes);
        defer ct.deinit();
        try std.testing.expect(ct.is_ntt_form);
        var plain = try dec.decrypt(&ct);
        defer plain.deinit();
        const bytes = try allocator.alloc(u8, plain.saveSize());
        defer allocator.free(bytes);
        var writer = seal.serialization.Writer.init(bytes);
        try plain.save(&writer);
        try std.testing.expectEqualSlices(u8, want, bytes);
    }
}

test "P3 CKKS decryptor rejects non-NTT and reports no noise budget" {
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

    var sk = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer sk.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &sk);

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct.deinit();
    try std.testing.expectError(error.InvalidArgument, dec.invariantNoiseBudget(&ct));

    ct.is_ntt_form = false;
    try std.testing.expectError(error.InvalidArgument, dec.decrypt(&ct));
}

test "P3 CKKS valcheck scale and correction factor matrix" {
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

    var ct = try seal.ciphertext.Ciphertext.load(allocator, &ctx, raw.ciphertext);
    defer ct.deinit();
    try std.testing.expect(seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));
    try std.testing.expect(seal.valcheck.isDataValidFor(&ct, &ctx));

    // CKKS accepts non-unit positive normal scales but never cf != 1.
    ct.scale = 1073741824.0;
    try std.testing.expect(seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = 0.0;
    try std.testing.expect(!seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = -2.0;
    try std.testing.expect(!seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = std.math.inf(f64);
    try std.testing.expect(!seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = std.math.nan(f64);
    try std.testing.expect(!seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = 2.0;
    ct.correction_factor = 2;
    try std.testing.expect(!seal.valcheck.isMetadataValidForCiphertext(&ct, &ctx));

    // The loader enforces the same rules.
    ct.scale = 0.0;
    ct.correction_factor = 1;
    {
        const bytes = try allocator.alloc(u8, ct.saveSize());
        defer allocator.free(bytes);
        var writer = seal.serialization.Writer.init(bytes);
        try ct.save(&writer);
        try std.testing.expectError(
            error.InvalidArgument,
            seal.ciphertext.Ciphertext.load(allocator, &ctx, bytes),
        );
        ct.scale = 2.0;
        ct.correction_factor = 2;
        var writer2 = seal.serialization.Writer.init(bytes);
        try ct.save(&writer2);
        try std.testing.expectError(
            error.InvalidArgument,
            seal.ciphertext.Ciphertext.load(allocator, &ctx, bytes),
        );
    }
}
