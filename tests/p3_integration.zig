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

/// A heap-stable fixture with freshly generated CKKS keys for functional
/// (non-KAT) round-trip tests. The keygen owns the secret key; the
/// encryptor/decryptor borrow it.
const CkksKeyFixture = struct {
    allocator: std.mem.Allocator,
    parms: seal.params.EncryptionParameters,
    ctx: seal.context.SealContext,
    keygen: seal.key_generator.KeyGenerator,
    encoder: seal.ckksencoder.CkksEncoder,
    encryptor: seal.encryptor.Encryptor,

    fn create(allocator: std.mem.Allocator, degree: usize, bits: []const u8, seed: seal.random.Seed) !*CkksKeyFixture {
        const Self = @This();
        const fixture = try allocator.create(Self);
        errdefer allocator.destroy(fixture);

        fixture.allocator = allocator;
        fixture.parms = try seal.params.EncryptionParameters.init(allocator, .ckks);
        errdefer fixture.parms.deinit();
        try fixture.parms.setPolyModulusDegree(degree);
        const mods = try seal.modulus.CoeffModulus.create(allocator, degree, bits);
        defer allocator.free(mods);
        try fixture.parms.setCoeffModulus(mods);

        fixture.ctx = try seal.context.SealContext.init(allocator, &fixture.parms, true, .tc128);
        errdefer fixture.ctx.deinit();
        fixture.keygen = try seal.key_generator.KeyGenerator.init(allocator, &fixture.ctx, seed);
        errdefer fixture.keygen.deinit();
        fixture.encoder = try seal.ckksencoder.CkksEncoder.init(allocator, &fixture.ctx);
        errdefer fixture.encoder.deinit();
        fixture.encryptor = seal.encryptor.Encryptor.init(allocator, &fixture.ctx, seed);
        errdefer fixture.encryptor.deinit();
        fixture.encryptor.setSecretKey(fixture.keygen.secretKey());
        return fixture;
    }

    fn destroy(self: *CkksKeyFixture) void {
        const allocator = self.allocator;
        self.encryptor.deinit();
        self.encoder.deinit();
        self.keygen.deinit();
        self.ctx.deinit();
        self.parms.deinit();
        allocator.destroy(self);
    }

    /// Encodes `values` at the first level with `scale`, then encrypts.
    fn encryptValues(
        self: *CkksKeyFixture,
        values: []const seal.core.ckks_fft.Complex,
        scale: f64,
        destination: *seal.plaintext.Plaintext,
    ) !seal.ciphertext.Ciphertext {
        try self.encoder.encodeVector(values, self.ctx.firstParmsId(), scale, destination);
        return self.encryptor.encryptSymmetric(destination);
    }

    /// Decrypts and decodes into `slots` (length = slot count).
    fn decryptSlots(
        self: *CkksKeyFixture,
        ct: *const seal.ciphertext.Ciphertext,
        slots: []seal.core.ckks_fft.Complex,
    ) !void {
        var dec = seal.decryptor.Decryptor.init(self.allocator, &self.ctx, self.keygen.secretKey());
        defer dec.deinit();
        var plain = try dec.decrypt(ct);
        defer plain.deinit();
        try self.encoder.decode(&plain, slots);
    }
};

test "P3 CKKS evaluator add matches SEAL KAT bytes" {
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
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);

    var sum = try evaluator.add(&ct, &ct);
    defer sum.deinit();
    {
        const bytes = try allocator.alloc(u8, sum.saveSize());
        defer allocator.free(bytes);
        var writer = seal.serialization.Writer.init(bytes);
        try sum.save(&writer);
        try std.testing.expectEqualSlices(u8, raw.sum, bytes);
    }

    // Decrypting the doubled ciphertext doubles the slots.
    var sk = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer sk.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &sk);
    var plain = try dec.decrypt(&sum);
    defer plain.deinit();
    var encoder = try seal.ckksencoder.CkksEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    const slots = try allocator.alloc(seal.core.ckks_fft.Complex, encoder.slotCount());
    defer allocator.free(slots);
    try encoder.decode(&plain, slots);
    try std.testing.expectApproxEqAbs(@as(f64, 2.0), slots[0].re, 1e-4);
    try std.testing.expectApproxEqAbs(@as(f64, 4.0), slots[1].re, 1e-4);
}

test "P3 CKKS evaluator arithmetic round trips with fresh keys" {
    const allocator = std.testing.allocator;
    var fx = try CkksKeyFixture.create(allocator, 4096, &.{ 40, 30, 30 }, .{ 9, 8, 7, 6, 5, 4, 3, 2 });
    defer fx.destroy();

    const scale = 1073741824.0; // 2^30
    const values_a = [_]seal.core.ckks_fft.Complex{
        .{ .re = 1.0, .im = 0.5 },  .{ .re = -2.0, .im = 0.25 },
        .{ .re = 3.0, .im = -1.0 }, .{ .re = 0.5, .im = 1.5 },
    };
    const values_b = [_]seal.core.ckks_fft.Complex{
        .{ .re = 0.25, .im = -0.5 }, .{ .re = 1.5, .im = 1.0 },
        .{ .re = -0.5, .im = 2.0 },  .{ .re = 1.0, .im = -0.25 },
    };

    var plain_a = try seal.plaintext.Plaintext.init(allocator);
    defer plain_a.deinit();
    var plain_b = try seal.plaintext.Plaintext.init(allocator);
    defer plain_b.deinit();
    var ct_a = try fx.encryptValues(&values_a, scale, &plain_a);
    defer ct_a.deinit();
    var ct_b = try fx.encryptValues(&values_b, scale, &plain_b);
    defer ct_b.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    const slots = try allocator.alloc(seal.core.ckks_fft.Complex, fx.encoder.slotCount());
    defer allocator.free(slots);

    // add
    {
        var sum = try evaluator.add(&ct_a, &ct_b);
        defer sum.deinit();
        try fx.decryptSlots(&sum, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(values_a[i].re + values_b[i].re, slots[i].re, 1e-4);
            try std.testing.expectApproxEqAbs(values_a[i].im + values_b[i].im, slots[i].im, 1e-4);
        }
    }

    // sub
    {
        var diff = try evaluator.sub(&ct_a, &ct_b);
        defer diff.deinit();
        try fx.decryptSlots(&diff, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(values_a[i].re - values_b[i].re, slots[i].re, 1e-4);
            try std.testing.expectApproxEqAbs(values_a[i].im - values_b[i].im, slots[i].im, 1e-4);
        }
    }

    // negate
    {
        var neg = try evaluator.negate(&ct_a);
        defer neg.deinit();
        try fx.decryptSlots(&neg, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(-values_a[i].re, slots[i].re, 1e-4);
            try std.testing.expectApproxEqAbs(-values_a[i].im, slots[i].im, 1e-4);
        }
    }

    // addMany over three ciphertexts (a + b + a)
    {
        const three = [_]*const seal.ciphertext.Ciphertext{ &ct_a, &ct_b, &ct_a };
        var total = try evaluator.addMany(&three);
        defer total.deinit();
        try fx.decryptSlots(&total, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(2 * values_a[i].re + values_b[i].re, slots[i].re, 1e-4);
            try std.testing.expectApproxEqAbs(2 * values_a[i].im + values_b[i].im, slots[i].im, 1e-4);
        }
    }

    // addPlain / subPlain
    {
        var ap = try evaluator.addPlain(&ct_a, &plain_b);
        defer ap.deinit();
        try fx.decryptSlots(&ap, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(values_a[i].re + values_b[i].re, slots[i].re, 1e-4);
        }

        var sp = try evaluator.subPlain(&ct_a, &plain_a);
        defer sp.deinit();
        try fx.decryptSlots(&sp, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(@as(f64, 0.0), slots[i].re, 1e-4);
            try std.testing.expectApproxEqAbs(@as(f64, 0.0), slots[i].im, 1e-4);
        }
    }

    // multiplyPlain by a scale-1.0 all-slots-ones plaintext keeps values and
    // noise (a scale^2 plaintext would flood the message with noise until
    // Task 8's rescale exists). A full-length vector encodes to the constant
    // polynomial 1, so the rounding at scale 1.0 cannot destroy it.
    {
        var ones = try seal.plaintext.Plaintext.init(allocator);
        defer ones.deinit();
        const one_slots = try allocator.alloc(seal.core.ckks_fft.Complex, fx.encoder.slotCount());
        defer allocator.free(one_slots);
        @memset(one_slots, .{ .re = 1.0, .im = 0.0 });
        try fx.encoder.encodeVector(one_slots, fx.ctx.firstParmsId(), 1.0, &ones);
        var product = try evaluator.multiplyPlain(&ct_a, &ones);
        defer product.deinit();
        try std.testing.expectEqual(scale, product.scale);
        try fx.decryptSlots(&product, slots);
        for (0..values_a.len) |i| {
            try std.testing.expectApproxEqAbs(values_a[i].re, slots[i].re, 1e-4);
            try std.testing.expectApproxEqAbs(values_a[i].im, slots[i].im, 1e-4);
        }
    }

    // SEAL rejects every coefficient-form CKKS plaintext in multiply_plain:
    // the transform it would apply requires is_data_valid_for, which compares
    // coefficients against the plain modulus (zero for CKKS), so any non-empty
    // coefficient polynomial fails. An empty one would produce a transparent
    // (all-zero) product, which the reference build rejects through
    // SEAL_THROW_ON_TRANSPARENT_CIPHERTEXT.
    {
        var ones_coeff = try seal.plaintext.Plaintext.init(allocator);
        defer ones_coeff.deinit();
        const degree = fx.ctx.firstContextData().params.poly_modulus_degree;
        try ones_coeff.resize(degree);
        ones_coeff.data[0] = 1;
        try std.testing.expectError(error.InvalidArgument, evaluator.multiplyPlain(&ct_a, &ones_coeff));

        // A lifted (>= 2^63) coefficient is rejected the same way.
        var lifted_coeff = try seal.plaintext.Plaintext.init(allocator);
        defer lifted_coeff.deinit();
        try lifted_coeff.resize(1);
        lifted_coeff.data[0] = std.math.maxInt(u64);
        try std.testing.expectError(error.InvalidArgument, evaluator.multiplyPlain(&ct_a, &lifted_coeff));

        // The empty plaintext would multiply by zero: a transparent result.
        var empty_coeff = try seal.plaintext.Plaintext.init(allocator);
        defer empty_coeff.deinit();
        try std.testing.expectError(error.InvalidState, evaluator.multiplyPlain(&ct_a, &empty_coeff));
    }
}

test "P3 CKKS evaluator rejects scale and form mismatches" {
    const allocator = std.testing.allocator;
    var fx = try CkksKeyFixture.create(allocator, 4096, &.{ 40, 30, 30 }, .{ 11, 12, 13, 14, 15, 16, 17, 18 });
    defer fx.destroy();

    var plain_a = try seal.plaintext.Plaintext.init(allocator);
    defer plain_a.deinit();
    var plain_b = try seal.plaintext.Plaintext.init(allocator);
    defer plain_b.deinit();
    const values = [_]seal.core.ckks_fft.Complex{.{ .re = 1.0, .im = 0.0 }};
    var ct_a = try fx.encryptValues(&values, 1073741824.0, &plain_a);
    defer ct_a.deinit();
    var ct_b = try fx.encryptValues(&values, 1048576.0, &plain_b);
    defer ct_b.deinit();

    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    try std.testing.expectError(error.InvalidArgument, evaluator.add(&ct_a, &ct_b));
    try std.testing.expectError(error.InvalidArgument, evaluator.sub(&ct_a, &ct_b));

    // A coefficient-form plaintext cannot be added.
    var coeff_plain = try seal.plaintext.Plaintext.init(allocator);
    defer coeff_plain.deinit();
    try coeff_plain.resize(plain_b.coeff_count);
    try std.testing.expectError(error.InvalidArgument, evaluator.addPlain(&ct_a, &coeff_plain));

    // Wrong-level plaintext.
    var deep = try seal.plaintext.Plaintext.init(allocator);
    defer deep.deinit();
    try fx.encoder.encodeVector(&values, fx.ctx.lastParmsId(), 1073741824.0, &deep);
    try std.testing.expectError(error.InvalidArgument, evaluator.addPlain(&ct_a, &deep));

    // A plaintext with a scale far from the ciphertext's.
    try fx.encoder.encodeVector(&values, fx.ctx.firstParmsId(), 1048576.0, &plain_a);
    try std.testing.expectError(error.InvalidArgument, evaluator.addPlain(&ct_a, &plain_a));
}

fn saveCtBytes(allocator: std.mem.Allocator, ct: *const seal.ciphertext.Ciphertext) ![]u8 {
    const buffer = try allocator.alloc(u8, ct.saveSize());
    errdefer allocator.free(buffer);
    var writer = seal.serialization.Writer.init(buffer);
    try ct.save(&writer);
    std.debug.assert(writer.pos == buffer.len);
    return buffer;
}

test "P3 CKKS evaluator multiply, square and relinearize match SEAL KAT bytes" {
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
    var relin_keys = try seal.keys.RelinKeys.load(allocator, &ctx, raw.relin_keys);
    defer relin_keys.deinit();
    var sk = try seal.keys.SecretKey.load(allocator, &ctx, raw.secret_key);
    defer sk.deinit();
    var dec = seal.decryptor.Decryptor.init(allocator, &ctx, &sk);
    var encoder = try seal.ckksencoder.CkksEncoder.init(allocator, &ctx);
    defer encoder.deinit();
    var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);
    const slots = try allocator.alloc(seal.core.ckks_fft.Complex, encoder.slotCount());
    defer allocator.free(slots);

    // multiply(ciphertext, ciphertext) is the SEAL oracle's product path.
    var product = try evaluator.multiply(&ct, &ct);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    try std.testing.expectEqual(raw.scale * raw.scale, product.scale);
    {
        const bytes = try saveCtBytes(allocator, &product);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.product, bytes);
    }

    var square = try evaluator.square(&ct);
    defer square.deinit();
    {
        const bytes = try saveCtBytes(allocator, &square);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.square, bytes);
    }

    var relin = try evaluator.relinearize(&product, &relin_keys);
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 2), relin.size);
    try std.testing.expectEqual(raw.scale * raw.scale, relin.scale);
    {
        const bytes = try saveCtBytes(allocator, &relin);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.relin, bytes);
    }

    // The product decrypts to the squared slots, byte-exactly.
    var plain_product = try dec.decrypt(&product);
    defer plain_product.deinit();
    {
        const bytes = try saveBytes(allocator, &plain_product);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.product_decrypted, bytes);
    }
    try encoder.decode(&plain_product, slots);
    for (raw.product_decoded_re, 0..) |expected, i| {
        try std.testing.expectApproxEqAbs(expected, slots[i].re, 1e-3);
        try std.testing.expectApproxEqAbs(raw.product_decoded_im[i], slots[i].im, 1e-3);
    }

    var plain_relin = try dec.decrypt(&relin);
    defer plain_relin.deinit();
    {
        const bytes = try saveBytes(allocator, &plain_relin);
        defer allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, raw.relin_decrypted, bytes);
    }
}

test "P3 CKKS multiply and relinearize round trips with fresh keys" {
    const allocator = std.testing.allocator;
    var fx = try CkksKeyFixture.create(allocator, 4096, &.{ 40, 30, 30 }, .{ 21, 22, 23, 24, 25, 26, 27, 28 });
    defer fx.destroy();

    const scale = 1073741824.0; // 2^30
    const values_a = [_]seal.core.ckks_fft.Complex{
        .{ .re = 1.0, .im = 0.5 }, .{ .re = -2.0, .im = 0.25 }, .{ .re = 3.0, .im = -1.0 },
    };
    const values_b = [_]seal.core.ckks_fft.Complex{
        .{ .re = 0.25, .im = -0.5 }, .{ .re = 1.5, .im = 1.0 }, .{ .re = -0.5, .im = 2.0 },
    };

    var plain_a = try seal.plaintext.Plaintext.init(allocator);
    defer plain_a.deinit();
    var plain_b = try seal.plaintext.Plaintext.init(allocator);
    defer plain_b.deinit();
    var ct_a = try fx.encryptValues(&values_a, scale, &plain_a);
    defer ct_a.deinit();
    var ct_b = try fx.encryptValues(&values_b, scale, &plain_b);
    defer ct_b.deinit();

    var relin_keys = try fx.keygen.createRelinKeys();
    defer relin_keys.deinit();
    var evaluator = seal.evaluator.Evaluator.init(allocator, &fx.ctx);
    const slots = try allocator.alloc(seal.core.ckks_fft.Complex, fx.encoder.slotCount());
    defer allocator.free(slots);

    // multiply: size 3 with the squared scale, then relinearize back to size 2.
    var product = try evaluator.multiply(&ct_a, &ct_b);
    defer product.deinit();
    try std.testing.expectEqual(@as(usize, 3), product.size);
    try std.testing.expectEqual(scale * scale, product.scale);
    try std.testing.expect(product.is_ntt_form);

    var relin = try evaluator.relinearize(&product, &relin_keys);
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 2), relin.size);
    try std.testing.expectEqual(scale * scale, relin.scale);
    try fx.decryptSlots(&relin, slots);
    for (values_a, 0..) |va, i| {
        const expected_re = va.re * values_b[i].re - va.im * values_b[i].im;
        const expected_im = va.re * values_b[i].im + va.im * values_b[i].re;
        try std.testing.expectApproxEqAbs(expected_re, slots[i].re, 1e-2);
        try std.testing.expectApproxEqAbs(expected_im, slots[i].im, 1e-2);
    }

    // square agrees with multiplying the ciphertext by itself.
    var sq = try evaluator.square(&ct_a);
    defer sq.deinit();
    var sq_relin = try evaluator.relinearize(&sq, &relin_keys);
    defer sq_relin.deinit();
    try fx.decryptSlots(&sq_relin, slots);
    for (values_a, 0..) |va, i| {
        try std.testing.expectApproxEqAbs(va.re * va.re - va.im * va.im, slots[i].re, 1e-2);
        try std.testing.expectApproxEqAbs(2 * va.re * va.im, slots[i].im, 1e-2);
    }

    // CKKS multiplication does not require equal operand scales.
    var plain_small = try seal.plaintext.Plaintext.init(allocator);
    defer plain_small.deinit();
    var ct_small = try fx.encryptValues(&values_b, 1048576.0, &plain_small);
    defer ct_small.deinit();
    var mixed = try evaluator.multiply(&ct_a, &ct_small);
    defer mixed.deinit();
    try std.testing.expectEqual(scale * 1048576.0, mixed.scale);

    // Relinearizing a size-2 ciphertext is rejected.
    try std.testing.expectError(error.InvalidArgument, evaluator.relinearize(&ct_a, &relin_keys));
}

test "P3 key switching works below the first data level for BFV and BGV" {
    const allocator = std.testing.allocator;
    inline for (.{ .bfv, .bgv }) |scheme| {
        var parms = try seal.params.EncryptionParameters.init(allocator, scheme);
        defer parms.deinit();
        try parms.setPolyModulusDegree(4096);
        const mods = try seal.modulus.CoeffModulus.create(allocator, 4096, &.{ 30, 30, 30 });
        defer allocator.free(mods);
        try parms.setCoeffModulus(mods);
        try parms.setPlainModulus(65537);
        var ctx = try seal.context.SealContext.init(allocator, &parms, true, .tc128);
        defer ctx.deinit();

        var keygen = try seal.key_generator.KeyGenerator.init(allocator, &ctx, .{ 31, 32, 33, 34, 35, 36, 37, 38 });
        defer keygen.deinit();
        var relin_keys = try keygen.createRelinKeys();
        defer relin_keys.deinit();
        const sk = keygen.secretKey();
        var encryptor = seal.encryptor.Encryptor.init(allocator, &ctx, .{ 41, 42, 43, 44, 45, 46, 47, 48 });
        defer encryptor.deinit();
        encryptor.setSecretKey(sk);
        var dec = seal.decryptor.Decryptor.init(allocator, &ctx, sk);
        var evaluator = seal.evaluator.Evaluator.init(allocator, &ctx);

        // Encrypt at the first level, mod switch to the deepest level, then
        // key switch a size-3 ciphertext there.
        var plain = try seal.plaintext.Plaintext.init(allocator);
        defer plain.deinit();
        try plain.resize(4096);
        for (plain.data, 0..) |*value, i| value.* = @intCast(i % 100);
        var ct = try encryptor.encryptSymmetric(&plain);
        defer ct.deinit();
        try std.testing.expectEqual(ctx.firstParmsId(), ct.parms_id);

        var deep = try evaluator.modSwitchToNext(&ct);
        defer deep.deinit();
        try std.testing.expectEqual(ctx.lastParmsId(), deep.parms_id);

        var grown = try deep.clone(allocator);
        defer grown.deinit();
        try grown.resizeWithShape(3, 4096, 1);
        var switched = try seal.core.rlwe.keySwitch(allocator, &ctx, &grown, &relin_keys.inner, 0);
        defer switched.deinit();
        try std.testing.expectEqual(ctx.lastParmsId(), switched.parms_id);

        var decrypted = try dec.decrypt(&switched);
        defer decrypted.deinit();
        try std.testing.expectEqualSlices(u64, plain.data, decrypted.data);
    }
}
