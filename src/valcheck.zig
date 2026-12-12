//! SEAL `valcheck.cpp` subset: metadata, buffer, and data validity for BFV
//! and BGV ciphertexts.
//!
//! The public SEAL API calls these predicates with `allow_pure_key_levels =
//! false`, so ciphertexts at levels above the first data level are rejected.
//! Keys and plaintexts are validated by their own loaders.

const std = @import("std");
const limits = @import("limits.zig");
const common = @import("common.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const plaintext = @import("plaintext.zig");

pub fn isMetadataValidForCiphertext(
    ct: *const ciphertext.Ciphertext,
    ctx: *const context.SealContext,
) bool {
    if (!ctx.parametersSet()) return false;
    const level = ctx.getContextData(ct.parms_id) orelse return false;

    // Reject the pure key levels that precede the first data level.
    if (level.chain_index > ctx.firstContextData().chain_index) return false;

    const params = level.params;
    if (params.scheme != .bfv and params.scheme != .bgv and params.scheme != .ckks) return false;
    if (params.coeff_modulus.len != ct.coeff_modulus_size) return false;
    if (params.poly_modulus_degree != ct.poly_modulus_degree) return false;

    if (ct.size != 0 and
        (ct.size < limits.min_ciphertext_size or ct.size > limits.max_ciphertext_size))
    {
        return false;
    }

    const scheme = ctx.firstContextData().params.scheme;
    if (scheme == .ckks) {
        // CKKS requires a positive normal scale and the neutral factor.
        if (!common.isPositiveNormal(ct.scale)) return false;
        if (ct.correction_factor != 1) return false;
        return true;
    }

    // BFV and BGV require scale == 1.0.
    if (ct.scale != 1.0) return false;

    // BFV keeps the neutral correction factor; BGV requires an invertible
    // factor below the plain modulus (SEAL checks primality of the plain
    // modulus, falling back to a coprimality test for composite moduli).
    const plain_modulus = ctx.firstContextData().params.plain_modulus;
    if (scheme == .bfv) {
        if (ct.correction_factor != 1) return false;
    } else {
        if (ct.correction_factor == 0 or ct.correction_factor >= plain_modulus.value) {
            return false;
        }
        if (!plain_modulus.isPrime() and
            gcd(ct.correction_factor, plain_modulus.value) != 1)
        {
            return false;
        }
    }

    return true;
}

/// SEAL `is_metadata_valid_for(const Plaintext&, ...)`: NTT-form plaintexts
/// must match a data level exactly; coefficient-form ones must fit within
/// the degree; CKKS additionally requires a positive normal scale.
pub fn isMetadataValidForPlaintext(
    plain: *const plaintext.Plaintext,
    ctx: *const context.SealContext,
) bool {
    if (!ctx.parametersSet()) return false;

    if (plain.isNttForm()) {
        const level = ctx.getContextData(plain.parms_id) orelse return false;
        if (level.chain_index > ctx.firstContextData().chain_index) return false;
        const cms = level.params.coeff_modulus.len;
        const degree = level.params.poly_modulus_degree;
        if (cms * degree != plain.coeff_count) return false;
    } else {
        const degree = ctx.firstContextData().params.poly_modulus_degree;
        if (plain.coeff_count > degree) return false;
    }

    if (ctx.firstContextData().params.scheme == .ckks and !common.isPositiveNormal(plain.scale)) {
        return false;
    }

    return true;
}

fn gcd(a_in: u64, b_in: u64) u64 {
    var a = a_in;
    var b = b_in;
    while (b != 0) {
        const r = a % b;
        a = b;
        b = r;
    }
    return a;
}

pub fn isBufferValid(ct: *const ciphertext.Ciphertext) bool {
    if (ct.hasSeedMarker()) return false;
    const words = std.math.mul(usize, ct.size, ct.poly_modulus_degree) catch return false;
    const total = std.math.mul(usize, words, ct.coeff_modulus_size) catch return false;
    return ct.data.len == total;
}

pub fn isDataValidFor(
    ct: *const ciphertext.Ciphertext,
    ctx: *const context.SealContext,
) bool {
    if (!isMetadataValidForCiphertext(ct, ctx)) return false;
    if (!isBufferValid(ct)) return false;

    const level = ctx.getContextData(ct.parms_id).?;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    for (0..ct.size) |k| {
        const poly = ct.polyConst(k);
        for (0..cms) |j| {
            const q = level.params.coeff_modulus[j].value;
            for (poly[j * degree ..][0..degree]) |value| {
                if (value >= q) return false;
            }
        }
    }
    return true;
}

fn testContext(allocator: std.mem.Allocator) !context.SealContext {
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

test "valcheck accepts a well-formed ciphertext" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);

    try std.testing.expect(isMetadataValidForCiphertext(&ct, &ctx));
    try std.testing.expect(isBufferValid(&ct));
    try std.testing.expect(isDataValidFor(&ct, &ctx));
}

test "valcheck rejects bad metadata" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);

    // Wrong polynomial degree.
    ct.poly_modulus_degree = 1024;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.poly_modulus_degree = 2048;

    // Wrong coefficient modulus count.
    ct.coeff_modulus_size = 2;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.coeff_modulus_size = 1;

    // Too small / too large.
    ct.size = 1;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.size = 17;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.size = 2;

    // BFV neutral values.
    ct.scale = 2.0;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = 1.0;
    ct.correction_factor = 2;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.correction_factor = 1;

    // Unknown level.
    ct.parms_id = context.parms_id_zero;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.parms_id = ctx.firstParmsId();

    // Pure key level.
    try ct.resize(&ctx, ctx.keyParmsId(), 2);
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
}

test "valcheck rejects bad buffers and data" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);

    var truncated = try ciphertext.Ciphertext.init(allocator);
    defer truncated.deinit();
    truncated.data = try allocator.realloc(truncated.data, ct.data.len - 1);
    truncated.parms_id = ct.parms_id;
    truncated.size = ct.size;
    truncated.poly_modulus_degree = ct.poly_modulus_degree;
    truncated.coeff_modulus_size = ct.coeff_modulus_size;
    try std.testing.expect(!isBufferValid(&truncated));
    try std.testing.expect(!isDataValidFor(&truncated, &ctx));

    const q0 = ctx.firstContextData().params.coeff_modulus[0].value;
    ct.data[0] = q0;
    try std.testing.expect(isBufferValid(&ct));
    try std.testing.expect(!isDataValidFor(&ct, &ctx));
}

fn bgvTestContext(allocator: std.mem.Allocator, plain_modulus: u64) !context.SealContext {
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(plain_modulus);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

test "valcheck accepts BGV ciphertexts with valid correction factors" {
    const allocator = std.testing.allocator;
    var ctx = try bgvTestContext(allocator, 65537);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);

    // The neutral factor is valid, as is any factor below the prime modulus.
    try std.testing.expect(isMetadataValidForCiphertext(&ct, &ctx));
    try std.testing.expect(isDataValidFor(&ct, &ctx));
    ct.correction_factor = 2;
    try std.testing.expect(isMetadataValidForCiphertext(&ct, &ctx));
}

test "valcheck rejects BGV ciphertexts with bad correction factors" {
    const allocator = std.testing.allocator;
    var ctx = try bgvTestContext(allocator, 65537);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);

    // Zero and factors reaching the prime modulus are rejected.
    ct.correction_factor = 0;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.correction_factor = 65537;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));

    // A composite plain modulus only accepts coprime factors: 121 = 11^2.
    var composite = try bgvTestContext(allocator, 121);
    defer composite.deinit();
    var ct2 = try ciphertext.Ciphertext.init(allocator);
    defer ct2.deinit();
    try ct2.resize(&composite, composite.firstParmsId(), 2);
    try std.testing.expect(isMetadataValidForCiphertext(&ct2, &composite));
    ct2.correction_factor = 11;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct2, &composite));
}

test "valcheck still rejects BFV ciphertexts with BGV-style factors" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);
    ct.correction_factor = 2;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
    ct.scale = 2.0;
    ct.correction_factor = 1;
    try std.testing.expect(!isMetadataValidForCiphertext(&ct, &ctx));
}
