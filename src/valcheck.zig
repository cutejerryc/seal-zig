//! P1 subset of SEAL `valcheck.cpp`: metadata, buffer, and data validity for
//! BFV ciphertexts.
//!
//! The public SEAL API calls these predicates with `allow_pure_key_levels =
//! false`, so ciphertexts at levels above the first data level are rejected.
//! Keys and plaintexts are validated by their own loaders in P1.

const std = @import("std");
const limits = @import("limits.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");

pub fn isMetadataValidForCiphertext(
    ct: *const ciphertext.Ciphertext,
    ctx: *const context.SealContext,
) bool {
    if (!ctx.parametersSet()) return false;
    const level = ctx.getContextData(ct.parms_id) orelse return false;

    // Reject the pure key levels that precede the first data level.
    if (level.chain_index > ctx.firstContextData().chain_index) return false;

    const params = level.params;
    if (params.scheme != .bfv) return false;
    if (params.coeff_modulus.len != ct.coeff_modulus_size) return false;
    if (params.poly_modulus_degree != ct.poly_modulus_degree) return false;

    if (ct.size != 0 and
        (ct.size < limits.min_ciphertext_size or ct.size > limits.max_ciphertext_size))
    {
        return false;
    }

    // BFV requires these to be the neutral values.
    if (ct.scale != 1.0) return false;
    if (ct.correction_factor != 1) return false;

    return true;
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
