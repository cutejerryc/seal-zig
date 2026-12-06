//! Generic ciphertext NTT-form transforms shared by BFV and BGV.
//!
//! The transform is per component and per RNS limb; the scheme only affects
//! which plaintext/scaling rules the caller applies around it. Both schemes
//! store each polynomial in modulus-major order, so the same loop works for
//! either.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const context = @import("../context.zig");
const ciphertext = @import("../ciphertext.zig");
const ntt = @import("../core/ntt.zig");

fn validate(
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .bfv and level.params.scheme != .bgv) {
        return error.InvalidArgument;
    }
    if (ct.size < limits.min_ciphertext_size or ct.size > limits.max_ciphertext_size) {
        return error.InvalidArgument;
    }
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms) {
        return error.InvalidArgument;
    }
    if (ct.data.len != ct.size * degree * cms) return error.InvalidArgument;
    return level;
}

pub fn transformToNtt(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (ct.is_ntt_form) return error.InvalidState;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    for (0..result.size) |k| {
        const poly = result.poly(k);
        for (0..cms) |i| ntt.forward(&level.ntt_tables[i], poly[i * degree ..][0..degree]);
    }
    result.is_ntt_form = true;
    return result;
}

pub fn transformFromNtt(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
) errors.Error!ciphertext.Ciphertext {
    const level = try validate(ctx, ct);
    if (!ct.is_ntt_form) return error.InvalidState;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;

    var result = try ct.clone(allocator);
    errdefer result.deinit();
    for (0..result.size) |k| {
        const poly = result.poly(k);
        for (0..cms) |i| ntt.inverse(&level.ntt_tables[i], poly[i * degree ..][0..degree]);
    }
    result.is_ntt_form = false;
    return result;
}

test "NTT transforms roundtrip for BGV ciphertexts" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(1024);
    const m = try @import("../modulus.zig").Modulus.init(40961);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(12289);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var ct = try ciphertext.Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);
    for (ct.data, 0..) |*value, i| value.* = (i * 37 + 11) % 40961;
    const original = try allocator.dupe(u64, ct.data);
    defer allocator.free(original);

    var ntt_ct = try transformToNtt(allocator, &ctx, &ct);
    defer ntt_ct.deinit();
    try std.testing.expect(ntt_ct.is_ntt_form);

    var back = try transformFromNtt(allocator, &ctx, &ntt_ct);
    defer back.deinit();
    try std.testing.expect(!back.is_ntt_form);
    try std.testing.expectEqualSlices(u64, original, back.data);

    try std.testing.expectError(error.InvalidState, transformToNtt(allocator, &ctx, &ntt_ct));
    try std.testing.expectError(error.InvalidState, transformFromNtt(allocator, &ctx, &ct));
}
