//! BGV scheme helpers. Task 5 only needs the signed plaintext lift and the
//! fresh-ciphertext plaintext addition used by `Encryptor`; later tasks add
//! the evaluator operations.
//!
//! In BGV the plaintext is embedded directly into `R_q`: a coefficient `p` is
//! lifted to `p` when it is in the lower half of `R_t`, and to `p - t`
//! otherwise. This matches SEAL's `plain_upper_half_threshold` rule and keeps
//! the decoded value centered.

const std = @import("std");
const errors = @import("../errors.zig");
const context = @import("../context.zig");
const ciphertext = @import("../ciphertext.zig");
const plaintext = @import("../plaintext.zig");
const ntt = @import("../core/ntt.zig");
const mod_arith = @import("../core/mod_arith.zig");

/// Lifts a coefficient-form plaintext to an RNS polynomial in `R_q`, one row
/// per coefficient modulus. The result is `N * cms` words in modulus-major
/// order and is not NTT-transformed.
pub fn liftPlaintext(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
) errors.Error![]u64 {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const t = level.params.plain_modulus.value;
    if (degree == 0 or cms == 0 or t < 2) return error.InvalidArgument;
    if (plain.isNttForm() or plain.coeff_count > degree) return error.InvalidArgument;

    const threshold = level.plain_upper_half_threshold;
    const out = try allocator.alloc(u64, cms * degree);
    errdefer allocator.free(out);
    @memset(out, 0);

    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const t_mod_q = t % q;
        const block = out[i * degree ..][0..degree];
        for (0..plain.coeff_count) |c| {
            const p = plain.data[c] % t;
            block[c] = if (p < threshold)
                p % q
            else
                @intCast((@as(u128, p) + @as(u128, q) - @as(u128, t_mod_q)) % q);
        }
    }
    return out;
}

/// Adds the NTT of the lifted plaintext into the c_0 component of an NTT-form
/// ciphertext. The correction factor is untouched: a fresh ciphertext has
/// `cf = 1`.
pub fn encryptPlaintextAdd(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    plain: *const plaintext.Plaintext,
    ct: *ciphertext.Ciphertext,
) errors.Error!void {
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    if (!ct.is_ntt_form or ct.size < 2 or
        ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms)
    {
        return error.InvalidArgument;
    }

    const lifted = try liftPlaintext(allocator, level, plain);
    defer allocator.free(lifted);

    for (0..cms) |i| {
        ntt.forward(&level.ntt_tables[i], lifted[i * degree ..][0..degree]);
    }
    for (0..cms) |i| {
        const q = level.params.coeff_modulus[i].value;
        const c0 = ct.poly(0);
        const block = lifted[i * degree ..][0..degree];
        for (0..degree) |c| {
            const index = i * degree + c;
            c0[index] = mod_arith.addMod(c0[index], block[c], q);
        }
    }
}

/// Alias matching the encryption dispatch interface.
pub const addPlaintext = encryptPlaintextAdd;

test "liftPlaintext applies the BGV signed lift" {
    const allocator = std.testing.allocator;
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(1024);
    const m = try @import("../modulus.zig").Modulus.init(40961);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(12289);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();
    const level = ctx.firstContextData();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(5);
    plain.data[0] = 0;
    plain.data[1] = 1;
    plain.data[2] = 6144;
    plain.data[3] = 6145;
    plain.data[4] = 12288;

    const lifted = try liftPlaintext(allocator, level, &plain);
    defer allocator.free(lifted);
    try std.testing.expectEqual(@as(usize, 1024), lifted.len);
    try std.testing.expectEqual(@as(u64, 0), lifted[0]);
    try std.testing.expectEqual(@as(u64, 1), lifted[1]);
    try std.testing.expectEqual(@as(u64, 6144), lifted[2]);
    try std.testing.expectEqual(@as(u64, 34817), lifted[3]);
    try std.testing.expectEqual(@as(u64, 40960), lifted[4]);
    for (lifted[5..]) |value| try std.testing.expectEqual(@as(u64, 0), value);
}
