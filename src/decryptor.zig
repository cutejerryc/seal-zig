//! BFV/BGV `Decryptor`: decryption and the invariant noise budget, following
//! SEAL `Decryptor::invariant_noise_budget`.

const std = @import("std");
const errors = @import("errors.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const plaintext = @import("plaintext.zig");
const keys = @import("keys.zig");
const rlwe = @import("core/rlwe.zig");
const ntt = @import("core/ntt.zig");
const uint = @import("core/uint.zig");
const mod_arith = @import("core/mod_arith.zig");

pub const Decryptor = struct {
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    secret_key: *const keys.SecretKey,

    pub fn init(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        secret_key: *const keys.SecretKey,
    ) Decryptor {
        return .{ .allocator = allocator, .ctx = ctx, .secret_key = secret_key };
    }

    pub fn deinit(self: *Decryptor) void {
        self.* = undefined;
    }

    pub fn decrypt(
        self: *const Decryptor,
        ct: *const ciphertext.Ciphertext,
    ) errors.Error!plaintext.Plaintext {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        const scheme = self.ctx.keyContextData().params.scheme;
        if (scheme == .bfv) return rlwe.decryptBfv(self.allocator, self.ctx, ct, self.secret_key);
        if (scheme == .bgv) return rlwe.decryptBgv(self.allocator, self.ctx, ct, self.secret_key);
        if (scheme == .ckks) return rlwe.decryptCkks(self.allocator, self.ctx, ct, self.secret_key);
        return error.InvalidArgument;
    }

    /// SEAL invariant noise budget. The phase is put into coefficient form,
    /// CRT-composed per coefficient modulo the total coefficient modulus, the
    /// largest centered absolute value is taken, and its bit count is
    /// subtracted from the total modulus bit count. BFV scales the phase by
    /// `t` first; BGV uses it directly.
    pub fn invariantNoiseBudget(
        self: *const Decryptor,
        ct: *const ciphertext.Ciphertext,
    ) errors.Error!u32 {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        const level = self.ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
        const degree = level.params.poly_modulus_degree;
        const cms = level.params.coeff_modulus.len;
        const scheme = self.ctx.keyContextData().params.scheme;
        // CKKS has no invariant noise budget (SEAL throws "unsupported scheme").
        if (scheme == .ckks) return error.InvalidArgument;

        const phase = switch (scheme) {
            .bfv => blk: {
                const values = try rlwe.computePhaseBfv(self.allocator, self.ctx, ct, self.secret_key);
                const t = level.params.plain_modulus.value;
                for (0..cms) |i| {
                    const q = level.params.coeff_modulus[i].value;
                    for (values[i * degree ..][0..degree]) |*value| {
                        value.* = mod_arith.multiplyMod(value.*, t % q, q);
                    }
                }
                break :blk values;
            },
            .bgv => blk: {
                const values = try rlwe.computePhaseBgv(self.allocator, self.ctx, ct, self.secret_key);
                for (0..cms) |i| {
                    ntt.inverse(&level.ntt_tables[i], values[i * degree ..][0..degree]);
                }
                break :blk values;
            },
            else => return error.InvalidArgument,
        };
        defer self.allocator.free(phase);

        return self.noiseBudgetFromPhase(level, phase);
    }

    /// Computes the invariant noise budget from a coefficient-form phase.
    fn noiseBudgetFromPhase(
        self: *const Decryptor,
        level: *const context.ContextData,
        phase: []const u64,
    ) errors.Error!u32 {
        const degree = level.params.poly_modulus_degree;
        const cms = level.params.coeff_modulus.len;

        const base = level.rns_tool.baseQ();
        const limbs = base.limb_count;
        if (limbs == 0) return error.InvalidArgument;

        const allocator = self.allocator;
        const acc = try allocator.alloc(u64, limbs + 1);
        defer allocator.free(acc);
        const scratch = try allocator.alloc(u64, limbs + 1);
        defer allocator.free(scratch);
        const product = try allocator.alloc(u64, limbs + 1);
        defer allocator.free(product);
        const q_ext = try allocator.alloc(u64, limbs + 1);
        defer allocator.free(q_ext);
        const half = try allocator.alloc(u64, limbs);
        defer allocator.free(half);
        const norm = try allocator.alloc(u64, limbs);
        defer allocator.free(norm);
        const max_norm = try allocator.alloc(u64, limbs);
        defer allocator.free(max_norm);

        @memcpy(q_ext[0..limbs], base.base_prod);
        q_ext[limbs] = 0;
        @memcpy(half, base.base_prod);
        var carry: u1 = 0;
        var i = limbs;
        while (i > 0) {
            i -= 1;
            const next: u1 = @intCast(half[i] & 1);
            half[i] = (half[i] >> 1) | (@as(u64, carry) << 63);
            carry = next;
        }
        @memset(max_norm, 0);

        for (0..degree) |c| {
            @memset(acc, 0);
            for (0..cms) |j| {
                const q = level.params.coeff_modulus[j].value;
                const scalar = mod_arith.multiplyMod(
                    phase[j * degree + c],
                    base.invPuncturedProdMod(j),
                    q,
                );
                uint.mulLimbs(product, base.puncturedProd(j), &.{scalar});
                _ = uint.addLimbs(scratch, acc, product);
                if (cmpLimbs(scratch, q_ext) >= 0) {
                    _ = uint.subLimbs(acc, scratch, q_ext);
                } else {
                    @memcpy(acc, scratch);
                }
            }
            if (cmpLimbs(acc[0..limbs], half) > 0) {
                _ = uint.subLimbs(norm, base.base_prod, acc[0..limbs]);
            } else {
                @memcpy(norm, acc[0..limbs]);
            }
            if (cmpLimbs(norm, max_norm) > 0) @memcpy(max_norm, norm);
        }

        var bits: usize = 0;
        var limb = limbs;
        while (limb > 0) {
            limb -= 1;
            if (max_norm[limb] != 0) {
                bits = limb * 64 + uint.bitLength(max_norm[limb]);
                break;
            }
        }
        const total_bits = level.total_coeff_modulus_bit_count;
        if (bits + 1 >= total_bits) return 0;
        return @intCast(total_bits - bits - 1);
    }
};

fn cmpLimbs(a: []const u64, b: []const u64) i8 {
    const n = @max(a.len, b.len);
    var i = n;
    while (i > 0) {
        i -= 1;
        const av: u64 = if (i < a.len) a[i] else 0;
        const bv: u64 = if (i < b.len) b[i] else 0;
        if (av < bv) return -1;
        if (av > bv) return 1;
    }
    return 0;
}

test "noise budget is positive for a fresh ciphertext" {
    const allocator = std.testing.allocator;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var keygen = try @import("key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(16);
    for (plain.data, 0..) |*value, i| value.* = i;

    var enc = @import("encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var dec = Decryptor.init(allocator, &ctx, keygen.secretKey());
    const budget = try dec.invariantNoiseBudget(&ct);
    try std.testing.expect(budget > 0);
    try std.testing.expect(budget < 55);
}
