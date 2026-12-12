//! BFV/BGV `Encryptor`: public-key encryption (with the SEAL key-level
//! encrypt-then-modswitch path) and symmetric encryption, followed by the
//! scheme-specific plaintext addition (BFV scaling or BGV lift).

const std = @import("std");
const errors = @import("errors.zig");
const random = @import("random.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const plaintext = @import("plaintext.zig");
const keys = @import("keys.zig");
const rlwe = @import("core/rlwe.zig");
const views = @import("core/views.zig");
const mod_arith = @import("core/mod_arith.zig");
const bgv = @import("schemes/bgv.zig");

pub const Encryptor = struct {
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    rng: random.Blake2xbPrng,
    public_key: ?*const keys.PublicKey = null,
    secret_key: ?*const keys.SecretKey = null,

    pub fn init(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        seed: random.Seed,
    ) Encryptor {
        return .{
            .allocator = allocator,
            .ctx = ctx,
            .rng = random.Blake2xbPrng.init(seed),
        };
    }

    pub fn deinit(self: *Encryptor) void {
        self.* = undefined;
    }

    /// The encryptor only borrows the key; it must outlive this object.
    pub fn setPublicKey(self: *Encryptor, key: *const keys.PublicKey) void {
        self.public_key = key;
    }

    /// The encryptor only borrows the key; it must outlive this object.
    pub fn setSecretKey(self: *Encryptor, key: *const keys.SecretKey) void {
        self.secret_key = key;
    }

    fn nextSeed(self: *Encryptor) random.Seed {
        var seed: random.Seed = undefined;
        for (&seed) |*word| word.* = self.rng.nextU64();
        return seed;
    }

    fn checkPlaintext(self: *const Encryptor, plain: *const plaintext.Plaintext) errors.Error!*const context.ContextData {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        const level = self.ctx.firstContextData();
        if (plain.isNttForm()) return error.InvalidArgument;
        if (plain.coeff_count > level.params.poly_modulus_degree) return error.InvalidArgument;
        return level;
    }

    fn encryptZeroInternal(
        self: *Encryptor,
        target_parms_id: context.ParmsId,
        is_asymmetric: bool,
    ) errors.Error!ciphertext.Ciphertext {
        const level = self.ctx.getContextData(target_parms_id) orelse return error.InvalidArgument;
        const scheme = level.params.scheme;
        // BGV and CKKS ciphertexts are always in NTT form; BFV encryption is not.
        const is_ntt_form = scheme == .bgv or scheme == .ckks;
        if (scheme != .bfv and scheme != .bgv and scheme != .ckks) return error.InvalidArgument;

        if (!is_asymmetric) {
            const sk = self.secret_key orelse return error.InvalidState;
            // Symmetric encryption is generated directly at the target level;
            // no modulus switching is needed.
            return rlwe.encryptZeroSymmetric(
                self.allocator,
                self.ctx,
                level.parms_id,
                is_ntt_form,
                sk,
                self.nextSeed(),
            );
        }

        const pk = self.public_key orelse return error.InvalidState;
        const key_data = self.ctx.keyContextData();
        if (std.mem.eql(u64, &key_data.parms_id, &level.parms_id)) {
            return rlwe.encryptZeroAsymmetric(
                self.allocator,
                self.ctx,
                level.parms_id,
                is_ntt_form,
                pk,
                self.nextSeed(),
            );
        }

        // Asymmetric encryption is generated at the key level and switched
        // down to the target data level.
        var temp = try rlwe.encryptZeroAsymmetric(
            self.allocator,
            self.ctx,
            key_data.parms_id,
            is_ntt_form,
            pk,
            self.nextSeed(),
        );
        defer temp.deinit();

        var destination = try ciphertext.Ciphertext.init(self.allocator);
        errdefer destination.deinit();
        try destination.resize(self.ctx, level.parms_id, 2);
        const degree = level.params.poly_modulus_degree;
        for (0..2) |k| {
            switch (scheme) {
                .bgv => try key_data.rns_tool.modTAndDivideQLastNtt(
                    try views.RnsView.init(temp.poly(k), degree),
                    key_data.ntt_tables,
                    try views.RnsView.init(destination.poly(k), degree),
                ),
                .ckks => try key_data.rns_tool.divideAndRoundQLastNtt(
                    try views.RnsView.init(temp.poly(k), degree),
                    key_data.ntt_tables,
                    try views.RnsView.init(destination.poly(k), degree),
                ),
                else => key_data.rns_tool.divideAndRoundQLast(
                    try views.RnsView.init(temp.poly(k), degree),
                    try views.RnsView.init(destination.poly(k), degree),
                ),
            }
        }
        destination.is_ntt_form = is_ntt_form;
        destination.scale = temp.scale;
        destination.correction_factor = temp.correction_factor;
        return destination;
    }

    /// SEAL `multiply_add_plain_with_scaling_variant`: add
    /// `round(q*m/t)` into the c_0 component.
    fn addPlaintext(
        level: *const context.ContextData,
        ct: *ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!void {
        const degree = level.params.poly_modulus_degree;
        const cms = level.params.coeff_modulus.len;
        const t = level.params.plain_modulus.value;
        if (t < 2) return error.InvalidArgument;
        const q_mod_t = level.coeff_modulus_mod_plain_modulus;
        const upper = level.plain_upper_half_threshold;

        for (0..plain.coeff_count) |c| {
            const m = plain.data[c] % t;
            const numerator = @as(u128, m) * @as(u128, q_mod_t) + @as(u128, upper);
            const fix: u64 = @intCast(numerator / t);
            for (0..cms) |i| {
                const q = level.params.coeff_modulus[i].value;
                const scaled = mod_arith.addMod(
                    mod_arith.multiplyMod(m % q, level.coeff_div_plain_modulus[i], q),
                    fix % q,
                    q,
                );
                const c0 = ct.poly(0);
                c0[i * degree + c] = mod_arith.addMod(c0[i * degree + c], scaled, q);
            }
        }
    }

    fn addPlaintextForScheme(
        self: *Encryptor,
        level: *const context.ContextData,
        ct: *ciphertext.Ciphertext,
        plain: *const plaintext.Plaintext,
    ) errors.Error!void {
        switch (level.params.scheme) {
            .bfv => try addPlaintext(level, ct, plain),
            .bgv => try bgv.addPlaintext(self.allocator, level, plain, ct),
            else => return error.InvalidArgument,
        }
    }

    /// CKKS encryption: the plaintext must already be NTT-form at a valid
    /// data level; it is added into `c_0` and its scale becomes the
    /// ciphertext scale (SEAL's `scheme_type::ckks` branch).
    fn encryptCkks(
        self: *Encryptor,
        plain: *const plaintext.Plaintext,
        is_asymmetric: bool,
    ) errors.Error!ciphertext.Ciphertext {
        if (!plain.isNttForm()) return error.InvalidArgument;
        const level = self.ctx.getContextData(plain.parms_id) orelse return error.InvalidArgument;
        const first = self.ctx.firstContextData();
        if (level.chain_index > first.chain_index) return error.InvalidArgument;
        if (level.params.coeff_modulus.len * level.params.poly_modulus_degree != plain.coeff_count) {
            return error.InvalidArgument;
        }

        var ct = try self.encryptZeroInternal(plain.parms_id, is_asymmetric);
        errdefer ct.deinit();

        const degree = level.params.poly_modulus_degree;
        const cms = level.params.coeff_modulus.len;
        const c0 = ct.poly(0);
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            const ct_block = c0[i * degree ..][0..degree];
            const plain_block = plain.data[i * degree ..][0..degree];
            for (0..degree) |c| {
                ct_block[c] = mod_arith.addMod(ct_block[c], plain_block[c], q);
            }
        }
        ct.scale = plain.scale;
        return ct;
    }

    pub fn encrypt(
        self: *Encryptor,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        if (self.ctx.firstContextData().params.scheme == .ckks) {
            if (self.public_key == null) return error.InvalidState;
            return self.encryptCkks(plain, true);
        }
        const level = try self.checkPlaintext(plain);
        if (self.public_key == null) return error.InvalidState;
        var ct = try self.encryptZeroInternal(level.parms_id, true);
        errdefer ct.deinit();
        try self.addPlaintextForScheme(level, &ct, plain);
        return ct;
    }

    pub fn encryptSymmetric(
        self: *Encryptor,
        plain: *const plaintext.Plaintext,
    ) errors.Error!ciphertext.Ciphertext {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        if (self.ctx.firstContextData().params.scheme == .ckks) {
            if (self.secret_key == null) return error.InvalidState;
            return self.encryptCkks(plain, false);
        }
        const level = try self.checkPlaintext(plain);
        if (self.secret_key == null) return error.InvalidState;
        var ct = try self.encryptZeroInternal(level.parms_id, false);
        errdefer ct.deinit();
        try self.addPlaintextForScheme(level, &ct, plain);
        return ct;
    }
};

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

test "BFV encrypt/decrypt roundtrip" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();
    var keygen = try @import("key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(2048);
    for (plain.data, 0..) |*value, i| value.* = i % 1024;

    var enc = Encryptor.init(allocator, &ctx, .{ 4, 5, 6, 7, 8, 9, 10, 11 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var dec = @import("decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());

    var sym_ct = try enc.encryptSymmetric(&plain);
    defer sym_ct.deinit();
    var sym_plain = try dec.decrypt(&sym_ct);
    defer sym_plain.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, sym_plain.data);

    var pk = try keygen.createPublicKey();
    defer pk.deinit();
    enc.setPublicKey(&pk);
    var asym_ct = try enc.encrypt(&plain);
    defer asym_ct.deinit();
    var asym_plain = try dec.decrypt(&asym_ct);
    defer asym_plain.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, asym_plain.data);
}

test "encryptor requires a key" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var plain = try plaintext.Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(4);

    var enc = Encryptor.init(allocator, &ctx, .{ 0, 0, 0, 0, 0, 0, 0, 0 });
    defer enc.deinit();
    try std.testing.expectError(error.InvalidState, enc.encrypt(&plain));
    try std.testing.expectError(error.InvalidState, enc.encryptSymmetric(&plain));
}
