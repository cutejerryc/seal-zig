//! BFV/BGV key generation: ternary secret key in NTT form, public key,
//! relinearization keys, and Galois keys. These mirror SEAL `KeyGenerator`,
//! but draw all randomness from a caller-supplied Blake2xb seed stream.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const random = @import("random.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");
const keys = @import("keys.zig");
const ntt = @import("core/ntt.zig");
const rlwe = @import("core/rlwe.zig");
const mod_arith = @import("core/mod_arith.zig");

pub const KeyGenerator = struct {
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    rng: random.Blake2xbPrng,
    secret_key: keys.SecretKey,

    pub fn init(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        seed: random.Seed,
    ) errors.Error!KeyGenerator {
        if (!ctx.parametersSet()) return error.InvalidArgument;
        const key_data = ctx.keyContextData();
        // Secret-key generation (ternary sampling + NTT) is scheme-agnostic.
        if (key_data.params.scheme == .none) {
            return error.InvalidArgument;
        }
        const degree = key_data.params.poly_modulus_degree;
        const cms = key_data.params.coeff_modulus.len;
        if (degree == 0 or cms == 0) return error.InvalidArgument;

        var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
        for (key_data.params.coeff_modulus, 0..) |m, i| moduli_buf[i] = m.value;
        const moduli = moduli_buf[0..cms];

        var rng = random.Blake2xbPrng.init(seed);
        var secret = try keys.SecretKey.init(allocator);
        errdefer secret.deinit();
        secret.parms_id = key_data.parms_id;
        secret.coeff_modulus_size = cms;
        secret.data = try rlwe.samplePolyTernary(allocator, &rng, moduli, degree);
        for (0..cms) |i| {
            ntt.forward(&key_data.ntt_tables[i], secret.data[i * degree ..][0..degree]);
        }

        return .{
            .allocator = allocator,
            .ctx = ctx,
            .rng = rng,
            .secret_key = secret,
        };
    }

    pub fn deinit(self: *KeyGenerator) void {
        self.secret_key.deinit();
        self.* = undefined;
    }

    pub fn secretKey(self: *const KeyGenerator) *const keys.SecretKey {
        return &self.secret_key;
    }

    fn nextSeed(self: *KeyGenerator) random.Seed {
        var seed: random.Seed = undefined;
        for (&seed) |*word| word.* = self.rng.nextU64();
        return seed;
    }

    pub fn createPublicKey(self: *KeyGenerator) errors.Error!keys.PublicKey {
        const ct = try rlwe.encryptZeroSymmetric(
            self.allocator,
            self.ctx,
            self.ctx.keyParmsId(),
            true,
            &self.secret_key,
            self.nextSeed(),
        );
        return .{ .allocator = self.allocator, .ct = ct };
    }

    pub fn createRelinKeys(self: *KeyGenerator) errors.Error!keys.RelinKeys {
        const key_data = self.ctx.keyContextData();
        if (std.mem.eql(u64, &self.ctx.firstParmsId(), &self.ctx.keyParmsId())) {
            return error.InvalidArgument;
        }
        const degree = key_data.params.poly_modulus_degree;
        const key_cms = key_data.params.coeff_modulus.len;
        const decomp = self.ctx.firstContextData().params.coeff_modulus.len;
        if (decomp == 0 or decomp + 1 != key_cms) return error.InvalidArgument;

        const outer = try self.allocator.alloc([]keys.PublicKey, 1);
        errdefer self.allocator.free(outer);
        const group = try self.allocator.alloc(keys.PublicKey, decomp);
        var loaded: usize = 0;
        errdefer {
            for (group[0..loaded]) |*pk| pk.deinit();
            self.allocator.free(group);
        }

        const qk = key_data.params.coeff_modulus[key_cms - 1].value;
        for (0..decomp) |i| {
            const ct = try rlwe.encryptZeroSymmetric(
                self.allocator,
                self.ctx,
                self.ctx.keyParmsId(),
                true,
                &self.secret_key,
                self.nextSeed(),
            );
            var pk = keys.PublicKey{ .allocator = self.allocator, .ct = ct };
            errdefer pk.deinit();

            const q = key_data.params.coeff_modulus[i].value;
            const factor = qk % q;
            const sk_block = self.secret_key.data[i * degree ..][0..degree];
            const c0 = pk.ct.poly(0)[i * degree ..][0..degree];
            for (0..degree) |c| {
                const s2 = mod_arith.multiplyMod(sk_block[c], sk_block[c], q);
                const term = mod_arith.multiplyMod(factor, s2, q);
                c0[c] = mod_arith.addMod(c0[c], term, q);
            }

            group[i] = pk;
            loaded += 1;
        }
        outer[0] = group;

        return .{
            .allocator = self.allocator,
            .inner = .{
                .allocator = self.allocator,
                .parms_id = self.ctx.keyParmsId(),
                .keys = outer,
            },
        };
    }

    /// SEAL `KeyGenerator::create_galois_keys` with rotation steps. Each step
    /// maps to the odd Galois element `3^step mod 2N`; duplicate steps reuse the
    /// already generated group.
    pub fn createGaloisKeys(self: *KeyGenerator, steps: []const i32) errors.Error!keys.GaloisKeys {
        const key_data = self.ctx.keyContextData();
        const elts = try self.allocator.alloc(u32, steps.len);
        defer self.allocator.free(elts);
        for (steps, 0..) |step, i| {
            elts[i] = try key_data.galois_tool.getEltFromStep(step);
        }
        return self.createGaloisKeysFromElts(elts);
    }

    /// Generates keys for every Galois element in `2*logN - 1` slots: `2N - 1`
    /// first, then the positive/negative power pairs returned by `getEltsAll`.
    pub fn createGaloisKeysAll(self: *KeyGenerator) errors.Error!keys.GaloisKeys {
        const key_data = self.ctx.keyContextData();
        const elts = try key_data.galois_tool.getEltsAll(self.allocator);
        defer self.allocator.free(elts);
        return self.createGaloisKeysFromElts(elts);
    }

    fn createGaloisKeysFromElts(
        self: *KeyGenerator,
        elts: []const u32,
    ) errors.Error!keys.GaloisKeys {
        if (!self.ctx.parametersSet()) return error.InvalidArgument;
        const key_data = self.ctx.keyContextData();
        if (key_data.params.scheme != .bfv and key_data.params.scheme != .bgv) {
            return error.InvalidArgument;
        }
        if (std.mem.eql(u64, &self.ctx.firstParmsId(), &self.ctx.keyParmsId())) {
            return error.InvalidArgument;
        }
        const degree = key_data.params.poly_modulus_degree;
        const key_cms = key_data.params.coeff_modulus.len;
        const decomp = self.ctx.firstContextData().params.coeff_modulus.len;
        if (degree == 0 or decomp == 0 or decomp + 1 != key_cms) return error.InvalidArgument;

        var gk = try keys.GaloisKeys.init(self.allocator);
        errdefer gk.deinit();
        gk.inner.parms_id = self.ctx.keyParmsId();
        const groups = try self.allocator.alloc([]keys.PublicKey, degree);
        for (groups) |*group| group.* = &.{};
        self.allocator.free(gk.inner.keys);
        gk.inner.keys = groups;

        const galois_tool = &key_data.galois_tool;
        const max_elt: u32 = 2 * @as(u32, @intCast(degree));
        const qk = key_data.params.coeff_modulus[key_cms - 1].value;
        for (elts) |elt| {
            if (elt == 0 or (elt & 1) == 0 or elt >= max_elt) return error.InvalidArgument;
            const index: usize = @intCast(keys.GaloisKeys.getIndex(elt));
            if (gk.inner.keys[index].len != 0) continue;

            // Rotate the NTT-form secret key in every key-level RNS limb.
            const rotated_sk = try self.allocator.alloc(u64, degree * key_cms);
            defer self.allocator.free(rotated_sk);
            for (0..key_cms) |i| {
                try galois_tool.applyGaloisNtt(
                    self.secret_key.data[i * degree ..][0..degree],
                    elt,
                    rotated_sk[i * degree ..][0..degree],
                );
            }

            const group = try self.allocator.alloc(keys.PublicKey, decomp);
            var built: usize = 0;
            errdefer {
                for (group[0..built]) |*pk| pk.deinit();
                self.allocator.free(group);
            }
            for (0..decomp) |i| {
                const ct = try rlwe.encryptZeroSymmetric(
                    self.allocator,
                    self.ctx,
                    self.ctx.keyParmsId(),
                    true,
                    &self.secret_key,
                    self.nextSeed(),
                );
                var pk = keys.PublicKey{ .allocator = self.allocator, .ct = ct };
                errdefer pk.deinit();

                // SEAL `generate_one_kswitch_key`: add `(q_last mod q_i)` times
                // the rotated secret key to the first polynomial's i-th limb.
                const q = key_data.params.coeff_modulus[i].value;
                const factor = qk % q;
                const rotated = rotated_sk[i * degree ..][0..degree];
                const c0 = pk.ct.poly(0)[i * degree ..][0..degree];
                for (0..degree) |c| {
                    const term = mod_arith.multiplyMod(factor, rotated[c], q);
                    c0[c] = mod_arith.addMod(c0[c], term, q);
                }

                group[i] = pk;
                built += 1;
            }
            gk.inner.keys[index] = group;
        }

        return gk;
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

test "keygen produces usable BFV keys" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var keygen = try KeyGenerator.init(allocator, &ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer keygen.deinit();

    const sk = keygen.secretKey();
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &sk.parms_id);
    try std.testing.expectEqual(@as(usize, 2), sk.coeff_modulus_size);
    try std.testing.expectEqual(@as(usize, 2 * 2048), sk.data.len);

    var pk = try keygen.createPublicKey();
    defer pk.deinit();
    try std.testing.expect(pk.ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), pk.ct.size);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &pk.ct.parms_id);

    var sym = try rlwe.encryptZeroSymmetric(
        allocator,
        &ctx,
        ctx.firstParmsId(),
        false,
        sk,
        .{ 9, 9, 9, 9, 9, 9, 9, 9 },
    );
    defer sym.deinit();
    var sym_plain = try rlwe.decryptBfv(allocator, &ctx, &sym, sk);
    defer sym_plain.deinit();
    try std.testing.expectEqual(@as(u64, 0), sym_plain.data[0]);

    var asym = try rlwe.encryptZeroAsymmetric(
        allocator,
        &ctx,
        ctx.firstParmsId(),
        false,
        &pk,
        .{ 10, 11, 12, 13, 14, 15, 16, 17 },
    );
    defer asym.deinit();
    var asym_plain = try rlwe.decryptBfv(allocator, &ctx, &asym, sk);
    defer asym_plain.deinit();
    try std.testing.expectEqual(@as(u64, 0), asym_plain.data[0]);

    var relin = try keygen.createRelinKeys();
    defer relin.deinit();
    try std.testing.expectEqual(@as(usize, 1), relin.inner.keys.len);
    try std.testing.expectEqual(@as(usize, 1), relin.inner.keys[0].len);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &relin.inner.parms_id);
    try std.testing.expect(relin.inner.keys[0][0].ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), relin.inner.keys[0][0].ct.size);
}

test "createGaloisKeys generates requested groups and deduplicates" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();
    var keygen = try KeyGenerator.init(allocator, &ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer keygen.deinit();

    const decomp = ctx.firstContextData().params.coeff_modulus.len;
    try std.testing.expectEqual(@as(usize, 1), decomp);

    var gk = try keygen.createGaloisKeys(&.{ 1, 0 });
    defer gk.deinit();
    try std.testing.expectEqual(@as(usize, 2048), gk.inner.keys.len);
    try std.testing.expectEqualSlices(u64, &ctx.keyParmsId(), &gk.inner.parms_id);
    try std.testing.expect(gk.hasKey(3));
    try std.testing.expect(gk.hasKey(4095));
    try std.testing.expectEqual(decomp, (try gk.key(3)).len);
    try std.testing.expectEqual(decomp, (try gk.key(4095)).len);
    try std.testing.expect((try gk.key(3))[0].ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), (try gk.key(3))[0].ct.size);

    var nonempty: usize = 0;
    for (gk.inner.keys) |group| {
        if (group.len != 0) nonempty += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), nonempty);

    var duplicate = try keygen.createGaloisKeys(&.{ 1, 0, 1, 0, 1 });
    defer duplicate.deinit();
    nonempty = 0;
    for (duplicate.inner.keys) |group| {
        if (group.len != 0) nonempty += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), nonempty);
    try std.testing.expect(duplicate.hasKey(3));
    try std.testing.expect(duplicate.hasKey(4095));
}

test "createGaloisKeys rejects invalid steps and single-modulus contexts" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();
    var keygen = try KeyGenerator.init(allocator, &ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer keygen.deinit();

    try std.testing.expectError(error.InvalidArgument, keygen.createGaloisKeys(&.{1024}));
    try std.testing.expectError(error.InvalidArgument, keygen.createGaloisKeys(&.{-1024}));
    try std.testing.expectError(
        error.InvalidArgument,
        keygen.createGaloisKeys(&.{std.math.maxInt(i32)}),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        keygen.createGaloisKeys(&.{std.math.minInt(i32)}),
    );

    // A single coefficient modulus leaves no keyswitching levels.
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("modulus.zig").CoeffModulus.create(allocator, 2048, &.{50});
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    var single = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer single.deinit();
    try std.testing.expectEqualSlices(u64, &single.firstParmsId(), &single.keyParmsId());

    var single_keygen = try KeyGenerator.init(allocator, &single, .{ 9, 9, 9, 9, 9, 9, 9, 9 });
    defer single_keygen.deinit();
    try std.testing.expectError(error.InvalidArgument, single_keygen.createGaloisKeys(&.{1}));
    try std.testing.expectError(error.InvalidArgument, single_keygen.createGaloisKeysAll());
}

test "generated relin keys work with key switching" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();
    var keygen = try KeyGenerator.init(allocator, &ctx, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer keygen.deinit();
    const sk = keygen.secretKey();
    var relin = try keygen.createRelinKeys();
    defer relin.deinit();

    const level = ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const q0 = level.params.coeff_modulus[0].value;

    var ct = try rlwe.encryptZeroSymmetric(
        allocator,
        &ctx,
        ctx.firstParmsId(),
        false,
        sk,
        .{ 21, 22, 23, 24, 25, 26, 27, 28 },
    );
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 3);

    const message = try allocator.alloc(u64, degree);
    defer allocator.free(message);
    for (message, 0..) |*value, c| value.* = (c * 5 + 1) % 89;

    const delta = level.coeff_div_plain_modulus[0];
    const c0 = ct.poly(0)[0..degree];
    const c2 = ct.poly(2)[0..degree];
    for (0..degree) |c| {
        c2[c] = @intCast(c % 3);
        c0[c] = mod_arith.addMod(c0[c], mod_arith.multiplyMod(delta, message[c], q0), q0);
    }
    const term = try allocator.alloc(u64, degree);
    defer allocator.free(term);
    @memcpy(term, c2);
    ntt.forward(&level.ntt_tables[0], term);
    for (0..degree) |c| {
        term[c] = mod_arith.multiplyMod(
            term[c],
            mod_arith.multiplyMod(sk.data[c], sk.data[c], q0),
            q0,
        );
    }
    ntt.inverse(&level.ntt_tables[0], term);
    for (0..degree) |c| c0[c] = mod_arith.subMod(c0[c], term[c], q0);

    var switched = try rlwe.keySwitch(allocator, &ctx, &ct, &relin.inner, 0);
    defer switched.deinit();
    var plain = try rlwe.decryptBfv(allocator, &ctx, &switched, sk);
    defer plain.deinit();
    try std.testing.expectEqual(@as(usize, degree), plain.coeff_count);
    try std.testing.expectEqualSlices(u64, message, plain.data);
}
