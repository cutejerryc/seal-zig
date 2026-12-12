//! RLWE primitives for BFV and BGV: SEAL-compatible noise/uniform/ternary
//! sampling, zero encryption in symmetric and asymmetric form, decryption,
//! phase computation, and BFV/BGV relinearization key switching.
//!
//! Sampling follows `seal::util::rlwe` in SEAL 4.7.3. The random stream is our
//! Blake2xb PRNG, so generated objects are reproducible from a seed but are
//! not byte-identical to SEAL objects (SEAL's ternary sampler depends on the
//! C++ standard library distribution).

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const random = @import("../random.zig");
const context = @import("../context.zig");
const ciphertext = @import("../ciphertext.zig");
const plaintext = @import("../plaintext.zig");
const keys = @import("../keys.zig");
const ntt = @import("ntt.zig");
const views = @import("views.zig");
const mod_arith = @import("mod_arith.zig");

fn levelModuli(
    level: *const context.ContextData,
    buf: *[limits.max_coeff_mod_count]u64,
) []const u64 {
    for (level.params.coeff_modulus, 0..) |m, i| buf[i] = m.value;
    return buf[0..level.params.coeff_modulus.len];
}

fn totalWords(size: usize, degree: usize, cms: usize) errors.Error!usize {
    const a = std.math.mul(usize, size, degree) catch return error.InvalidArgument;
    return std.math.mul(usize, a, cms) catch return error.InvalidArgument;
}

/// Samples a ternary polynomial. Each coefficient is one of `{0, 1, q-1}` for
/// every modulus; the same ternary value is represented in each RNS component.
pub fn samplePolyTernary(
    allocator: std.mem.Allocator,
    rng: *random.Blake2xbPrng,
    moduli: []const u64,
    degree: usize,
) errors.Error![]u64 {
    if (moduli.len == 0 or degree == 0 or moduli.len > limits.max_coeff_mod_count) {
        return error.InvalidArgument;
    }
    const total = try totalWords(1, degree, moduli.len);
    const out = try allocator.alloc(u64, total);
    errdefer allocator.free(out);

    for (0..degree) |c| {
        const max_multiple = std.math.maxInt(u64) - (std.math.maxInt(u64) % 3);
        var random_value = rng.nextU64();
        while (random_value >= max_multiple) random_value = rng.nextU64();
        const value = random_value % 3;
        for (moduli, 0..) |q, j| {
            out[j * degree + c] = switch (value) {
                0 => q - 1,
                1 => 0,
                else => 1,
            };
        }
    }
    return out;
}

/// SEAL `sample_poly_uniform`: pre-fill `cms * degree` words, then perform
/// per-modulus rejection sampling with fresh 64-bit draws.
pub fn samplePolyUniform(
    allocator: std.mem.Allocator,
    rng: *random.Blake2xbPrng,
    moduli: []const u64,
    degree: usize,
) errors.Error![]u64 {
    if (moduli.len == 0 or degree == 0 or moduli.len > limits.max_coeff_mod_count) {
        return error.InvalidArgument;
    }
    const total = try totalWords(1, degree, moduli.len);
    const out = try allocator.alloc(u64, total);
    errdefer allocator.free(out);

    const bytes = std.mem.sliceAsBytes(out);
    rng.fill(bytes);
    for (out, 0..) |*word, i| {
        word.* = std.mem.readInt(u64, bytes[i * 8 ..][0..8], .little);
    }

    const max_random = std.math.maxInt(u64);
    for (moduli, 0..) |q, j| {
        const max_multiple = max_random - (max_random % q);
        for (out[j * degree ..][0..degree]) |*value| {
            var rand = value.*;
            while (rand >= max_multiple) {
                var fresh: [8]u8 = undefined;
                rng.fill(&fresh);
                rand = std.mem.readInt(u64, &fresh, .little);
            }
            value.* = rand % q;
        }
    }
    return out;
}

fn hammingWeight(byte: u8) i32 {
    return @intCast(@popCount(byte));
}

/// SEAL default CBD sampler: six bytes per coefficient, mask `0x1F` on bytes
/// 2 and 5, value in `[-21, 21]`, negatives represented as `q - |value|`.
pub fn samplePolyCbd(
    allocator: std.mem.Allocator,
    rng: *random.Blake2xbPrng,
    moduli: []const u64,
    degree: usize,
) errors.Error![]u64 {
    if (moduli.len == 0 or degree == 0 or moduli.len > limits.max_coeff_mod_count) {
        return error.InvalidArgument;
    }
    const total = try totalWords(1, degree, moduli.len);
    const out = try allocator.alloc(u64, total);
    errdefer allocator.free(out);

    for (0..degree) |c| {
        var x: [6]u8 = undefined;
        rng.fill(&x);
        x[2] &= 0x1F;
        x[5] &= 0x1F;
        const positive = hammingWeight(x[0]) + hammingWeight(x[1]) + hammingWeight(x[2]);
        const negative = hammingWeight(x[3]) + hammingWeight(x[4]) + hammingWeight(x[5]);
        const noise = positive - negative;
        for (moduli, 0..) |q, j| {
            out[j * degree + c] = if (noise < 0)
                q - @as(u64, @intCast(-noise))
            else
                @as(u64, @intCast(noise));
        }
    }
    return out;
}

fn validateSecretKey(
    ctx: *const context.SealContext,
    secret_key: *const keys.SecretKey,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    if (!std.mem.eql(u64, &secret_key.parms_id, &ctx.keyParmsId())) {
        return error.InvalidArgument;
    }
    const key_data = ctx.keyContextData();
    const expected = key_data.params.poly_modulus_degree * key_data.params.coeff_modulus.len;
    if (secret_key.data.len != expected) return error.InvalidArgument;
    return key_data;
}

fn validatePublicKey(
    ctx: *const context.SealContext,
    public_key: *const keys.PublicKey,
) errors.Error!*const context.ContextData {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const key_data = ctx.keyContextData();
    if (!public_key.ct.is_ntt_form or public_key.ct.size != 2) return error.InvalidArgument;
    if (!std.mem.eql(u64, &public_key.ct.parms_id, &key_data.parms_id)) {
        return error.InvalidArgument;
    }
    if (public_key.ct.poly_modulus_degree != key_data.params.poly_modulus_degree or
        public_key.ct.coeff_modulus_size != key_data.params.coeff_modulus.len)
    {
        return error.InvalidArgument;
    }
    if (public_key.ct.data.len != 2 * key_data.params.poly_modulus_degree * key_data.params.coeff_modulus.len) {
        return error.InvalidArgument;
    }
    return key_data;
}

/// SEAL `encrypt_zero_symmetric`, parameterized by an explicit seed instead
/// of the parameter random generator. `is_ntt_form=true` is used for key
/// generation; ordinary BFV encryption uses `false`.
pub fn encryptZeroSymmetric(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    parms_id: context.ParmsId,
    is_ntt_form: bool,
    secret_key: *const keys.SecretKey,
    seed: random.Seed,
) errors.Error!ciphertext.Ciphertext {
    const key_data = try validateSecretKey(ctx, secret_key);
    const level = ctx.getContextData(parms_id) orelse return error.InvalidArgument;
    const scheme = level.params.scheme;
    if (scheme != .bfv and scheme != .bgv and scheme != .ckks) return error.InvalidArgument;
    // BGV and CKKS ciphertexts only exist in NTT form.
    if ((scheme == .bgv or scheme == .ckks) and !is_ntt_form) return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const key_cms = key_data.params.coeff_modulus.len;
    if (degree == 0 or cms == 0 or cms > key_cms or degree != key_data.params.poly_modulus_degree) {
        return error.InvalidArgument;
    }

    var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    const moduli = levelModuli(level, &moduli_buf);
    var prng = random.Blake2xbPrng.init(seed);

    const a = try samplePolyUniform(allocator, &prng, moduli, degree);
    defer allocator.free(a);
    const e = try samplePolyCbd(allocator, &prng, moduli, degree);
    defer allocator.free(e);

    var ct = try ciphertext.Ciphertext.init(allocator);
    errdefer ct.deinit();
    try ct.resize(ctx, parms_id, 2);
    ct.is_ntt_form = is_ntt_form;

    for (0..cms) |i| {
        @memcpy(ct.poly(1)[i * degree ..][0..degree], a[i * degree ..][0..degree]);
        if (!is_ntt_form) ntt.forward(&level.ntt_tables[i], a[i * degree ..][0..degree]);
        ntt.forward(&level.ntt_tables[i], e[i * degree ..][0..degree]);
    }

    for (0..cms) |i| {
        const q = moduli[i];
        const t_mod_q = level.params.plain_modulus.value % q;
        const c0 = ct.poly(0)[i * degree ..][0..degree];
        const a_ntt = a[i * degree ..][0..degree];
        const sk_block = secret_key.data[i * degree ..][0..degree];
        const e_block = e[i * degree ..][0..degree];
        for (0..degree) |c| {
            const product = mod_arith.multiplyMod(a_ntt[c], sk_block[c], q);
            // BGV uses p * e as the error term; BFV uses e directly.
            const noise = if (scheme == .bgv)
                mod_arith.multiplyMod(e_block[c], t_mod_q, q)
            else
                e_block[c];
            c0[c] = mod_arith.negateMod(mod_arith.addMod(product, noise, q), q);
        }
        if (!is_ntt_form) ntt.inverse(&level.ntt_tables[i], c0);
    }
    return ct;
}

/// SEAL `encrypt_zero_asymmetric`: `c[j] = public_key[j] * u + e[j]`.
pub fn encryptZeroAsymmetric(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    parms_id: context.ParmsId,
    is_ntt_form: bool,
    public_key: *const keys.PublicKey,
    seed: random.Seed,
) errors.Error!ciphertext.Ciphertext {
    const key_data = try validatePublicKey(ctx, public_key);
    const level = ctx.getContextData(parms_id) orelse return error.InvalidArgument;
    const scheme = level.params.scheme;
    if (scheme != .bfv and scheme != .bgv and scheme != .ckks) return error.InvalidArgument;
    // BGV and CKKS ciphertexts only exist in NTT form.
    if ((scheme == .bgv or scheme == .ckks) and !is_ntt_form) return error.InvalidArgument;
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const key_cms = key_data.params.coeff_modulus.len;
    if (degree == 0 or cms == 0 or cms > key_cms or degree != key_data.params.poly_modulus_degree) {
        return error.InvalidArgument;
    }

    var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    const moduli = levelModuli(level, &moduli_buf);
    var prng = random.Blake2xbPrng.init(seed);

    const u = try samplePolyTernary(allocator, &prng, moduli, degree);
    defer allocator.free(u);

    var ct = try ciphertext.Ciphertext.init(allocator);
    errdefer ct.deinit();
    try ct.resize(ctx, parms_id, 2);
    ct.is_ntt_form = is_ntt_form;

    for (0..cms) |i| {
        const u_block = u[i * degree ..][0..degree];
        ntt.forward(&level.ntt_tables[i], u_block);
        const q = moduli[i];
        for (0..2) |k| {
            const pk_block = public_key.ct.polyConst(k)[i * degree ..][0..degree];
            const out = ct.poly(k)[i * degree ..][0..degree];
            for (0..degree) |c| {
                out[c] = mod_arith.multiplyMod(u_block[c], pk_block[c], q);
            }
        }
    }

    if (!is_ntt_form) {
        for (0..2) |k| {
            for (0..cms) |i| {
                ntt.inverse(&level.ntt_tables[i], ct.poly(k)[i * degree ..][0..degree]);
            }
        }
    }

    for (0..2) |k| {
        const e = try samplePolyCbd(allocator, &prng, moduli, degree);
        defer allocator.free(e);
        for (0..cms) |i| {
            const q = moduli[i];
            const t_mod_q = level.params.plain_modulus.value % q;
            if (is_ntt_form) ntt.forward(&level.ntt_tables[i], e[i * degree ..][0..degree]);
            const out = ct.poly(k)[i * degree ..][0..degree];
            for (0..degree) |c| {
                // BGV uses p * e as the error term; BFV uses e directly.
                const noise = if (scheme == .bgv)
                    mod_arith.multiplyMod(e[i * degree + c], t_mod_q, q)
                else
                    e[i * degree + c];
                out[c] = mod_arith.addMod(out[c], noise, q);
            }
        }
    }
    return ct;
}

/// Computes the BFV phase polynomial `sum c_k * s^k mod q` in coefficient
/// form, one RNS component per modulus. Used by decryption and noise-budget
/// estimation.
pub fn computePhaseBfv(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    secret_key: *const keys.SecretKey,
) errors.Error![]u64 {
    const key_data = try validateSecretKey(ctx, secret_key);
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .bfv or ct.is_ntt_form or ct.size < 2) {
        return error.InvalidArgument;
    }
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const key_cms = key_data.params.coeff_modulus.len;
    if (ct.size > limits.max_ciphertext_size or cms == 0 or cms > key_cms or
        ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms)
    {
        return error.InvalidArgument;
    }

    var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    const moduli = levelModuli(level, &moduli_buf);
    const total = try totalWords(1, degree, cms);

    const phase = try allocator.alloc(u64, total);
    errdefer allocator.free(phase);
    const acc = try allocator.alloc(u64, total);
    defer allocator.free(acc);
    const power = try allocator.alloc(u64, total);
    defer allocator.free(power);
    const tmp = try allocator.alloc(u64, degree);
    defer allocator.free(tmp);
    @memset(acc, 0);
    for (0..cms) |i| {
        @memcpy(power[i * degree ..][0..degree], secret_key.data[i * degree ..][0..degree]);
    }

    var k: usize = 1;
    while (k < ct.size) : (k += 1) {
        const component = ct.polyConst(k);
        for (0..cms) |i| {
            @memcpy(tmp, component[i * degree ..][0..degree]);
            ntt.forward(&level.ntt_tables[i], tmp);
            const q = moduli[i];
            const acc_block = acc[i * degree ..][0..degree];
            const power_block = power[i * degree ..][0..degree];
            for (0..degree) |c| {
                const product = mod_arith.multiplyMod(tmp[c], power_block[c], q);
                acc_block[c] = mod_arith.addMod(acc_block[c], product, q);
            }
        }
        if (k + 1 < ct.size) {
            for (0..cms) |i| {
                const q = moduli[i];
                const power_block = power[i * degree ..][0..degree];
                const sk_block = secret_key.data[i * degree ..][0..degree];
                for (0..degree) |c| {
                    power_block[c] = mod_arith.multiplyMod(power_block[c], sk_block[c], q);
                }
            }
        }
    }

    for (0..cms) |i| {
        ntt.inverse(&level.ntt_tables[i], acc[i * degree ..][0..degree]);
        const q = moduli[i];
        const phase_block = phase[i * degree ..][0..degree];
        const acc_block = acc[i * degree ..][0..degree];
        const c0 = ct.polyConst(0)[i * degree ..][0..degree];
        for (0..degree) |c| {
            phase_block[c] = mod_arith.addMod(acc_block[c], c0[c], q);
        }
    }
    return phase;
}

/// BFV decryption: `phase = sum c_k * s^k mod q`, then exact
/// `round(t/q * phase) mod t` via `RnsTool.decryptScaleAndRound`.
pub fn decryptBfv(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    secret_key: *const keys.SecretKey,
) errors.Error!plaintext.Plaintext {
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    const phase = try computePhaseBfv(allocator, ctx, ct, secret_key);
    defer allocator.free(phase);

    const degree = level.params.poly_modulus_degree;
    var plain = try plaintext.Plaintext.init(allocator);
    errdefer plain.deinit();
    try plain.resize(degree);

    level.rns_tool.decryptScaleAndRound(
        try views.RnsView.init(phase, degree),
        try views.PolyView.init(plain.data, degree),
    );

    var significant = degree;
    while (significant > 0 and plain.data[significant - 1] == 0) significant -= 1;
    try plain.resize(@max(significant, 1));
    return plain;
}

/// Computes the BGV phase polynomial `c_0 + sum_{k>=1} c_k * s^k` in NTT
/// form, one RNS component per modulus, with length `N * cms`. BGV
/// ciphertexts and secret keys are already in NTT form, so no transforms are
/// applied here.
pub fn computePhaseBgv(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    secret_key: *const keys.SecretKey,
) errors.Error![]u64 {
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .bgv) return error.InvalidArgument;
    return computePhaseNtt(allocator, ctx, ct, secret_key);
}

/// SEAL `Decryptor::dot_product_ct_sk_array` for NTT-form ciphertexts
/// (BGV and CKKS share this path); the caller checks the scheme.
fn computePhaseNtt(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    secret_key: *const keys.SecretKey,
) errors.Error![]u64 {
    const key_data = try validateSecretKey(ctx, secret_key);
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme == .bfv or !ct.is_ntt_form or ct.size < 2) {
        return error.InvalidArgument;
    }
    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    const key_cms = key_data.params.coeff_modulus.len;
    if (ct.size > limits.max_ciphertext_size or cms == 0 or cms > key_cms or
        ct.poly_modulus_degree != degree or ct.coeff_modulus_size != cms)
    {
        return error.InvalidArgument;
    }

    var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    const moduli = levelModuli(level, &moduli_buf);
    const total = try totalWords(1, degree, cms);

    const phase = try allocator.alloc(u64, total);
    errdefer allocator.free(phase);
    const acc = try allocator.alloc(u64, total);
    defer allocator.free(acc);
    const power = try allocator.alloc(u64, total);
    defer allocator.free(power);
    @memset(acc, 0);
    for (0..cms) |i| {
        @memcpy(power[i * degree ..][0..degree], secret_key.data[i * degree ..][0..degree]);
    }

    var k: usize = 1;
    while (k < ct.size) : (k += 1) {
        const component = ct.polyConst(k);
        for (0..cms) |i| {
            const q = moduli[i];
            const acc_block = acc[i * degree ..][0..degree];
            const power_block = power[i * degree ..][0..degree];
            const component_block = component[i * degree ..][0..degree];
            for (0..degree) |c| {
                const product = mod_arith.multiplyMod(component_block[c], power_block[c], q);
                acc_block[c] = mod_arith.addMod(acc_block[c], product, q);
            }
        }
        if (k + 1 < ct.size) {
            for (0..cms) |i| {
                const q = moduli[i];
                const power_block = power[i * degree ..][0..degree];
                const sk_block = secret_key.data[i * degree ..][0..degree];
                for (0..degree) |c| {
                    power_block[c] = mod_arith.multiplyMod(power_block[c], sk_block[c], q);
                }
            }
        }
    }

    for (0..cms) |i| {
        const q = moduli[i];
        const phase_block = phase[i * degree ..][0..degree];
        const acc_block = acc[i * degree ..][0..degree];
        const c0 = ct.polyConst(0)[i * degree ..][0..degree];
        for (0..degree) |c| {
            phase_block[c] = mod_arith.addMod(acc_block[c], c0[c], q);
        }
    }
    return phase;
}

/// BGV decryption: inverse-NTT the NTT-form phase, convert exactly from base
/// `q` to `t` with `RnsTool.decryptModt`, and undo any correction factor.
pub fn decryptBgv(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    secret_key: *const keys.SecretKey,
) errors.Error!plaintext.Plaintext {
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (!ct.is_ntt_form) return error.InvalidArgument;
    const phase = try computePhaseBgv(allocator, ctx, ct, secret_key);
    defer allocator.free(phase);

    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    for (0..cms) |i| {
        ntt.inverse(&level.ntt_tables[i], phase[i * degree ..][0..degree]);
    }

    var plain = try plaintext.Plaintext.init(allocator);
    errdefer plain.deinit();
    try plain.resize(degree);
    try level.rns_tool.decryptModt(
        try views.RnsView.init(phase, degree),
        try views.PolyView.init(plain.data, degree),
    );

    if (ct.correction_factor != 1) {
        const t = level.params.plain_modulus.value;
        const fix = mod_arith.tryInvert(ct.correction_factor % t, t) orelse return error.InvalidArgument;
        for (plain.data) |*value| {
            value.* = mod_arith.multiplyMod(value.*, fix, t);
        }
    }

    var significant = degree;
    while (significant > 0 and plain.data[significant - 1] == 0) significant -= 1;
    try plain.resize(@max(significant, 1));
    return plain;
}

/// CKKS decryption: the NTT-form phase is the plaintext; the scale is
/// carried for the encoder's `decode`. No modulus reduction happens here.
pub fn decryptCkks(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    secret_key: *const keys.SecretKey,
) errors.Error!plaintext.Plaintext {
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    if (level.params.scheme != .ckks or !ct.is_ntt_form) return error.InvalidArgument;
    const phase = try computePhaseNtt(allocator, ctx, ct, secret_key);
    defer allocator.free(phase);

    var plain = try plaintext.Plaintext.init(allocator);
    errdefer plain.deinit();
    try plain.resize(phase.len);
    @memcpy(plain.data, phase);
    plain.parms_id = ct.parms_id;
    plain.scale = ct.scale;
    return plain;
}

fn roundedKeySwitchProduct(
    prod: u64,
    t_last: u64,
    qk: u64,
    qi: u64,
    qk_half: u64,
    inv_qk: u64,
) u64 {
    const reduced_t = if (qk > qi) t_last % qi else t_last;
    const fix = qi - (qk_half % qi);
    const delta = prod + 2 * qi - (reduced_t + fix);
    return mod_arith.multiplyMod(delta % qi, inv_qk, qi);
}

fn keySwitchPolyBfv(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    key_data: *const context.ContextData,
    degree: usize,
    decomp: usize,
    target: []const u64,
    key_vector: []const keys.PublicKey,
    result: *ciphertext.Ciphertext,
) errors.Error!void {
    var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    const moduli = levelModuli(level, &moduli_buf);
    const qk = key_data.params.coeff_modulus[decomp].value;
    const qk_half = qk >> 1;

    const acc = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(acc);
    const t_last = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(t_last);
    const tmp = try allocator.alloc(u64, degree);
    defer allocator.free(tmp);
    const acc0 = acc[0..degree];
    const acc1 = acc[degree..];
    const last0 = t_last[0..degree];
    const last1 = t_last[degree..];

    // Dot products modulo the special prime qk.
    @memset(acc, 0);
    for (0..decomp) |j| {
        for (0..degree) |c| tmp[c] = target[j * degree + c] % qk;
        ntt.forward(&key_data.ntt_tables[decomp], tmp);
        const pk0 = key_vector[j].ct.polyConst(0)[decomp * degree ..][0..degree];
        const pk1 = key_vector[j].ct.polyConst(1)[decomp * degree ..][0..degree];
        for (0..degree) |c| {
            acc0[c] = mod_arith.addMod(acc0[c], mod_arith.multiplyMod(tmp[c], pk0[c], qk), qk);
            acc1[c] = mod_arith.addMod(acc1[c], mod_arith.multiplyMod(tmp[c], pk1[c], qk), qk);
        }
    }
    ntt.inverse(&key_data.ntt_tables[decomp], acc0);
    ntt.inverse(&key_data.ntt_tables[decomp], acc1);
    for (0..degree) |c| {
        last0[c] = mod_arith.addMod(acc0[c], qk_half, qk);
        last1[c] = mod_arith.addMod(acc1[c], qk_half, qk);
    }

    for (0..decomp) |i| {
        const qi = moduli[i];
        const inv_qk = mod_arith.tryInvert(qk % qi, qi) orelse return error.InvalidArgument;
        @memset(acc, 0);
        for (0..decomp) |j| {
            for (0..degree) |c| tmp[c] = target[j * degree + c] % qi;
            ntt.forward(&key_data.ntt_tables[i], tmp);
            const pk0 = key_vector[j].ct.polyConst(0)[i * degree ..][0..degree];
            const pk1 = key_vector[j].ct.polyConst(1)[i * degree ..][0..degree];
            for (0..degree) |c| {
                acc0[c] = mod_arith.addMod(acc0[c], mod_arith.multiplyMod(tmp[c], pk0[c], qi), qi);
                acc1[c] = mod_arith.addMod(acc1[c], mod_arith.multiplyMod(tmp[c], pk1[c], qi), qi);
            }
        }
        ntt.inverse(&key_data.ntt_tables[i], acc0);
        ntt.inverse(&key_data.ntt_tables[i], acc1);
        for (0..degree) |c| {
            result.poly(0)[i * degree + c] =
                roundedKeySwitchProduct(acc0[c], last0[c], qk, qi, qk_half, inv_qk);
            result.poly(1)[i * degree + c] =
                roundedKeySwitchProduct(acc1[c], last1[c], qk, qi, qk_half, inv_qk);
        }
    }
}

/// SEAL `kswitch_mod_down_ckks`: `out = addend + qk^(-1) * (prod - NTT(t_last + fix)) mod qi`,
/// with everything in NTT form. `prod` is component `k` of the dot product at
/// limb `i`; `t_last_row` is the rounded special-prime remainder in coefficient
/// form (< qk); `fix = qi - qk_half mod qi` is always applied; `t_last_row` is
/// reduced modulo qi only when `qk > qi`.
fn keySwitchModDownCkks(
    degree: usize,
    prod: []const u64,
    t_last_row: []const u64,
    addend: []const u64,
    out: []u64,
    qk: u64,
    qi: u64,
    qk_half: u64,
    inv_qk: u64,
    table: *const ntt.NttTables,
    scratch: []u64,
) void {
    const t_ntt = scratch[0..degree];
    const reduce_t_last = qk > qi;
    const fix = qi - (qk_half % qi);
    for (0..degree) |c| {
        const reduced_t = if (reduce_t_last) t_last_row[c] % qi else t_last_row[c];
        t_ntt[c] = (reduced_t + fix) % qi;
    }
    ntt.forward(table, t_ntt);
    for (0..degree) |c| {
        const delta = prod[c] + 4 * qi - t_ntt[c];
        out[c] = mod_arith.addMod(
            addend[c],
            mod_arith.multiplyMod(@intCast(delta % qi), inv_qk, qi),
            qi,
        );
    }
}

/// Key-switches one NTT-form target polynomial (a ciphertext-level limb
/// block) into two output components, SEAL's CKKS `switch_key` path. The
/// digits are the coefficient-form RNS limbs of the target; the mod-down
/// rounds through the special prime and never touches the scale.
fn keySwitchPolyCkks(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    key_data: *const context.ContextData,
    degree: usize,
    decomp: usize,
    target: []const u64,
    key_vector: []const keys.PublicKey,
    result: *ciphertext.Ciphertext,
) errors.Error!void {
    const key_cms = key_data.params.coeff_modulus.len;
    const special = key_cms - 1;

    // Target digits in coefficient form (SEAL `kswitch_target_to_coeff_form`).
    const t_target = try allocator.alloc(u64, decomp * degree);
    defer allocator.free(t_target);
    for (0..decomp) |j| {
        const block = t_target[j * degree ..][0..degree];
        @memcpy(block, target[j * degree ..][0..degree]);
        ntt.inverse(&level.ntt_tables[j], block);
    }

    // Dot products: prods[k][i] is component k modulo data limb i, and
    // t_last[k] is the special-prime product in NTT form.
    const prods = try allocator.alloc(u64, 2 * decomp * degree);
    defer allocator.free(prods);
    @memset(prods, 0);
    const t_last = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(t_last);
    @memset(t_last, 0);
    const digit = try allocator.alloc(u64, degree);
    defer allocator.free(digit);

    const prods0 = prods[0 .. decomp * degree];
    const prods1 = prods[decomp * degree .. 2 * decomp * degree];

    for (0..decomp + 1) |i| {
        const key_rns = if (i == decomp) special else i;
        const q = key_data.params.coeff_modulus[key_rns].value;
        const table = &key_data.ntt_tables[key_rns];
        const acc0 = if (i < decomp) prods0[i * degree ..][0..degree] else t_last[0..degree];
        const acc1 = if (i < decomp) prods1[i * degree ..][0..degree] else t_last[degree..];

        for (0..decomp) |j| {
            // Digit j is already an NTT modulo the same modulus when j == i.
            const src: []const u64 = if (i < decomp and j == i)
                target[j * degree ..][0..degree]
            else blk: {
                for (0..degree) |c| digit[c] = t_target[j * degree + c] % q;
                ntt.forward(table, digit);
                break :blk digit[0..degree];
            };
            const pk0 = key_vector[j].ct.polyConst(0)[key_rns * degree ..][0..degree];
            const pk1 = key_vector[j].ct.polyConst(1)[key_rns * degree ..][0..degree];
            for (0..degree) |c| {
                acc0[c] = mod_arith.addMod(acc0[c], mod_arith.multiplyMod(src[c], pk0[c], q), q);
                acc1[c] = mod_arith.addMod(acc1[c], mod_arith.multiplyMod(src[c], pk1[c], q), q);
            }
        }
    }

    // The special-prime part moves to coefficient form and gains
    // (qk - 1) / 2 to turn flooring into rounding.
    const qk = key_data.params.coeff_modulus[special].value;
    const qk_half = qk >> 1;
    ntt.inverse(&key_data.ntt_tables[special], t_last[0..degree]);
    ntt.inverse(&key_data.ntt_tables[special], t_last[degree..]);
    for (0..2 * degree) |c| {
        t_last[c] = if (t_last[c] + qk_half >= qk) t_last[c] + qk_half - qk else t_last[c] + qk_half;
    }

    const delta = try allocator.alloc(u64, degree);
    defer allocator.free(delta);
    for (0..decomp) |i| {
        const qi = level.params.coeff_modulus[i].value;
        const inv_qk = key_data.rns_tool.inv_q_last_mod_q[i].operand;
        for (0..2) |k| {
            const last_block = t_last[k * degree ..][0..degree];
            const prod_block = if (k == 0)
                prods0[i * degree ..][0..degree]
            else
                prods1[i * degree ..][0..degree];
            const out = result.poly(k)[i * degree ..][0..degree];
            keySwitchModDownCkks(
                degree,
                prod_block,
                last_block,
                out,
                out,
                qk,
                qi,
                qk_half,
                inv_qk,
                &key_data.ntt_tables[i],
                delta,
            );
        }
    }
}

fn keySwitchPolyBgv(
    allocator: std.mem.Allocator,
    level: *const context.ContextData,
    key_data: *const context.ContextData,
    degree: usize,
    decomp: usize,
    target: []const u64,
    key_vector: []const keys.PublicKey,
    result: *ciphertext.Ciphertext,
) errors.Error!void {
    const key_cms = key_data.params.coeff_modulus.len;
    const special = key_cms - 1;
    const t = level.params.plain_modulus.value;

    // Target digits in coefficient form.
    const t_target = try allocator.alloc(u64, decomp * degree);
    defer allocator.free(t_target);
    for (0..decomp) |j| {
        const block = t_target[j * degree ..][0..degree];
        @memcpy(block, target[j * degree ..][0..degree]);
        ntt.inverse(&level.ntt_tables[j], block);
    }

    // Dot products: prods[k][i] is component k modulo data limb i, and
    // t_last[k] is the special-prime product in NTT form.
    const prods = try allocator.alloc(u64, 2 * decomp * degree);
    defer allocator.free(prods);
    @memset(prods, 0);
    const t_last = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(t_last);
    @memset(t_last, 0);
    const digit = try allocator.alloc(u64, degree);
    defer allocator.free(digit);

    const prods0 = prods[0 .. decomp * degree];
    const prods1 = prods[decomp * degree .. 2 * decomp * degree];

    for (0..decomp + 1) |i| {
        const key_rns = if (i == decomp) special else i;
        const q = key_data.params.coeff_modulus[key_rns].value;
        const table = &key_data.ntt_tables[key_rns];
        const acc0 = if (i < decomp) prods0[i * degree ..][0..degree] else t_last[0..degree];
        const acc1 = if (i < decomp) prods1[i * degree ..][0..degree] else t_last[degree..];

        for (0..decomp) |j| {
            // Digit j is already an NTT modulo the same modulus when j == i.
            const src: []const u64 = if (i < decomp and j == i)
                target[j * degree ..][0..degree]
            else blk: {
                for (0..degree) |c| digit[c] = t_target[j * degree + c] % q;
                ntt.forward(table, digit);
                break :blk digit[0..degree];
            };
            const pk0 = key_vector[j].ct.polyConst(0)[key_rns * degree ..][0..degree];
            const pk1 = key_vector[j].ct.polyConst(1)[key_rns * degree ..][0..degree];
            for (0..degree) |c| {
                acc0[c] = mod_arith.addMod(
                    acc0[c],
                    mod_arith.multiplyMod(src[c], pk0[c], q),
                    q,
                );
                acc1[c] = mod_arith.addMod(
                    acc1[c],
                    mod_arith.multiplyMod(src[c], pk1[c], q),
                    q,
                );
            }
        }
    }

    // t_last is in coefficient form modulo the special prime.
    ntt.inverse(&key_data.ntt_tables[special], t_last[0..degree]);
    ntt.inverse(&key_data.ntt_tables[special], t_last[degree..]);

    // corr = -t_last * qk^{-1} mod t, so that t divides t_last + corr * qk.
    const inv_qk_mod_t = key_data.rns_tool.inv_q_last_mod_t;
    const corr = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(corr);
    for (0..2 * degree) |c| {
        const value = mod_arith.negateMod(t_last[c] % t, t);
        corr[c] = mod_arith.multiplyMod(value, inv_qk_mod_t, t);
    }

    const qk = key_data.params.coeff_modulus[special].value;
    const delta = try allocator.alloc(u64, degree);
    defer allocator.free(delta);
    for (0..decomp) |i| {
        const qi = level.params.coeff_modulus[i].value;
        const inv_qk = key_data.rns_tool.inv_q_last_mod_q[i].operand;
        const qk_mod_qi = qk % qi;
        for (0..2) |k| {
            const corr_block = corr[k * degree ..][0..degree];
            const last_block = t_last[k * degree ..][0..degree];
            for (0..degree) |c| {
                delta[c] = @intCast(
                    (@as(u128, corr_block[c]) * qk_mod_qi + last_block[c]) % qi,
                );
            }
            ntt.forward(&key_data.ntt_tables[i], delta);
            const prod_block = if (k == 0)
                prods0[i * degree ..][0..degree]
            else
                prods1[i * degree ..][0..degree];
            const out = result.poly(k)[i * degree ..][0..degree];
            for (0..degree) |c| {
                const value = (prod_block[c] + 4 * qi - delta[c]) % qi;
                out[c] = mod_arith.multiplyMod(@intCast(value), inv_qk, qi);
            }
        }
    }
}

/// Key-switches one target polynomial into two output components using the
/// `key_index`-th key vector. BFV targets are coefficient-form digits; BGV
/// and CKKS targets are NTT-form digits. Any data level works: the key level
/// holds every modulus and each data level keeps a prefix of them. The result
/// always has size two, `cf=1`, `scale=1`, and the scheme's natural form.
pub fn keySwitchPoly(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    parms_id: context.ParmsId,
    target: []const u64,
    key_set: *const keys.KSwitchKeys,
    key_index: usize,
) errors.Error!ciphertext.Ciphertext {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(parms_id) orelse return error.InvalidArgument;
    const scheme = level.params.scheme;
    if (scheme != .bfv and scheme != .bgv and scheme != .ckks) return error.InvalidArgument;
    if (!std.mem.eql(u64, &key_set.parms_id, &ctx.keyParmsId())) return error.InvalidArgument;
    if (key_index >= key_set.keys.len) return error.InvalidArgument;

    const key_data = ctx.keyContextData();
    const degree = level.params.poly_modulus_degree;
    const decomp = level.params.coeff_modulus.len;
    const key_cms = key_data.params.coeff_modulus.len;
    // The ciphertext level holds a prefix of the key level's moduli; the
    // remaining special prime is reserved for the mod-down. Deeper data
    // levels simply use fewer digits.
    if (degree == 0 or degree != key_data.params.poly_modulus_degree or
        decomp == 0 or decomp >= key_cms)
    {
        return error.InvalidArgument;
    }
    const expected_target_len = std.math.mul(usize, degree, decomp) catch
        return error.InvalidArgument;
    if (target.len != expected_target_len) return error.InvalidArgument;

    const key_vector = key_set.keys[key_index];
    if (key_vector.len < decomp) return error.InvalidArgument;
    for (key_vector[0..decomp]) |*pk| {
        _ = try validatePublicKey(ctx, pk);
    }

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, parms_id, 2);
    result.scale = 1.0;
    result.correction_factor = 1;
    if (scheme == .bfv) {
        result.is_ntt_form = false;
        try keySwitchPolyBfv(
            allocator,
            level,
            key_data,
            degree,
            decomp,
            target,
            key_vector,
            &result,
        );
    } else if (scheme == .bgv) {
        result.is_ntt_form = true;
        try keySwitchPolyBgv(
            allocator,
            level,
            key_data,
            degree,
            decomp,
            target,
            key_vector,
            &result,
        );
    } else {
        result.is_ntt_form = true;
        try keySwitchPolyCkks(
            allocator,
            level,
            key_data,
            degree,
            decomp,
            target,
            key_vector,
            &result,
        );
    }
    return result;
}

/// Switches the last component of `ct` into components 0 and 1 using the
/// `key_index`-th key vector, then drops that component. BFV coefficient-form
/// ciphertexts keep their P1 bytes; BGV and CKKS NTT-form ciphertexts use
/// their scheme's mod-down formula.
pub fn keySwitch(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    ct: *const ciphertext.Ciphertext,
    key_set: *const keys.KSwitchKeys,
    key_index: usize,
) errors.Error!ciphertext.Ciphertext {
    if (!ctx.parametersSet()) return error.InvalidArgument;
    const level = ctx.getContextData(ct.parms_id) orelse return error.InvalidArgument;
    const scheme = level.params.scheme;
    if (scheme != .bfv and scheme != .bgv and scheme != .ckks) return error.InvalidArgument;
    if (ct.size < 3) return error.InvalidArgument;
    if (scheme == .bfv) {
        if (ct.is_ntt_form) return error.InvalidArgument;
    } else if (!ct.is_ntt_form) {
        return error.InvalidArgument;
    }

    var switched = try keySwitchPoly(
        allocator,
        ctx,
        ct.parms_id,
        ct.polyConst(ct.size - 1),
        key_set,
        key_index,
    );
    defer switched.deinit();

    var result = try ciphertext.Ciphertext.init(allocator);
    errdefer result.deinit();
    try result.resize(ctx, ct.parms_id, ct.size - 1);
    result.is_ntt_form = ct.is_ntt_form;
    result.scale = ct.scale;
    result.correction_factor = ct.correction_factor;
    for (0..result.size) |k| {
        @memcpy(result.poly(k), ct.polyConst(k));
    }

    const degree = level.params.poly_modulus_degree;
    const cms = level.params.coeff_modulus.len;
    for (0..2) |k| {
        const addend = switched.polyConst(k);
        const dst = result.poly(k);
        for (0..cms) |i| {
            const q = level.params.coeff_modulus[i].value;
            for (0..degree) |c| {
                const index = i * degree + c;
                dst[index] = mod_arith.addMod(dst[index], addend[index], q);
            }
        }
    }
    return result;
}

fn testContext(allocator: std.mem.Allocator) !context.SealContext {
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

fn bgvTestContext(allocator: std.mem.Allocator) !context.SealContext {
    var parms = try @import("../params.zig").EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try @import("../modulus.zig").CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

fn makeSecretKey(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    seed: random.Seed,
) !keys.SecretKey {
    var key = try keys.SecretKey.init(allocator);
    errdefer key.deinit();
    const key_data = ctx.keyContextData();
    const degree = key_data.params.poly_modulus_degree;
    const cms = key_data.params.coeff_modulus.len;
    key.parms_id = key_data.parms_id;
    key.coeff_modulus_size = cms;
    var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
    const moduli = levelModuli(key_data, &moduli_buf);
    var prng = random.Blake2xbPrng.init(seed);
    const sampled = try samplePolyTernary(allocator, &prng, moduli, degree);
    key.data = sampled;
    for (0..cms) |i| ntt.forward(&key_data.ntt_tables[i], key.data[i * degree ..][0..degree]);
    return key;
}

test "ternary sampling is per-modulus {0,1,q-1}" {
    var rng = random.Blake2xbPrng.init(.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const moduli = [_]u64{ 12289, 40961 };
    const poly = try samplePolyTernary(std.testing.allocator, &rng, &moduli, 64);
    defer std.testing.allocator.free(poly);
    for (moduli, 0..) |q, j| {
        for (poly[j * 64 ..][0..64]) |c| {
            try std.testing.expect(c == 0 or c == 1 or c == q - 1);
        }
    }
}

test "uniform sampling is per-modulus reduced" {
    var rng = random.Blake2xbPrng.init(.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const moduli = [_]u64{ 12289, 40961 };
    const poly = try samplePolyUniform(std.testing.allocator, &rng, &moduli, 64);
    defer std.testing.allocator.free(poly);
    for (moduli, 0..) |q, j| {
        for (poly[j * 64 ..][0..64]) |c| try std.testing.expect(c < q);
    }
}

test "CBD sampling is small and per-modulus signed" {
    var rng = random.Blake2xbPrng.init(.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const moduli = [_]u64{ 12289, 40961 };
    const poly = try samplePolyCbd(std.testing.allocator, &rng, &moduli, 64);
    defer std.testing.allocator.free(poly);
    for (moduli, 0..) |q, j| {
        for (poly[j * 64 ..][0..64]) |c| {
            try std.testing.expect(c <= 21 or c >= q - 21);
        }
    }
}

test "symmetric and asymmetric zero encryption decrypt to zero" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();
    const seed: random.Seed = .{ 1, 2, 3, 4, 5, 6, 7, 8 };

    var sk = try makeSecretKey(allocator, &ctx, seed);
    defer sk.deinit();

    var sym = try encryptZeroSymmetric(allocator, &ctx, ctx.firstParmsId(), false, &sk, .{ 9, 9, 9, 9, 9, 9, 9, 9 });
    defer sym.deinit();
    var sym_plain = try decryptBfv(allocator, &ctx, &sym, &sk);
    defer sym_plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), sym_plain.coeff_count);
    try std.testing.expectEqual(@as(u64, 0), sym_plain.data[0]);

    const pk_ct = try encryptZeroSymmetric(allocator, &ctx, ctx.keyParmsId(), true, &sk, .{ 2, 3, 4, 5, 6, 7, 8, 9 });
    var pk = keys.PublicKey{ .allocator = allocator, .ct = pk_ct };
    defer pk.deinit();
    var asym = try encryptZeroAsymmetric(allocator, &ctx, ctx.firstParmsId(), false, &pk, .{ 3, 4, 5, 6, 7, 8, 9, 10 });
    defer asym.deinit();
    var asym_plain = try decryptBfv(allocator, &ctx, &asym, &sk);
    defer asym_plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), asym_plain.coeff_count);
    try std.testing.expectEqual(@as(u64, 0), asym_plain.data[0]);
}

test "BGV zero encryption requires NTT form and decrypts to zero" {
    const allocator = std.testing.allocator;
    var ctx = try bgvTestContext(allocator);
    defer ctx.deinit();
    const seed: random.Seed = .{ 1, 2, 3, 4, 5, 6, 7, 8 };

    var sk = try makeSecretKey(allocator, &ctx, seed);
    defer sk.deinit();

    try std.testing.expectError(
        error.InvalidArgument,
        encryptZeroSymmetric(allocator, &ctx, ctx.firstParmsId(), false, &sk, seed),
    );

    var sym = try encryptZeroSymmetric(allocator, &ctx, ctx.firstParmsId(), true, &sk, .{ 9, 9, 9, 9, 9, 9, 9, 9 });
    defer sym.deinit();
    try std.testing.expect(sym.is_ntt_form);
    try std.testing.expectEqualSlices(u64, &ctx.firstParmsId(), &sym.parms_id);

    var sym_plain = try decryptBgv(allocator, &ctx, &sym, &sk);
    defer sym_plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), sym_plain.coeff_count);
    try std.testing.expectEqual(@as(u64, 0), sym_plain.data[0]);

    const pk_ct = try encryptZeroSymmetric(
        allocator,
        &ctx,
        ctx.keyParmsId(),
        true,
        &sk,
        .{ 2, 3, 4, 5, 6, 7, 8, 9 },
    );
    var pk = keys.PublicKey{ .allocator = allocator, .ct = pk_ct };
    defer pk.deinit();

    try std.testing.expectError(
        error.InvalidArgument,
        encryptZeroAsymmetric(allocator, &ctx, ctx.firstParmsId(), false, &pk, seed),
    );

    var asym = try encryptZeroAsymmetric(
        allocator,
        &ctx,
        ctx.firstParmsId(),
        true,
        &pk,
        .{ 3, 4, 5, 6, 7, 8, 9, 10 },
    );
    defer asym.deinit();
    try std.testing.expect(asym.is_ntt_form);

    var asym_plain = try decryptBgv(allocator, &ctx, &asym, &sk);
    defer asym_plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), asym_plain.coeff_count);
    try std.testing.expectEqual(@as(u64, 0), asym_plain.data[0]);
}

test "key switch preserves an encoded plaintext" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();
    const seed: random.Seed = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var sk = try makeSecretKey(allocator, &ctx, seed);
    defer sk.deinit();

    const key_data = ctx.keyContextData();
    const level = ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const key_cms = key_data.params.coeff_modulus.len;
    const qk = key_data.params.coeff_modulus[key_cms - 1].value;
    const q0 = level.params.coeff_modulus[0].value;

    // Build a relinearization key manually: Enc(s^2) with a q_last factor on
    // every key modulus except the last one.
    var relin_ct = try ciphertext.Ciphertext.init(allocator);
    var relin_moved = false;
    errdefer if (!relin_moved) relin_ct.deinit();
    try relin_ct.resize(&ctx, ctx.keyParmsId(), 2);
    relin_ct.is_ntt_form = true;
    {
        var moduli_buf: [limits.max_coeff_mod_count]u64 = undefined;
        const moduli = levelModuli(key_data, &moduli_buf);
        var prng = random.Blake2xbPrng.init(.{ 21, 22, 23, 24, 25, 26, 27, 28 });
        const a = try samplePolyUniform(allocator, &prng, moduli, degree);
        defer allocator.free(a);
        const e = try samplePolyCbd(allocator, &prng, moduli, degree);
        defer allocator.free(e);
        for (0..key_cms) |i| {
            ntt.forward(&key_data.ntt_tables[i], a[i * degree ..][0..degree]);
            ntt.forward(&key_data.ntt_tables[i], e[i * degree ..][0..degree]);
        }
        for (0..key_cms) |i| {
            const q = key_data.params.coeff_modulus[i].value;
            const factor = if (i == key_cms - 1) 0 else qk % q;
            const c0 = relin_ct.poly(0)[i * degree ..][0..degree];
            const c1 = relin_ct.poly(1)[i * degree ..][0..degree];
            const sk_block = sk.data[i * degree ..][0..degree];
            for (0..degree) |c| {
                const s2 = mod_arith.multiplyMod(sk_block[c], sk_block[c], q);
                const as = mod_arith.multiplyMod(a[i * degree + c], sk_block[c], q);
                const scaled = mod_arith.multiplyMod(factor, s2, q);
                c0[c] = mod_arith.subMod(mod_arith.subMod(scaled, as, q), e[i * degree + c], q);
                c1[c] = a[i * degree + c];
            }
        }
    }

    var key_set = try keys.KSwitchKeys.init(allocator);
    defer key_set.deinit();
    allocator.free(key_set.keys);
    key_set.parms_id = ctx.keyParmsId();
    key_set.keys = try allocator.alloc([]keys.PublicKey, 1);
    key_set.keys[0] = try allocator.alloc(keys.PublicKey, 1);
    key_set.keys[0][0] = keys.PublicKey{ .allocator = allocator, .ct = relin_ct };
    relin_moved = true;

    var ct = try encryptZeroSymmetric(allocator, &ctx, ctx.firstParmsId(), false, &sk, .{ 31, 32, 33, 34, 35, 36, 37, 38 });
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 3);

    const message = try allocator.alloc(u64, degree);
    defer allocator.free(message);
    for (message, 0..) |*value, c| value.* = (c * 7 + 3) % 97;

    // Add an encoding of the message and a small c2 term whose s^2
    // contribution is cancelled in c0.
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
        const s = sk.data[c];
        term[c] = mod_arith.multiplyMod(
            term[c],
            mod_arith.multiplyMod(s, s, q0),
            q0,
        );
    }
    ntt.inverse(&level.ntt_tables[0], term);
    for (0..degree) |c| c0[c] = mod_arith.subMod(c0[c], term[c], q0);

    var before = try decryptBfv(allocator, &ctx, &ct, &sk);
    defer before.deinit();
    try std.testing.expectEqual(@as(usize, degree), before.coeff_count);
    try std.testing.expectEqualSlices(u64, message, before.data);

    var switched = try keySwitch(allocator, &ctx, &ct, &key_set, 0);
    defer switched.deinit();
    try std.testing.expectEqual(@as(usize, 2), switched.size);
    try std.testing.expect(!switched.is_ntt_form);

    var after = try decryptBfv(allocator, &ctx, &switched, &sk);
    defer after.deinit();
    try std.testing.expectEqual(@as(usize, degree), after.coeff_count);
    try std.testing.expectEqualSlices(u64, message, after.data);
}

test "BGV keySwitchPoly rejects invalid parameters" {
    const allocator = std.testing.allocator;
    var ctx = try bgvTestContext(allocator);
    defer ctx.deinit();
    const level = ctx.firstContextData();
    const degree = level.params.poly_modulus_degree;
    const decomp = level.params.coeff_modulus.len;
    try std.testing.expectEqual(@as(usize, 1), decomp);

    const target = try allocator.alloc(u64, degree * decomp);
    defer allocator.free(target);
    @memset(target, 0);

    // Well-formed dimensions with an invalid (empty) public key.
    var valid_shape = try keys.KSwitchKeys.init(allocator);
    defer valid_shape.deinit();
    valid_shape.parms_id = ctx.keyParmsId();
    allocator.free(valid_shape.keys);
    valid_shape.keys = try allocator.alloc([]keys.PublicKey, 1);
    valid_shape.keys[0] = try allocator.alloc(keys.PublicKey, 1);
    valid_shape.keys[0][0] = try keys.PublicKey.init(allocator);

    try std.testing.expectError(
        error.InvalidArgument,
        keySwitchPoly(allocator, &ctx, ctx.keyParmsId(), target, &valid_shape, 0),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        keySwitchPoly(allocator, &ctx, ctx.firstParmsId(), target, &valid_shape, 1),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        keySwitchPoly(
            allocator,
            &ctx,
            ctx.firstParmsId(),
            target[0 .. target.len - 1],
            &valid_shape,
            0,
        ),
    );

    var wrong_level = try keys.KSwitchKeys.init(allocator);
    defer wrong_level.deinit();
    wrong_level.parms_id = ctx.firstParmsId();
    try std.testing.expectError(
        error.InvalidArgument,
        keySwitchPoly(allocator, &ctx, ctx.firstParmsId(), target, &wrong_level, 0),
    );

    var short_group = try keys.KSwitchKeys.init(allocator);
    defer short_group.deinit();
    short_group.parms_id = ctx.keyParmsId();
    allocator.free(short_group.keys);
    short_group.keys = try allocator.alloc([]keys.PublicKey, 1);
    short_group.keys[0] = try allocator.alloc(keys.PublicKey, 0);
    try std.testing.expectError(
        error.InvalidArgument,
        keySwitchPoly(allocator, &ctx, ctx.firstParmsId(), target, &short_group, 0),
    );

    // Public-key validation rejects the empty key with otherwise valid sizes.
    try std.testing.expectError(
        error.InvalidArgument,
        keySwitchPoly(allocator, &ctx, ctx.firstParmsId(), target, &valid_shape, 0),
    );
}

test "BFV keySwitch removes only the last component" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var keygen = try @import("../key_generator.zig").KeyGenerator.init(
        allocator,
        &ctx,
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
    );
    defer keygen.deinit();
    var plain = try @import("../plaintext.zig").Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(3);
    plain.data[0] = 3;
    plain.data[1] = 5;
    plain.data[2] = 7;

    var enc = @import("../encryptor.zig").Encryptor.init(allocator, &ctx, .{ 2, 4, 6, 8, 10, 12, 14, 16 });
    defer enc.deinit();
    enc.setSecretKey(keygen.secretKey());
    var ct = try enc.encryptSymmetric(&plain);
    defer ct.deinit();

    var relin = try keygen.createRelinKeys();
    defer relin.deinit();

    // Growing to four components with the extra components zero must come
    // back as a three-component ciphertext, not always size two.
    var wide = try ct.clone(allocator);
    defer wide.deinit();
    try wide.resize(&ctx, ctx.firstParmsId(), 4);
    wide.is_ntt_form = false;
    wide.scale = ct.scale;
    wide.correction_factor = ct.correction_factor;

    var switched = try keySwitch(allocator, &ctx, &wide, &relin.inner, 0);
    defer switched.deinit();
    try std.testing.expectEqual(@as(usize, 3), switched.size);
    try std.testing.expect(!switched.is_ntt_form);
    try std.testing.expectEqual(ct.scale, switched.scale);
    try std.testing.expectEqual(ct.correction_factor, switched.correction_factor);

    var dec = @import("../decryptor.zig").Decryptor.init(allocator, &ctx, keygen.secretKey());
    var decrypted = try dec.decrypt(&switched);
    defer decrypted.deinit();
    try std.testing.expectEqualSlices(u64, &.{ 3, 5, 7 }, decrypted.data);
}
