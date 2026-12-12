//! `SealContext` and `ContextData` for the BFV/BGV/CKKS P3 scope.
//!
//! All schemes share the same RNS chain bookkeeping: level 0 is the full
//! coefficient modulus (the key level), the first data level drops the last
//! prime, and each further level drops another prime. `first_parms_id`
//! therefore differs from `key_parms_id` whenever more than one coefficient
//! modulus is present.
//!
//! BFV scaling data is computed exactly as SEAL `ContextData`:
//! `coeff_div_plain_modulus[i] = (prod(q) / t) mod q_i`,
//! `coeff_modulus_mod_plain_modulus = prod(q) mod t`, and
//! `upper_half_increment[i] = (prod(q) mod t) mod q_i`.
//! The per-prime quotient `q_i / t` is *not* what BFV uses.
//!
//! CKKS has no plain modulus: `using_batching` is always true (the CKKS
//! encoder works over the slots), `using_fast_plain_lift` is always false,
//! `plain_upper_half_threshold` is `2^63`,
//! `plain_upper_half_increment[i] = (-2^64 mod q_i)` (computed as
//! `(2^63 mod q_i) * (q_i - 2) mod q_i`), and
//! `upper_half_threshold` holds the multi-precision `(prod(q) + 1) / 2`.
//!
//! `using_batching` is true exactly when an NTT table for the plain modulus
//! exists (BFV/BGV) or the scheme is CKKS. Each context data level also owns
//! a Galois tool for batching rotations.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const hash = @import("hash.zig");
const security = @import("security.zig");
const params = @import("params.zig");
const modulus = @import("modulus.zig");
const numth = @import("core/numth.zig");
const ntt = @import("core/ntt.zig");
const mod_arith = @import("core/mod_arith.zig");
const rns = @import("core/rns.zig");
const rnstool = @import("core/rnstool.zig");
const uint = @import("core/uint.zig");
const galois = @import("galois.zig");

pub const ParmsId = hash.ParmsId;
pub const parms_id_zero: ParmsId = .{ 0, 0, 0, 0 };
pub const SecLevel = security.SecLevel;

pub const ParamError = enum {
    invalid_scheme,
    invalid_coeff_modulus_size,
    invalid_coeff_modulus_bit_count,
    invalid_coeff_modulus_non_prime,
    invalid_coeff_modulus_no_ntt,
    invalid_poly_modulus_degree,
    invalid_poly_modulus_degree_non_power_of_two,
    invalid_parameters_insecure,
    invalid_parameters_too_large,
    failed_creating_rns_tool,
    invalid_plain_modulus_bit_count,
    invalid_plain_modulus_coprimality,
    invalid_plain_modulus_too_large,
};

pub const Qualifiers = struct {
    parameters_set: bool = false,
    using_fft: bool = false,
    using_ntt: bool = false,
    using_batching: bool = false,
    using_fast_plain_lift: bool = false,
    using_descending_modulus_chain: bool = false,
    sec_level: SecLevel = .none,
    @"error": ?ParamError = null,
};

pub const ContextData = struct {
    allocator: std.mem.Allocator,
    params: params.EncryptionParameters,
    parms_id: ParmsId,
    qualifiers: Qualifiers,
    chain_index: usize,
    ntt_tables: []ntt.NttTables,
    /// Present exactly when the plain modulus admits a 2N-th root of unity;
    /// this is what enables batching. Always null for CKKS (no plain modulus).
    plain_ntt_tables: ?ntt.NttTables,
    galois_tool: galois.GaloisTool,
    rns_tool: rnstool.RnsTool,

    /// `(prod(q) / t) mod q_i`, in coefficient-modulus order. Empty for CKKS.
    coeff_div_plain_modulus: []u64,
    /// `(prod(q) mod t) mod q_i`. Empty for CKKS.
    upper_half_increment: []u64,
    /// If `using_fast_plain_lift`, `q_i - t` per prime. Otherwise the
    /// little-endian limbs of `prod(q) - t`. For CKKS,
    /// `(2^64 mod q_i) * (q_i - 2) mod q_i` (SEAL's CKKS increment).
    plain_upper_half_increment: []u64,
    /// `(t + 1) / 2` for BFV/BGV; `2^63` for CKKS.
    plain_upper_half_threshold: u64,
    /// Multi-precision `(prod(q) + 1) / 2`. Empty for BFV/BGV (CKKS only).
    upper_half_threshold: []u64,
    /// The little-endian limbs of `prod(q)`.
    total_coeff_modulus: []u64,
    coeff_modulus_mod_plain_modulus: u64,
    total_coeff_modulus_bit_count: usize,

    pub fn deinit(self: *ContextData) void {
        const a = self.allocator;
        a.free(self.coeff_div_plain_modulus);
        a.free(self.upper_half_increment);
        a.free(self.plain_upper_half_increment);
        a.free(self.upper_half_threshold);
        a.free(self.total_coeff_modulus);
        if (self.plain_ntt_tables) |*table| table.deinit();
        self.galois_tool.deinit();
        self.rns_tool.deinit();
        for (self.ntt_tables) |*table| table.deinit();
        a.free(self.ntt_tables);
        self.params.deinit();
        self.* = undefined;
    }

    fn build(
        allocator: std.mem.Allocator,
        parms: *const params.EncryptionParameters,
        sec_level: SecLevel,
        chain_index: usize,
    ) errors.Error!ContextData {
        if (parms.scheme == .none) return error.InvalidParameters;
        const degree = parms.poly_modulus_degree;
        if (degree < limits.min_poly_modulus_degree or
            degree > limits.max_poly_modulus_degree or
            !std.math.isPowerOfTwo(degree))
        {
            return error.InvalidParameters;
        }
        const q_size = parms.coeff_modulus.len;
        if (q_size == 0 or q_size > limits.max_coeff_mod_count) return error.InvalidParameters;

        const q_values = try allocator.alloc(u64, q_size);
        defer allocator.free(q_values);
        for (parms.coeff_modulus, 0..) |m, i| {
            if (m.value <= 1 or m.value >> @intCast(limits.max_user_mod_bits) != 0) {
                return error.InvalidParameters;
            }
            if (!numth.isPrime(m.value)) return error.InvalidParameters;
            if ((m.value - 1) % @as(u64, @intCast(2 * degree)) != 0) return error.InvalidParameters;
            q_values[i] = m.value;
        }

        var base_q = try rns.RnsBase.init(allocator, q_values);
        defer base_q.deinit();
        const total_bits = base_q.bitCount();
        if (sec_level != .none and total_bits > security.maxBitCount(degree, sec_level)) {
            return error.InvalidParameters;
        }

        const tables = try allocator.alloc(ntt.NttTables, q_size);
        var tables_initialized: usize = 0;
        errdefer {
            for (tables[0..tables_initialized]) |*table| table.deinit();
            allocator.free(tables);
        }
        for (tables, 0..) |*table, i| {
            table.* = ntt.NttTables.init(allocator, q_values[i], degree) catch
                return error.InvalidParameters;
            tables_initialized += 1;
        }

        const limb_count = base_q.limb_count;
        const total_coeff_modulus = try allocator.dupe(u64, base_q.base_prod[0..limb_count]);
        errdefer allocator.free(total_coeff_modulus);

        var using_descending = true;
        for (0..q_size - 1) |i| {
            using_descending = using_descending and q_values[i] > q_values[i + 1];
        }

        const params_copy = try parms.clone(allocator);
        errdefer {
            var copy = params_copy;
            copy.deinit();
        }

        var galois_tool = try galois.GaloisTool.init(allocator, degree);
        errdefer galois_tool.deinit();

        if (parms.scheme == .ckks) {
            // CKKS has no plain modulus; everything t-dependent is skipped.
            const plain_increment = try allocator.alloc(u64, q_size);
            errdefer allocator.free(plain_increment);
            for (q_values, 0..) |q, i| {
                const reduced = mod_arith.barrettReduce64(@as(u64, 1) << 63, q);
                plain_increment[i] = mod_arith.multiplyMod(reduced, q - 2, q);
            }

            // upper_half_threshold = (prod(q) + 1) / 2; prod(q) is odd, so
            // this is (prod(q) >> 1) + 1.
            const upper_threshold = try allocator.alloc(u64, limb_count);
            errdefer allocator.free(upper_threshold);
            for (0..limb_count) |i| {
                const incoming: u1 = if (i + 1 < limb_count) @truncate(base_q.base_prod[i + 1]) else 0;
                upper_threshold[i] = (base_q.base_prod[i] >> 1) | (@as(u64, incoming) << 63);
            }
            upper_threshold[0] += 1;

            var tool = rnstool.RnsTool.initCkks(allocator, degree, q_values) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidParameters,
            };
            errdefer tool.deinit();

            return .{
                .allocator = allocator,
                .params = params_copy,
                .parms_id = params_copy.parmsId(),
                .qualifiers = .{
                    .parameters_set = true,
                    .using_fft = true,
                    .using_ntt = true,
                    .using_batching = true,
                    .using_fast_plain_lift = false,
                    .using_descending_modulus_chain = using_descending,
                    .sec_level = sec_level,
                },
                .chain_index = chain_index,
                .ntt_tables = tables,
                .plain_ntt_tables = null,
                .galois_tool = galois_tool,
                .rns_tool = tool,
                .coeff_div_plain_modulus = &.{},
                .upper_half_increment = &.{},
                .plain_upper_half_increment = plain_increment,
                .plain_upper_half_threshold = @as(u64, 1) << 63,
                .upper_half_threshold = upper_threshold,
                .total_coeff_modulus = total_coeff_modulus,
                .coeff_modulus_mod_plain_modulus = 0,
                .total_coeff_modulus_bit_count = total_bits,
            };
        }

        // BFV/BGV: the plain modulus drives batching, lifting and decryption.
        const plain = parms.plain_modulus.value;
        if (plain < 2 or plain >> @intCast(limits.max_user_mod_bits) != 0) {
            return error.InvalidParameters;
        }
        for (q_values) |q| {
            if (gcd(q, plain) != 1) return error.InvalidParameters;
        }
        if (!greaterThanU64(base_q.base_prod, plain)) return error.InvalidParameters;

        var tool = rnstool.RnsTool.init(allocator, degree, q_values, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidParameters,
        };
        errdefer tool.deinit();

        // Delta = prod(q) / t, decomposed modulo each q_i.
        const quotient = try allocator.alloc(u64, limb_count + 1);
        defer allocator.free(quotient);
        var remainder: [1]u64 = undefined;
        uint.divModLimbs(quotient, &remainder, tool.base_q.base_prod, &.{plain}) catch
            return error.InvalidParameters;

        const coeff_div = try allocator.alloc(u64, q_size);
        errdefer allocator.free(coeff_div);
        const upper_increment = try allocator.alloc(u64, q_size);
        errdefer allocator.free(upper_increment);
        for (q_values, 0..) |q, i| {
            coeff_div[i] = rns.moduloLimbs(quotient, q);
            upper_increment[i] = remainder[0] % q;
        }

        var using_fast_lift = true;
        for (q_values) |q| {
            if (q <= plain) using_fast_lift = false;
        }
        const plain_increment = try allocator.alloc(
            u64,
            if (using_fast_lift) q_size else limb_count,
        );
        errdefer allocator.free(plain_increment);
        if (using_fast_lift) {
            for (q_values, 0..) |q, i| plain_increment[i] = q - plain;
        } else {
            var borrow: u1 = 0;
            for (0..limb_count) |i| {
                const sub = if (i == 0) plain else 0;
                plain_increment[i] = uint.subBorrow(tool.base_q.base_prod[i], sub, &borrow);
            }
        }

        // Batching needs an NTT table for the plain modulus. Allocation
        // failure propagates, but a plain modulus with no suitable root (not
        // prime, even, or not 1 mod 2N) only disables batching.
        var plain_ntt_tables: ?ntt.NttTables = null;
        plain_ntt_tables = ntt.NttTables.init(allocator, plain, degree) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        errdefer if (plain_ntt_tables) |*table| table.deinit();

        return .{
            .allocator = allocator,
            .params = params_copy,
            .parms_id = params_copy.parmsId(),
            .qualifiers = .{
                .parameters_set = true,
                .using_fft = true,
                .using_ntt = true,
                .using_batching = plain_ntt_tables != null,
                .using_fast_plain_lift = using_fast_lift,
                .using_descending_modulus_chain = using_descending,
                .sec_level = sec_level,
            },
            .chain_index = chain_index,
            .ntt_tables = tables,
            .plain_ntt_tables = plain_ntt_tables,
            .galois_tool = galois_tool,
            .rns_tool = tool,
            .coeff_div_plain_modulus = coeff_div,
            .upper_half_increment = upper_increment,
            .plain_upper_half_increment = plain_increment,
            .plain_upper_half_threshold = (plain + 1) >> 1,
            .upper_half_threshold = &.{},
            .total_coeff_modulus = total_coeff_modulus,
            .coeff_modulus_mod_plain_modulus = remainder[0],
            .total_coeff_modulus_bit_count = total_bits,
        };
    }
};

pub const SealContext = struct {
    allocator: std.mem.Allocator,
    /// Index 0 is the key level; index 1 is the first data level when it
    /// exists.
    levels: []ContextData,
    key_index: usize,
    first_index: usize,
    last_index: usize,
    sec_level: SecLevel,

    pub fn init(
        allocator: std.mem.Allocator,
        parms: *const params.EncryptionParameters,
        expand_chain: bool,
        sec_level: SecLevel,
    ) errors.Error!SealContext {
        var current = try parms.clone(allocator);
        defer current.deinit();

        var list = std.ArrayList(ContextData).empty;
        errdefer {
            for (list.items) |*entry| entry.deinit();
            list.deinit(allocator);
        }

        const map = struct {
            fn build(alloc: std.mem.Allocator, p: *const params.EncryptionParameters, level: SecLevel, index: usize) errors.Error!ContextData {
                return ContextData.build(alloc, p, level, index) catch |err| switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.InvalidParameters,
                };
            }
        };

        try list.append(allocator, try map.build(allocator, &current, sec_level, 0));
        var first_index: usize = 0;
        var last_index: usize = 0;

        if (current.coeff_modulus.len > 1) {
            try dropLast(allocator, &current);
            const first_level: ?ContextData = map.build(allocator, &current, sec_level, 0) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            };
            if (first_level) |level| {
                try list.append(allocator, level);
                first_index = 1;
                last_index = 1;
            }
        }

        if (expand_chain and first_index == 1) {
            while (current.coeff_modulus.len > 1) {
                try dropLast(allocator, &current);
                const next_level = map.build(allocator, &current, sec_level, 0) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => break,
                };
                try list.append(allocator, next_level);
                last_index = list.items.len - 1;
            }
        }

        // Chain indices count down from the key level to the last level.
        const count = list.items.len;
        for (list.items, 0..) |*entry, i| entry.chain_index = count - 1 - i;

        const levels = try list.toOwnedSlice(allocator);
        return .{
            .allocator = allocator,
            .levels = levels,
            .key_index = 0,
            .first_index = first_index,
            .last_index = last_index,
            .sec_level = sec_level,
        };
    }

    pub fn deinit(self: *SealContext) void {
        for (self.levels) |*level| level.deinit();
        self.allocator.free(self.levels);
        self.* = undefined;
    }

    pub fn parametersSet(self: *const SealContext) bool {
        return self.levels.len > 0 and self.levels[0].qualifiers.parameters_set;
    }

    pub fn keyContextData(self: *const SealContext) *const ContextData {
        return &self.levels[self.key_index];
    }

    pub fn firstContextData(self: *const SealContext) *const ContextData {
        return &self.levels[self.first_index];
    }

    pub fn lastContextData(self: *const SealContext) *const ContextData {
        return &self.levels[self.last_index];
    }

    pub fn keyParmsId(self: *const SealContext) ParmsId {
        return self.keyContextData().parms_id;
    }

    pub fn firstParmsId(self: *const SealContext) ParmsId {
        return self.firstContextData().parms_id;
    }

    pub fn lastParmsId(self: *const SealContext) ParmsId {
        return self.lastContextData().parms_id;
    }

    pub fn getContextData(self: *const SealContext, id: ParmsId) ?*const ContextData {
        for (self.levels) |*level| {
            if (std.mem.eql(u64, &level.parms_id, &id)) return level;
        }
        return null;
    }

    pub fn nextContextData(self: *const SealContext, id: ParmsId) ?*const ContextData {
        for (self.levels, 0..) |*level, i| {
            if (std.mem.eql(u64, &level.parms_id, &id)) {
                if (i + 1 >= self.levels.len) return null;
                return &self.levels[i + 1];
            }
        }
        return null;
    }

    pub fn prevContextData(self: *const SealContext, id: ParmsId) ?*const ContextData {
        for (self.levels, 0..) |*level, i| {
            if (std.mem.eql(u64, &level.parms_id, &id)) {
                if (i == 0) return null;
                return &self.levels[i - 1];
            }
        }
        return null;
    }
};

fn dropLast(allocator: std.mem.Allocator, parms: *params.EncryptionParameters) errors.Error!void {
    const shorter = try allocator.dupe(modulus.Modulus, parms.coeff_modulus[0 .. parms.coeff_modulus.len - 1]);
    allocator.free(parms.coeff_modulus);
    parms.coeff_modulus = shorter;
}

fn gcd(a_in: u64, b_in: u64) u64 {
    var a = a_in;
    var b = b_in;
    while (b != 0) {
        const t = a % b;
        a = b;
        b = t;
    }
    return a;
}

fn greaterThanU64(limbs: []const u64, value: u64) bool {
    var i = limbs.len;
    while (i > 1) {
        i -= 1;
        if (limbs[i] != 0) return true;
    }
    return limbs[0] > value;
}

test "context builds chain for two moduli" {
    const allocator = std.testing.allocator;
    var parms = try params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const m0 = try modulus.Modulus.init(0x7ffe0001);
    const m1 = try modulus.Modulus.init(12289);
    try parms.setCoeffModulus(&.{ m0, m1 });
    try parms.setPlainModulus(65537);

    var ctx = try SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    const first = ctx.firstParmsId();
    const key = ctx.keyParmsId();
    const last = ctx.lastParmsId();
    try std.testing.expect(!std.mem.eql(u64, &first, &key));
    try std.testing.expect(std.mem.eql(u64, &last, &first));
    try std.testing.expect(ctx.getContextData(key) != null);
    try std.testing.expectEqual(@as(usize, 1), ctx.firstContextData().params.coeff_modulus.len);
    try std.testing.expectEqual(@as(usize, 2), ctx.keyContextData().params.coeff_modulus.len);

    const key_data = ctx.keyContextData();
    try std.testing.expect(key_data.qualifiers.using_ntt);
    try std.testing.expect(key_data.qualifiers.using_batching);
    // q1 = 12289 < t, so SEAL cannot use the fast plain lift and stores
    // prod(q) - t as limbs instead of per-prime q_i - t.
    try std.testing.expect(!key_data.qualifiers.using_fast_plain_lift);
    try std.testing.expect(key_data.qualifiers.using_descending_modulus_chain);

    const q0 = m0.value;
    const q1 = m1.value;
    const t: u128 = 65537;
    const delta: u128 = (@as(u128, q0) * q1) / t;
    try std.testing.expectEqual(@as(u64, @intCast(delta % q0)), key_data.coeff_div_plain_modulus[0]);
    try std.testing.expectEqual(@as(u64, @intCast(delta % q1)), key_data.coeff_div_plain_modulus[1]);
    try std.testing.expectEqual(@as(u64, @intCast((@as(u128, q0) * q1) % t)), key_data.coeff_modulus_mod_plain_modulus);
    try std.testing.expectEqual(@as(u64, (65537 + 1) / 2), key_data.plain_upper_half_threshold);
    try std.testing.expectEqual(
        @as(u64, @intCast(@as(u128, q0) * q1 - 65537)),
        key_data.plain_upper_half_increment[0],
    );
}

test "BGV context builds plain NTT tables and batching" {
    const allocator = std.testing.allocator;
    var parms = try params.EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try modulus.CoeffModulus.create(allocator, 4096, &.{ 36, 36, 36 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);

    var ctx = try SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    const key_data = ctx.keyContextData();
    try std.testing.expect(key_data.qualifiers.using_batching);
    try std.testing.expect(key_data.qualifiers.using_fft);
    try std.testing.expect(key_data.qualifiers.using_ntt);
    try std.testing.expect(key_data.qualifiers.using_fast_plain_lift);
    try std.testing.expectEqual(@as(usize, 108), key_data.total_coeff_modulus_bit_count);

    const tables = key_data.plain_ntt_tables orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 4096), tables.degree);
    try std.testing.expectEqual(@as(u64, 65537), tables.modulus);
    // The NTT root must be a primitive 2N = 8192-th root of unity mod t.
    try std.testing.expectEqual(@as(u64, 1), uint.powMod(tables.root, 8192, 65537));
    try std.testing.expect(uint.powMod(tables.root, 4096, 65537) != 1);

    try std.testing.expectEqual(@as(usize, 4096), key_data.galois_tool.coeff_count);
}

test "BGV context disables batching without a plain NTT root" {
    const allocator = std.testing.allocator;
    var parms = try params.EncryptionParameters.init(allocator, .bgv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try modulus.CoeffModulus.create(allocator, 4096, &.{ 36, 36, 36 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    // 2N = 8192 does not divide t - 1 = 12288, so no primitive root exists.
    try parms.setPlainModulus(12289);

    var ctx = try SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    const key_data = ctx.keyContextData();
    try std.testing.expect(!key_data.qualifiers.using_batching);
    try std.testing.expect(key_data.plain_ntt_tables == null);
    try std.testing.expectEqual(@as(usize, 4096), key_data.galois_tool.coeff_count);
}

test "BFV context still enables batching" {
    const allocator = std.testing.allocator;
    var parms = try params.EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try modulus.CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);

    var ctx = try SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    const key_data = ctx.keyContextData();
    try std.testing.expect(key_data.qualifiers.using_batching);
    try std.testing.expect(key_data.plain_ntt_tables != null);
    try std.testing.expectEqual(@as(usize, 2048), key_data.galois_tool.coeff_count);
}

test "context rejects the none scheme" {
    const allocator = std.testing.allocator;

    {
        var parms = try params.EncryptionParameters.init(allocator, .none);
        defer parms.deinit();
        try std.testing.expectError(
            error.InvalidParameters,
            SealContext.init(allocator, &parms, true, .tc128),
        );
    }
}

test "CKKS context builds qualifiers and CKKS-specific data" {
    const allocator = std.testing.allocator;
    var parms = try params.EncryptionParameters.init(allocator, .ckks);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try modulus.CoeffModulus.create(allocator, 4096, &.{ 40, 30, 30 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);

    var ctx = try SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    try std.testing.expectEqual(@as(usize, 3), ctx.levels.len);
    const key_data = ctx.keyContextData();
    try std.testing.expect(key_data.qualifiers.using_fft);
    try std.testing.expect(key_data.qualifiers.using_ntt);
    try std.testing.expect(key_data.qualifiers.using_batching);
    try std.testing.expect(!key_data.qualifiers.using_fast_plain_lift);
    try std.testing.expect(key_data.plain_ntt_tables == null);
    try std.testing.expectEqual(@as(u64, 0), key_data.params.plain_modulus.value);
    try std.testing.expectEqual(@as(u64, 1 << 63), key_data.plain_upper_half_threshold);
    try std.testing.expectEqual(@as(usize, 0), key_data.coeff_div_plain_modulus.len);
    try std.testing.expectEqual(@as(usize, 3), key_data.plain_upper_half_increment.len);
    for (key_data.plain_upper_half_increment, 0..) |increment, i| {
        const q = key_data.params.coeff_modulus[i].value;
        const reduced = mod_arith.barrettReduce64(@as(u64, 1) << 63, q);
        try std.testing.expectEqual(mod_arith.multiplyMod(reduced, q - 2, q), increment);
    }

    // upper_half_threshold = (prod(q) + 1) / 2, one limb per product limb.
    const limbs = key_data.total_coeff_modulus.len;
    try std.testing.expectEqual(@as(usize, limbs), key_data.upper_half_threshold.len);
    var threshold: u128 = 0;
    var q_prod: u128 = 0;
    for (0..limbs) |i| {
        threshold |= @as(u128, key_data.upper_half_threshold[i]) << @intCast(64 * i);
        q_prod |= @as(u128, key_data.total_coeff_modulus[i]) << @intCast(64 * i);
    }
    try std.testing.expectEqual(q_prod / 2 + 1, threshold);

    // The first data level drops the special (last) prime.
    try std.testing.expectEqual(@as(usize, 2), ctx.firstContextData().params.coeff_modulus.len);
}

test "CKKS parameters reject a nonzero plain modulus" {
    const allocator = std.testing.allocator;
    var parms = try params.EncryptionParameters.init(allocator, .ckks);
    defer parms.deinit();
    try parms.setPolyModulusDegree(4096);
    const mods = try modulus.CoeffModulus.create(allocator, 4096, &.{ 40, 30, 30 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    // The parameter guard rejects a plain modulus for CKKS outright.
    try std.testing.expectError(error.InvalidArgument, parms.setPlainModulus(65537));
}

test "BGV using_fast_plain_lift requires every q_i > t" {
    const allocator = std.testing.allocator;

    {
        var parms = try params.EncryptionParameters.init(allocator, .bgv);
        defer parms.deinit();
        try parms.setPolyModulusDegree(4096);
        const mods = try modulus.CoeffModulus.create(allocator, 4096, &.{ 36, 36, 36 });
        defer allocator.free(mods);
        try parms.setCoeffModulus(mods);
        try parms.setPlainModulus(65537);

        var ctx = try SealContext.init(allocator, &parms, true, .tc128);
        defer ctx.deinit();
        try std.testing.expect(ctx.parametersSet());
        try std.testing.expect(ctx.keyContextData().qualifiers.using_fast_plain_lift);
    }

    {
        // Both q_i are below t = 65537, but Q itself exceeds t and every pair
        // is coprime, so the parameters stay valid without the fast lift.
        var parms = try params.EncryptionParameters.init(allocator, .bgv);
        defer parms.deinit();
        try parms.setPolyModulusDegree(2048);
        const q0 = try modulus.Modulus.init(12289);
        const q1 = try modulus.Modulus.init(40961);
        try parms.setCoeffModulus(&.{ q0, q1 });
        try parms.setPlainModulus(65537);

        var ctx = try SealContext.init(allocator, &parms, true, .tc128);
        defer ctx.deinit();
        try std.testing.expect(ctx.parametersSet());
        const key_data = ctx.keyContextData();
        try std.testing.expect(!key_data.qualifiers.using_fast_plain_lift);
        try std.testing.expect(key_data.qualifiers.using_batching);
        try std.testing.expect(key_data.plain_ntt_tables != null);
    }
}

test "context rejects invalid parameters" {
    const allocator = std.testing.allocator;

    {
        var parms = try params.EncryptionParameters.init(allocator, .bfv);
        defer parms.deinit();
        parms.poly_modulus_degree = 4097;
        const m = try modulus.Modulus.init(12289);
        try parms.setCoeffModulus(&.{m});
        try parms.setPlainModulus(65537);
        try std.testing.expectError(error.InvalidParameters, SealContext.init(allocator, &parms, true, .tc128));
    }

    {
        var parms = try params.EncryptionParameters.init(allocator, .bfv);
        defer parms.deinit();
        try parms.setPolyModulusDegree(2048);
        const m = try modulus.Modulus.init(65539); // not 1 mod 4096
        try parms.setCoeffModulus(&.{m});
        try parms.setPlainModulus(65537);
        try std.testing.expectError(error.InvalidParameters, SealContext.init(allocator, &parms, true, .tc128));
    }

    {
        var parms = try params.EncryptionParameters.init(allocator, .bfv);
        defer parms.deinit();
        try parms.setPolyModulusDegree(1024);
        const a = try modulus.Modulus.init(134111233);
        const b = try modulus.Modulus.init(134176769);
        try parms.setCoeffModulus(&.{ a, b });
        try parms.setPlainModulus(65537);
        try std.testing.expectError(error.InvalidParameters, SealContext.init(allocator, &parms, true, .tc128));
    }
}
