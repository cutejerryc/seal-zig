//! SEAL `RNSTool` subset needed by BFV: the BEHZ base extension used in
//! multiplication, the Shenoy-Kumaresan conversion back to q, decryption
//! scaling, and modulus switching.
//!
//! The formulas are ported from SEAL 4.7.3 `util/rns.cpp`. Functions are
//! coefficient-at-a-time and use small stack arrays; this favors clarity over
//! throughput and keeps every intermediate range observable.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const uint = @import("uint.zig");
const mod_arith = @import("mod_arith.zig");
const numth = @import("numth.zig");
const ntt = @import("ntt.zig");
const rns = @import("rns.zig");
const views = @import("views.zig");

const max_dim = limits.max_coeff_mod_count + 4;

pub const RnsTool = struct {
    allocator: std.mem.Allocator,
    poly_degree: usize,
    plain_modulus: u64,

    base_q: rns.RnsBase,
    base_B: rns.RnsBase,
    base_Bsk: rns.RnsBase,
    base_Bsk_m_tilde: rns.RnsBase,
    base_t_gamma: rns.RnsBase,
    base_q_m_sk: rns.RnsBase,
    base_Bsk_ntt_tables: []ntt.NttTables,

    conv_q_to_Bsk_m_tilde: rns.BaseConverter,
    conv_q_to_Bsk_mont: rns.BaseConverter,
    conv_q_to_Bsk: rns.BaseConverter,
    conv_B_to_q_m_sk: rns.BaseConverter,
    conv_q_to_Bsk_floor: rns.BaseConverter,
    conv_B_to_q_m_sk_unit: rns.BaseConverter,
    conv_q_to_t_gamma: rns.BaseConverter,

    m_tilde: u64,
    m_sk: u64,
    gamma: u64,

    inv_m_tilde_mod_Bsk: []mod_arith.Operand,
    neg_inv_prod_q_mod_m_tilde: mod_arith.Operand,
    prod_q_inv_m_tilde_mod_Bsk: []mod_arith.Operand,
    m_tilde_row_neg_inv_prod_q: []u64,
    inv_prod_q_mod_Bsk: []mod_arith.Operand,
    inv_prod_B_mod_m_sk: mod_arith.Operand,
    prod_B_mod_q: []mod_arith.Operand,
    intt_scalar_q: []u64,
    intt_scalar_Bsk: []u64,
    inv_gamma_mod_t: u64,
    inv_q_last_mod_q: []mod_arith.Operand,
    inv_q_last_mod_t: u64,
    q_last_mod_t: u64,
    /// The last coefficient modulus (the one dropped by modulus switching).
    q_last: u64,
    /// `(prod(q) / q_i) mod t`, used by the exact q -> t conversion.
    q_to_t_prod_mod_t: []u64,
    /// `prod(q) mod t`, used by the exact q -> t conversion.
    q_mod_t: u64,

    pub fn init(
        allocator: std.mem.Allocator,
        poly_degree: usize,
        coeff_modulus: []const u64,
        plain_modulus: u64,
    ) errors.Error!RnsTool {
        if (!std.math.isPowerOfTwo(poly_degree) or
            poly_degree < limits.min_poly_modulus_degree or
            poly_degree > limits.max_poly_modulus_degree)
        {
            return error.InvalidArgument;
        }
        if (coeff_modulus.len == 0 or coeff_modulus.len > limits.max_coeff_mod_count) {
            return error.InvalidArgument;
        }
        if (plain_modulus < 2 or plain_modulus >> @intCast(limits.max_user_mod_bits) != 0) {
            return error.InvalidArgument;
        }

        var base_q = try rns.RnsBase.init(allocator, coeff_modulus);
        errdefer base_q.deinit();

        const q_size = base_q.size();
        const total_coeff_bit_count = base_q.bitCount();
        const plain_bits = uint.bitLength(plain_modulus);
        var base_B_size = q_size;
        if (32 + plain_bits + total_coeff_bit_count >=
            limits.max_mod_bits * q_size + limits.max_mod_bits)
        {
            base_B_size += 1;
        }
        if (base_B_size + 2 > max_dim) return error.InvalidArgument;

        // SEAL samples from the top of the 61-bit range, descending.
        const primes = try numth.getPrimes(allocator, 2 * poly_degree, limits.max_mod_bits, base_B_size + 2);
        defer allocator.free(primes);
        const m_sk = primes[0];
        const gamma = primes[1];

        const log2_degree: usize = @as(usize, uint.bitLength(@intCast(poly_degree))) - 1;
        const required_bit_count = 5 + plain_bits + log2_degree + total_coeff_bit_count;

        var tight_prod: [max_dim]u64 = undefined;
        @memset(&tight_prod, 0);
        tight_prod[0] = m_sk;
        var tight_used: usize = 1;
        var tight_B_size: usize = 0;
        var sufficient = false;
        while (true) {
            tight_used = mulByU64InPlace(tight_prod[0..], tight_used, primes[2 + tight_B_size]);
            tight_B_size += 1;
            sufficient = bitCountOf(tight_prod[0..tight_used]) >= required_bit_count + 1;
            if (tight_B_size >= base_B_size or sufficient) break;
        }
        if (!sufficient) return error.InvalidArgument;
        base_B_size = tight_B_size;

        const b_moduli = try allocator.dupe(u64, primes[2 .. 2 + base_B_size]);
        defer allocator.free(b_moduli);
        var base_B = try rns.RnsBase.init(allocator, b_moduli);
        errdefer base_B.deinit();

        const bsk_moduli = try allocator.alloc(u64, base_B_size + 1);
        defer allocator.free(bsk_moduli);
        @memcpy(bsk_moduli[0..base_B_size], b_moduli);
        bsk_moduli[base_B_size] = m_sk;
        var base_Bsk = try rns.RnsBase.init(allocator, bsk_moduli);
        errdefer base_Bsk.deinit();

        const m_tilde: u64 = 1 << 32;
        const bsk_m_tilde_moduli = try allocator.alloc(u64, base_B_size + 2);
        defer allocator.free(bsk_m_tilde_moduli);
        @memcpy(bsk_m_tilde_moduli[0..base_B_size], b_moduli);
        bsk_m_tilde_moduli[base_B_size] = m_sk;
        bsk_m_tilde_moduli[base_B_size + 1] = m_tilde;
        var base_Bsk_m_tilde = try rns.RnsBase.init(allocator, bsk_m_tilde_moduli);
        errdefer base_Bsk_m_tilde.deinit();

        const q_m_sk_moduli = try allocator.alloc(u64, q_size + 1);
        defer allocator.free(q_m_sk_moduli);
        @memcpy(q_m_sk_moduli[0..q_size], coeff_modulus);
        q_m_sk_moduli[q_size] = m_sk;
        var base_q_m_sk = try rns.RnsBase.init(allocator, q_m_sk_moduli);
        errdefer base_q_m_sk.deinit();

        var base_t_gamma = try rns.RnsBase.init(allocator, &.{ plain_modulus, gamma });
        errdefer base_t_gamma.deinit();

        const bsk_size = base_Bsk.size();
        const bsk_tables = try allocator.alloc(ntt.NttTables, bsk_size);
        var tables_initialized: usize = 0;
        errdefer {
            for (bsk_tables[0..tables_initialized]) |*table| table.deinit();
            allocator.free(bsk_tables);
        }
        for (bsk_tables, 0..) |*table, i| {
            table.* = try ntt.NttTables.init(allocator, base_Bsk.at(i), poly_degree);
            tables_initialized += 1;
        }

        // ---- BEHZ extension precomputation ----
        const inv_m_tilde_mod_Bsk = try allocator.alloc(mod_arith.Operand, bsk_size);
        errdefer allocator.free(inv_m_tilde_mod_Bsk);
        for (0..bsk_size) |i| {
            const m = base_Bsk.at(i);
            const value = try invertValue(m_tilde % m, m);
            inv_m_tilde_mod_Bsk[i] = mod_arith.precomputeOperand(value, m);
        }

        const neg_inv_prod_q_mod_m_tilde = blk: {
            const prod_q = base_q.baseProdModulo(m_tilde);
            const inv = try invertValue(prod_q, m_tilde);
            break :blk mod_arith.precomputeOperand(mod_arith.negateMod(inv, m_tilde), m_tilde);
        };

        const prod_q_inv_m_tilde_mod_Bsk = try allocator.alloc(mod_arith.Operand, bsk_size);
        errdefer allocator.free(prod_q_inv_m_tilde_mod_Bsk);
        for (0..bsk_size) |i| {
            const m = base_Bsk.at(i);
            const value = mod_arith.multiplyMod(
                base_q.baseProdModulo(m),
                inv_m_tilde_mod_Bsk[i].operand,
                m,
            );
            prod_q_inv_m_tilde_mod_Bsk[i] = mod_arith.precomputeOperand(value, m);
        }

        const m_tilde_row_neg_inv_prod_q = try allocator.alloc(u64, q_size);
        errdefer allocator.free(m_tilde_row_neg_inv_prod_q);
        const m_tilde_mask = m_tilde - 1;
        for (0..q_size) |i| {
            m_tilde_row_neg_inv_prod_q[i] =
                (base_q.puncturedProd(i)[0] *% neg_inv_prod_q_mod_m_tilde.operand) & m_tilde_mask;
        }

        // ---- BEHZ floor precomputation ----
        const inv_prod_q_mod_Bsk = try allocator.alloc(mod_arith.Operand, bsk_size);
        errdefer allocator.free(inv_prod_q_mod_Bsk);
        for (0..bsk_size) |i| {
            const m = base_Bsk.at(i);
            const value = try invertValue(base_q.baseProdModulo(m), m);
            inv_prod_q_mod_Bsk[i] = mod_arith.precomputeOperand(value, m);
        }

        const inv_prod_B_mod_m_sk = blk: {
            const value = try invertValue(base_B.baseProdModulo(m_sk), m_sk);
            break :blk mod_arith.precomputeOperand(value, m_sk);
        };

        const prod_B_mod_q = try allocator.alloc(mod_arith.Operand, q_size);
        errdefer allocator.free(prod_B_mod_q);
        for (0..q_size) |i| {
            const q = base_q.at(i);
            prod_B_mod_q[i] = mod_arith.precomputeOperand(base_B.baseProdModulo(q), q);
        }

        const intt_scalar_q = try allocator.alloc(u64, 2 * q_size);
        errdefer allocator.free(intt_scalar_q);
        const q_punctured_mod_q = try allocator.alloc(u64, q_size);
        defer allocator.free(q_punctured_mod_q);
        for (0..q_size) |i| {
            const q = base_q.at(i);
            const inv_punctured = base_q.invPuncturedProdMod(i);
            q_punctured_mod_q[i] = try invertValue(inv_punctured, q);
            const scalar = mod_arith.multiplyMod(plain_modulus % q, inv_punctured, q);
            intt_scalar_q[i] = scalar;
            intt_scalar_q[q_size + i] = mod_arith.multiplyMod(scalar, twoPow64Mod(q), q);
        }

        const intt_scalar_Bsk = try allocator.alloc(u64, 2 * bsk_size);
        errdefer allocator.free(intt_scalar_Bsk);
        const floor_obase_scale = try allocator.alloc(u64, bsk_size);
        defer allocator.free(floor_obase_scale);
        const B_punctured_mod_B = try allocator.alloc(u64, base_B_size);
        defer allocator.free(B_punctured_mod_B);
        for (0..bsk_size) |j| {
            const bj = base_Bsk.at(j);
            var scale = inv_prod_q_mod_Bsk[j].operand;
            if (j < base_B_size) {
                const inv_punctured = base_B.invPuncturedProdMod(j);
                B_punctured_mod_B[j] = try invertValue(inv_punctured, bj);
                scale = mod_arith.multiplyMod(scale, inv_punctured, bj);
            }
            floor_obase_scale[j] = scale;
            const scalar = mod_arith.multiplyMod(plain_modulus % bj, scale, bj);
            intt_scalar_Bsk[j] = scalar;
            intt_scalar_Bsk[bsk_size + j] = mod_arith.multiplyMod(scalar, twoPow64Mod(bj), bj);
        }

        // ---- decryption precomputation ----
        const inv_gamma_mod_t = try invertValue(gamma % plain_modulus, plain_modulus);
        const ibase_scale_t_gamma = try allocator.alloc(u64, q_size);
        defer allocator.free(ibase_scale_t_gamma);
        for (0..q_size) |i| {
            ibase_scale_t_gamma[i] = mod_arith.multiplyMod(
                plain_modulus % base_q.at(i),
                gamma % base_q.at(i),
                base_q.at(i),
            );
        }
        const obase_scale_t_gamma = try allocator.alloc(u64, 2);
        defer allocator.free(obase_scale_t_gamma);
        for (0..2) |j| {
            const m = base_t_gamma.at(j);
            const inv = try invertValue(base_q.baseProdModulo(m), m);
            obase_scale_t_gamma[j] = mod_arith.negateMod(inv, m);
        }

        // ---- modulus switch precomputation ----
        const inv_q_last_mod_q = try allocator.alloc(mod_arith.Operand, q_size - 1);
        errdefer allocator.free(inv_q_last_mod_q);
        const q_last = base_q.at(q_size - 1);
        for (0..q_size - 1) |i| {
            const q = base_q.at(i);
            const value = try invertValue(q_last % q, q);
            inv_q_last_mod_q[i] = mod_arith.precomputeOperand(value, q);
        }
        const inv_q_last_mod_t = try invertValue(q_last % plain_modulus, plain_modulus);
        const q_last_mod_t = q_last % plain_modulus;

        // ---- exact q -> t conversion precomputation ----
        const q_to_t_prod_mod_t = try allocator.alloc(u64, q_size);
        errdefer allocator.free(q_to_t_prod_mod_t);
        for (0..q_size) |i| {
            q_to_t_prod_mod_t[i] = rns.moduloLimbs(base_q.puncturedProd(i), plain_modulus);
        }
        const q_mod_t = base_q.baseProdModulo(plain_modulus);

        // ---- converters ----
        const m_tilde_scale = try allocator.alloc(u64, q_size);
        defer allocator.free(m_tilde_scale);
        @memset(m_tilde_scale, m_tilde);
        const ones_bsk_m_tilde = try allocator.alloc(u64, bsk_size + 1);
        defer allocator.free(ones_bsk_m_tilde);
        @memset(ones_bsk_m_tilde, 1);
        const inv_m_tilde_values = try allocator.alloc(u64, bsk_size);
        defer allocator.free(inv_m_tilde_values);
        for (0..bsk_size) |i| inv_m_tilde_values[i] = inv_m_tilde_mod_Bsk[i].operand;

        var conv_q_to_Bsk_m_tilde = try rns.BaseConverter.initScaled(
            allocator,
            base_q,
            base_Bsk_m_tilde,
            m_tilde_scale,
            ones_bsk_m_tilde,
        );
        errdefer conv_q_to_Bsk_m_tilde.deinit();
        var conv_q_to_Bsk_mont = try rns.BaseConverter.initScaled(
            allocator,
            base_q,
            base_Bsk,
            m_tilde_scale,
            inv_m_tilde_values,
        );
        errdefer conv_q_to_Bsk_mont.deinit();
        var conv_q_to_Bsk = try rns.BaseConverter.init(allocator, base_q, base_Bsk);
        errdefer conv_q_to_Bsk.deinit();
        var conv_B_to_q_m_sk = try rns.BaseConverter.init(allocator, base_B, base_q_m_sk);
        errdefer conv_B_to_q_m_sk.deinit();

        var conv_q_to_Bsk_floor = try rns.BaseConverter.initScaled(
            allocator,
            base_q,
            base_Bsk,
            q_punctured_mod_q,
            floor_obase_scale,
        );
        errdefer conv_q_to_Bsk_floor.deinit();
        const ones_q_m_sk = try allocator.alloc(u64, q_size + 1);
        defer allocator.free(ones_q_m_sk);
        @memset(ones_q_m_sk, 1);
        var conv_B_to_q_m_sk_unit = try rns.BaseConverter.initScaled(
            allocator,
            base_B,
            base_q_m_sk,
            B_punctured_mod_B,
            ones_q_m_sk,
        );
        errdefer conv_B_to_q_m_sk_unit.deinit();

        var conv_q_to_t_gamma = try rns.BaseConverter.initScaled(
            allocator,
            base_q,
            base_t_gamma,
            ibase_scale_t_gamma,
            obase_scale_t_gamma,
        );
        errdefer conv_q_to_t_gamma.deinit();

        return .{
            .allocator = allocator,
            .poly_degree = poly_degree,
            .plain_modulus = plain_modulus,
            .base_q = base_q,
            .base_B = base_B,
            .base_Bsk = base_Bsk,
            .base_Bsk_m_tilde = base_Bsk_m_tilde,
            .base_t_gamma = base_t_gamma,
            .base_q_m_sk = base_q_m_sk,
            .base_Bsk_ntt_tables = bsk_tables,
            .conv_q_to_Bsk_m_tilde = conv_q_to_Bsk_m_tilde,
            .conv_q_to_Bsk_mont = conv_q_to_Bsk_mont,
            .conv_q_to_Bsk = conv_q_to_Bsk,
            .conv_B_to_q_m_sk = conv_B_to_q_m_sk,
            .conv_q_to_Bsk_floor = conv_q_to_Bsk_floor,
            .conv_B_to_q_m_sk_unit = conv_B_to_q_m_sk_unit,
            .conv_q_to_t_gamma = conv_q_to_t_gamma,
            .m_tilde = m_tilde,
            .m_sk = m_sk,
            .gamma = gamma,
            .inv_m_tilde_mod_Bsk = inv_m_tilde_mod_Bsk,
            .neg_inv_prod_q_mod_m_tilde = neg_inv_prod_q_mod_m_tilde,
            .prod_q_inv_m_tilde_mod_Bsk = prod_q_inv_m_tilde_mod_Bsk,
            .m_tilde_row_neg_inv_prod_q = m_tilde_row_neg_inv_prod_q,
            .inv_prod_q_mod_Bsk = inv_prod_q_mod_Bsk,
            .inv_prod_B_mod_m_sk = inv_prod_B_mod_m_sk,
            .prod_B_mod_q = prod_B_mod_q,
            .intt_scalar_q = intt_scalar_q,
            .intt_scalar_Bsk = intt_scalar_Bsk,
            .inv_gamma_mod_t = inv_gamma_mod_t,
            .inv_q_last_mod_q = inv_q_last_mod_q,
            .inv_q_last_mod_t = inv_q_last_mod_t,
            .q_last_mod_t = q_last_mod_t,
            .q_last = base_q.at(q_size - 1),
            .q_to_t_prod_mod_t = q_to_t_prod_mod_t,
            .q_mod_t = q_mod_t,
        };
    }

    /// CKKS construction (`plain_modulus == 0`): only `base_q`, the last
    /// prime, and its inverses are needed (rescaling, key-switch mod-down,
    /// CRT composition). SEAL still builds the BEHZ bases in this case but
    /// never touches them; skipping them here is a documented, behaviorally
    /// invisible divergence.
    pub fn initCkks(
        allocator: std.mem.Allocator,
        poly_degree: usize,
        coeff_modulus: []const u64,
    ) errors.Error!RnsTool {
        if (!std.math.isPowerOfTwo(poly_degree) or
            poly_degree < limits.min_poly_modulus_degree or
            poly_degree > limits.max_poly_modulus_degree)
        {
            return error.InvalidArgument;
        }
        if (coeff_modulus.len == 0 or coeff_modulus.len > limits.max_coeff_mod_count) {
            return error.InvalidArgument;
        }

        var base_q = try rns.RnsBase.init(allocator, coeff_modulus);
        errdefer base_q.deinit();

        const q_size = base_q.size();
        const q_last = base_q.at(q_size - 1);
        const inv_q_last_mod_q = try allocator.alloc(mod_arith.Operand, q_size - 1);
        errdefer allocator.free(inv_q_last_mod_q);
        for (0..q_size - 1) |i| {
            const q = base_q.at(i);
            const value = try invertValue(q_last % q, q);
            inv_q_last_mod_q[i] = mod_arith.precomputeOperand(value, q);
        }

        return .{
            .allocator = allocator,
            .poly_degree = poly_degree,
            .plain_modulus = 0,
            .base_q = base_q,
            .base_B = rns.RnsBase.empty(allocator),
            .base_Bsk = rns.RnsBase.empty(allocator),
            .base_Bsk_m_tilde = rns.RnsBase.empty(allocator),
            .base_t_gamma = rns.RnsBase.empty(allocator),
            .base_q_m_sk = rns.RnsBase.empty(allocator),
            .base_Bsk_ntt_tables = &.{},
            .conv_q_to_Bsk_m_tilde = rns.BaseConverter.empty(allocator),
            .conv_q_to_Bsk_mont = rns.BaseConverter.empty(allocator),
            .conv_q_to_Bsk = rns.BaseConverter.empty(allocator),
            .conv_B_to_q_m_sk = rns.BaseConverter.empty(allocator),
            .conv_q_to_Bsk_floor = rns.BaseConverter.empty(allocator),
            .conv_B_to_q_m_sk_unit = rns.BaseConverter.empty(allocator),
            .conv_q_to_t_gamma = rns.BaseConverter.empty(allocator),
            .m_tilde = 0,
            .m_sk = 0,
            .gamma = 0,
            .inv_m_tilde_mod_Bsk = &.{},
            .neg_inv_prod_q_mod_m_tilde = .{ .operand = 0, .quotient = 0 },
            .prod_q_inv_m_tilde_mod_Bsk = &.{},
            .m_tilde_row_neg_inv_prod_q = &.{},
            .inv_prod_q_mod_Bsk = &.{},
            .inv_prod_B_mod_m_sk = .{ .operand = 0, .quotient = 0 },
            .prod_B_mod_q = &.{},
            .intt_scalar_q = &.{},
            .intt_scalar_Bsk = &.{},
            .inv_gamma_mod_t = 0,
            .inv_q_last_mod_q = inv_q_last_mod_q,
            .inv_q_last_mod_t = 0,
            .q_last_mod_t = 0,
            .q_last = q_last,
            .q_to_t_prod_mod_t = &.{},
            .q_mod_t = 0,
        };
    }

    pub fn deinit(self: *RnsTool) void {
        const a = self.allocator;
        self.conv_q_to_t_gamma.deinit();
        self.conv_B_to_q_m_sk_unit.deinit();
        self.conv_q_to_Bsk_floor.deinit();
        self.conv_B_to_q_m_sk.deinit();
        self.conv_q_to_Bsk.deinit();
        self.conv_q_to_Bsk_mont.deinit();
        self.conv_q_to_Bsk_m_tilde.deinit();
        for (self.base_Bsk_ntt_tables) |*table| table.deinit();
        a.free(self.base_Bsk_ntt_tables);
        self.base_q_m_sk.deinit();
        self.base_t_gamma.deinit();
        self.base_Bsk_m_tilde.deinit();
        self.base_Bsk.deinit();
        self.base_B.deinit();
        self.base_q.deinit();
        a.free(self.inv_m_tilde_mod_Bsk);
        a.free(self.prod_q_inv_m_tilde_mod_Bsk);
        a.free(self.m_tilde_row_neg_inv_prod_q);
        a.free(self.inv_prod_q_mod_Bsk);
        a.free(self.prod_B_mod_q);
        a.free(self.intt_scalar_q);
        a.free(self.intt_scalar_Bsk);
        a.free(self.inv_q_last_mod_q);
        a.free(self.q_to_t_prod_mod_t);
        self.* = undefined;
    }

    pub fn baseQ(self: *const RnsTool) *const rns.RnsBase {
        return &self.base_q;
    }

    pub fn baseB(self: *const RnsTool) *const rns.RnsBase {
        return &self.base_B;
    }

    pub fn baseBsk(self: *const RnsTool) *const rns.RnsBase {
        return &self.base_Bsk;
    }

    pub fn baseBskMTilde(self: *const RnsTool) *const rns.RnsBase {
        return &self.base_Bsk_m_tilde;
    }

    pub fn baseTGamma(self: *const RnsTool) *const rns.RnsBase {
        return &self.base_t_gamma;
    }

    pub fn baseBskNttTables(self: *const RnsTool) []ntt.NttTables {
        return self.base_Bsk_ntt_tables;
    }

    /// SEAL `fastbconv_sk`: base Bsk -> q, including the Shenoy-Kumaresan
    /// correction by the centered m_sk residue.
    pub fn fastbconvSk(self: *const RnsTool, input: views.RnsView, output: views.RnsView) void {
        self.checkViews(input, output, self.base_Bsk.size(), self.base_q.size());

        const b_part = views.RnsView.initWithBase(
            input.data[0 .. self.base_B.size() * input.degree],
            input.degree,
            self.base_B.size(),
        ) catch unreachable;

        var first: [max_dim]u64 = undefined;
        var conv: [max_dim]u64 = undefined;
        for (0..input.degree) |c| {
            self.conv_B_to_q_m_sk.firstStep(b_part, c, first[0..self.base_B.size()]);
            self.applyMatrix(&self.conv_B_to_q_m_sk, first[0..self.base_B.size()], conv[0 .. self.base_q.size() + 1]);
            self.finishFastbconvSk(conv[0 .. self.base_q.size() + 1], input.data[self.base_B.size() * input.degree + c], output, c);
        }
    }

    /// SEAL `sm_mrq`: base Bsk U {m_tilde} -> Bsk.
    pub fn smMrq(self: *const RnsTool, input: views.RnsView, output: views.RnsView, lazy_output: bool) void {
        const bsk_size = self.base_Bsk.size();
        self.checkViews(input, output, bsk_size + 1, bsk_size);

        const half = self.m_tilde >> 1;
        const mask = self.m_tilde - 1;
        for (0..input.degree) |c| {
            const r_in = input.data[bsk_size * input.degree + c];
            const r_m_tilde = (r_in *% self.neg_inv_prod_q_mod_m_tilde.operand) & mask;
            for (0..bsk_size) |j| {
                const m = self.base_Bsk.at(j);
                var r = r_m_tilde;
                r += if (r >= half) m - self.m_tilde else 0;
                const sum = mod_arith.multiplyOperandLazy(
                    input.data[j * input.degree + c],
                    self.inv_m_tilde_mod_Bsk[j],
                    m,
                ) + mod_arith.multiplyOperandLazy(r, self.prod_q_inv_m_tilde_mod_Bsk[j], m);
                output.data[j * output.degree + c] = if (lazy_output)
                    sum
                else
                    subIfGe(subIfGe(sum, 2 * m), m);
            }
        }
    }

    /// SEAL `fast_floor`: base q U Bsk -> Bsk.
    pub fn fastFloor(self: *const RnsTool, input: views.RnsView, output: views.RnsView) void {
        const q_size = self.base_q.size();
        const bsk_size = self.base_Bsk.size();
        self.checkViews(input, output, q_size + bsk_size, bsk_size);

        const q_part = views.RnsView.init(input.data[0 .. q_size * input.degree], input.degree) catch unreachable;
        self.conv_q_to_Bsk.fastConvert(q_part, output);

        for (0..bsk_size) |j| {
            const m = self.base_Bsk.at(j);
            const inv = self.inv_prod_q_mod_Bsk[j].operand;
            for (0..input.degree) |c| {
                const y = input.data[(q_size + j) * input.degree + c];
                const conv = output.data[j * output.degree + c];
                output.data[j * output.degree + c] = mod_arith.multiplyMod(y + (m - conv), inv, m);
            }
        }
    }

    /// SEAL `fastbconv_m_tilde`: base q -> Bsk U {m_tilde}.
    pub fn fastbconvMTilde(self: *const RnsTool, input: views.RnsView, output: views.RnsView) void {
        self.checkViews(input, output, self.base_q.size(), self.base_Bsk_m_tilde.size());
        self.conv_q_to_Bsk_m_tilde.fastConvert(input, output);
    }

    /// SEAL `fastbconv_m_tilde_sm_mrq`: BEHZ steps (1)-(2), base q -> Bsk.
    pub fn fastbconvMTildeSmMrq(self: *const RnsTool, input: views.RnsView, output: views.RnsView, lazy_output: bool) void {
        const q_size = self.base_q.size();
        const bsk_size = self.base_Bsk.size();
        self.checkViews(input, output, q_size, bsk_size);

        var first: [max_dim]u64 = undefined;
        var conv: [max_dim]u64 = undefined;
        const half = self.m_tilde >> 1;
        const mask = self.m_tilde - 1;
        for (0..input.degree) |c| {
            self.conv_q_to_Bsk_mont.firstStep(input, c, first[0..q_size]);
            self.applyMatrix(&self.conv_q_to_Bsk_mont, first[0..q_size], conv[0..bsk_size]);

            var r: u64 = 0;
            for (0..q_size) |i| {
                r +%= first[i] *% self.m_tilde_row_neg_inv_prod_q[i];
            }
            r &= mask;

            for (0..bsk_size) |j| {
                const m = self.base_Bsk.at(j);
                var centered = r;
                centered += if (centered >= half) m - self.m_tilde else 0;
                const sum = conv[j] + mod_arith.multiplyOperandLazy(
                    centered,
                    self.prod_q_inv_m_tilde_mod_Bsk[j],
                    m,
                );
                output.data[j * output.degree + c] = if (lazy_output)
                    sum
                else
                    subIfGe(subIfGe(sum, 2 * m), m);
            }
        }
    }

    /// SEAL `inverse_ntt_multiply_t_fast_floor_fastbconv_sk`, BEHZ steps
    /// (5)-(8). `input_q` and `input_Bsk` are transformed in place.
    pub fn inverseNttMultiplyTFastFloorFastbconvSk(
        self: *const RnsTool,
        input_q: views.RnsView,
        input_Bsk: views.RnsView,
        base_q_ntt_tables: []const ntt.NttTables,
        input_montgomery_form: bool,
        output: views.RnsView,
    ) void {
        self.checkViews(input_q, input_Bsk, self.base_q.size(), self.base_Bsk.size());
        self.checkViews(input_q, output, self.base_q.size(), self.base_q.size());
        std.debug.assert(base_q_ntt_tables.len == self.base_q.size());
        std.debug.assert(input_q.degree == input_Bsk.degree);

        const q_size = self.base_q.size();
        const b_size = self.base_B.size();
        const bsk_size = self.base_Bsk.size();
        const q_scalar_offset: usize = if (input_montgomery_form) q_size else 0;
        const bsk_scalar_offset: usize = if (input_montgomery_form) bsk_size else 0;

        for (0..q_size) |i| {
            ntt.inverseScaled(
                &base_q_ntt_tables[i],
                input_q.poly(i),
                self.intt_scalar_q[q_scalar_offset + i],
            );
        }
        for (0..bsk_size) |j| {
            ntt.inverseScaled(
                &self.base_Bsk_ntt_tables[j],
                input_Bsk.poly(j),
                self.intt_scalar_Bsk[bsk_scalar_offset + j],
            );
        }

        var first_q: [max_dim]u64 = undefined;
        var floor: [max_dim]u64 = undefined;
        var z: [max_dim]u64 = undefined;
        var first_B: [max_dim]u64 = undefined;
        var conv: [max_dim]u64 = undefined;

        for (0..input_q.degree) |c| {
            self.conv_q_to_Bsk_floor.firstStep(input_q, c, first_q[0..q_size]);
            self.applyMatrix(&self.conv_q_to_Bsk_floor, first_q[0..q_size], floor[0..bsk_size]);
            for (0..bsk_size) |j| {
                z[j] = mod_arith.subMod(input_Bsk.data[j * input_Bsk.degree + c], floor[j], self.base_Bsk.at(j));
            }

            // Shenoy-Kumaresan conversion of z from B to q U {m_sk}.
            for (0..b_size) |i| {
                first_B[i] = mod_arith.multiplyMod(
                    z[i],
                    self.conv_B_to_q_m_sk_unit.scaled_inv[i],
                    self.base_B.at(i),
                );
            }
            self.applyMatrix(&self.conv_B_to_q_m_sk_unit, first_B[0..b_size], conv[0 .. q_size + 1]);
            self.finishFastbconvSk(conv[0 .. q_size + 1], z[b_size], output, c);
        }
    }

    /// SEAL `divide_and_round_q_last`: modulus switch q -> q without its last
    /// prime, rounding half up.
    pub fn divideAndRoundQLast(self: *const RnsTool, input: views.RnsView, output: views.RnsView) void {
        const q_size = self.base_q.size();
        if (q_size < 2) {
            std.debug.assert(false);
            return;
        }
        self.checkViews(input, output, q_size, q_size - 1);

        const q_last = self.base_q.at(q_size - 1);
        const half = q_last >> 1;
        for (0..input.degree) |c| {
            const last_input = input.data[(q_size - 1) * input.degree + c];
            const last = subIfGe(last_input + half, q_last);

            for (0..q_size - 1) |i| {
                const q = self.base_q.at(i);
                const qi_multiple = ((q_last + q - 1) / q) * q;
                const addend = qi_multiple + (half % q);
                const value = input.data[i * input.degree + c] + addend - last;
                output.data[i * output.degree + c] = mod_arith.multiplyMod(
                    value,
                    self.inv_q_last_mod_q[i].operand,
                    q,
                );
            }
        }
    }

    /// SEAL `divide_and_round_q_last_ntt`: CKKS/BFV-in-NTT modulus switch from
    /// q to q without its last prime, rounding half up. `input` and `output`
    /// are in NTT form.
    pub fn divideAndRoundQLastNtt(
        self: *const RnsTool,
        input: views.RnsView,
        ntt_tables: []const ntt.NttTables,
        output: views.RnsView,
    ) errors.Error!void {
        const q_size = self.base_q.size();
        if (q_size < 2 or
            input.degree != self.poly_degree or
            output.degree != self.poly_degree or
            input.base_size != q_size or
            output.base_size != q_size - 1 or
            ntt_tables.len != q_size)
        {
            return error.InvalidArgument;
        }

        const degree = self.poly_degree;
        const q_last = self.q_last;
        const half = q_last >> 1;

        const last = try self.allocator.alloc(u64, degree);
        defer self.allocator.free(last);
        @memcpy(last, input.constPoly(q_size - 1));
        ntt.inverse(&ntt_tables[q_size - 1], last);
        for (last) |*value| {
            value.* = subIfGe(value.* + half, q_last);
        }

        const temp = try self.allocator.alloc(u64, degree);
        defer self.allocator.free(temp);

        for (0..q_size - 1) |i| {
            const q = self.base_q.at(i);
            const neg_half_mod = q - mod_arith.barrettReduce64(half, q);
            const in_i = input.constPoly(i);
            const out_i = output.poly(i);

            if (q_last > 3 * q) {
                for (0..degree) |j| {
                    temp[j] = mod_arith.barrettReduce64(last[j], q) + neg_half_mod;
                }
            } else {
                // last[j] < q_last <= 3q, so the sum stays below 4q.
                for (0..degree) |j| {
                    temp[j] = last[j] + neg_half_mod;
                }
            }
            // SEAL keeps these lazily in [0, 4q) through its lazy NTT. The
            // residues modulo q are identical either way, so a plain reduce +
            // reduced forward transform produces the same output.
            for (temp) |*value| value.* %= q;
            ntt.forward(&ntt_tables[i], temp);

            const inv_q_last = self.inv_q_last_mod_q[i].operand;
            const q_lazy = q << 2;
            for (0..degree) |j| {
                const value = (in_i[j] + q_lazy - temp[j]) % q;
                out_i[j] = mod_arith.multiplyMod(value, inv_q_last, q);
            }
        }
    }

    /// SEAL `mod_t_and_divide_q_last_ntt`: BGV modulus switch from q to q
    /// without its last prime. Both `input` and `output` are in NTT form and
    /// the correction factor is left to the caller.
    pub fn modTAndDivideQLastNtt(
        self: *const RnsTool,
        input: views.RnsView,
        ntt_tables: []const ntt.NttTables,
        output: views.RnsView,
    ) errors.Error!void {
        const q_size = self.base_q.size();
        if (q_size < 2 or
            input.degree != self.poly_degree or
            output.degree != self.poly_degree or
            input.base_size != q_size or
            output.base_size != q_size - 1 or
            ntt_tables.len != q_size)
        {
            return error.InvalidArgument;
        }

        const degree = self.poly_degree;
        const t = self.plain_modulus;
        if (t < 2) return error.InvalidArgument;
        const q_last = self.base_q.at(q_size - 1);

        const c_last = try self.allocator.alloc(u64, degree);
        defer self.allocator.free(c_last);
        @memcpy(c_last, input.constPoly(q_size - 1));
        ntt.inverse(&ntt_tables[q_size - 1], c_last);

        // neg[j] = -c_last[j] * q_last^-1 mod t.
        const neg = try self.allocator.alloc(u64, degree);
        defer self.allocator.free(neg);
        for (c_last, 0..) |value, j| {
            const negated = mod_arith.negateMod(value % t, t);
            neg[j] = @intCast((@as(u128, negated) * self.inv_q_last_mod_t) % t);
        }

        const delta = try self.allocator.alloc(u64, degree);
        defer self.allocator.free(delta);

        for (0..q_size - 1) |i| {
            const q = self.base_q.at(i);
            const q_last_mod_q = q_last % q;
            const q_lazy = 4 * q;
            const in_i = input.constPoly(i);
            const out_i = output.poly(i);

            for (0..degree) |j| {
                delta[j] = @intCast((@as(u128, neg[j]) * q_last_mod_q + c_last[j]) % q);
            }
            ntt.forward(&ntt_tables[i], delta);

            const inv_q_last_mod_q = self.inv_q_last_mod_q[i].operand;
            for (0..degree) |j| {
                const value = (@as(u128, in_i[j]) + @as(u128, q_lazy) - @as(u128, delta[j])) % q;
                out_i[j] = mod_arith.multiplyMod(@intCast(value), inv_q_last_mod_q, q);
            }
        }
    }

    /// SEAL `decrypt_modt`: exact base conversion from q to t. Returns the
    /// centered representative's value modulo t: for the CRT value `x` in
    /// `[0, q)`, the result is `(x - floor(x/q + 1/2) * q) mod t`, not an
    /// arbitrary `x mod t`.
    pub fn decryptModt(self: *const RnsTool, phase: views.RnsView, output: views.PolyView) errors.Error!void {
        const q_size = self.base_q.size();
        if (self.plain_modulus < 2 or phase.base_size != q_size or
            phase.degree != self.poly_degree or
            output.degree != self.poly_degree)
        {
            return error.InvalidArgument;
        }

        const t = self.plain_modulus;
        const q_mod_t = self.q_mod_t % t;
        for (0..phase.degree) |c| {
            var v_f: f64 = 0.0;
            var dst: u64 = 0;
            for (0..q_size) |i| {
                const q = self.base_q.at(i);
                const y = mod_arith.multiplyMod(
                    phase.data[i * phase.degree + c],
                    self.base_q.invPuncturedProdMod(i),
                    q,
                );
                v_f += @as(f64, @floatFromInt(y)) / @as(f64, @floatFromInt(q));
                dst = @intCast((@as(u128, y) * self.q_to_t_prod_mod_t[i] + dst) % t);
            }
            const v: u64 = @intFromFloat(v_f + 0.5);
            const correction: u64 = @intCast((@as(u128, v % t) * q_mod_t) % t);
            output.data[c] = (dst + t - correction) % t;
        }
    }

    /// SEAL `decrypt_scale_and_round`: exact `round(t/q * |phase|_q) mod t`.
    pub fn decryptScaleAndRound(self: *const RnsTool, phase: views.RnsView, output: views.PolyView) void {
        const q_size = self.base_q.size();
        if (phase.base_size != q_size or phase.degree != output.degree) {
            std.debug.assert(false);
            return;
        }

        const t = self.plain_modulus;
        const gamma = self.gamma;
        const half = gamma >> 1;
        var first: [max_dim]u64 = undefined;

        for (0..phase.degree) |c| {
            self.conv_q_to_t_gamma.firstStep(phase, c, first[0..q_size]);

            var t_component: u64 = 0;
            var gamma_component: u64 = 0;
            const t_row = self.conv_q_to_t_gamma.matrix[0..q_size];
            const gamma_row = self.conv_q_to_t_gamma.matrix[q_size .. 2 * q_size];
            for (0..q_size) |i| {
                t_component = mod_arith.addMod(
                    t_component,
                    mod_arith.multiplyMod(first[i], t_row[i], t),
                    t,
                );
                gamma_component = mod_arith.addMod(
                    gamma_component,
                    mod_arith.multiplyMod(first[i], gamma_row[i], gamma),
                    gamma,
                );
            }

            const add_result = subIfGe(t_component + ((gamma - gamma_component) % t), t);
            const sub_result = mod_arith.subMod(t_component, gamma_component % t, t);
            const use_add = lessThanMask(half, gamma_component);
            const r = (add_result & use_add) | (sub_result & ~use_add);
            output.data[c] = mod_arith.multiplyMod(r, self.inv_gamma_mod_t, t);
        }
    }

    fn checkViews(self: *const RnsTool, a: views.RnsView, b: views.RnsView, a_size: usize, b_size: usize) void {
        std.debug.assert(a.degree == self.poly_degree);
        std.debug.assert(b.degree == self.poly_degree);
        std.debug.assert(a.base_size == a_size);
        std.debug.assert(b.base_size == b_size);
    }

    fn applyMatrix(self: *const RnsTool, converter: *const rns.BaseConverter, first: []const u64, out: []u64) void {
        _ = self;
        const in_size = first.len;
        for (out, 0..) |*value, j| {
            const p = converter.obase.at(j);
            const row = converter.matrix[j * in_size ..][0..in_size];
            var acc: u64 = 0;
            for (row, first) |coefficient, f| {
                acc = mod_arith.addMod(acc, mod_arith.multiplyMod(f, coefficient, p), p);
            }
            value.* = acc;
        }
    }

    fn finishFastbconvSk(
        self: *const RnsTool,
        conv: []const u64,
        input_m_sk: u64,
        output: views.RnsView,
        c: usize,
    ) void {
        const q_size = self.base_q.size();
        const m_sk = self.m_sk;
        const alpha = mod_arith.multiplyMod(
            conv[q_size] + (m_sk - input_m_sk),
            self.inv_prod_B_mod_m_sk.operand,
            m_sk,
        );
        const neg = lessThanMask(m_sk >> 1, alpha);
        const alpha_abs = alpha ^ ((alpha ^ (m_sk - alpha)) & neg);

        for (0..q_size) |i| {
            const q = self.base_q.at(i);
            const correction = mod_arith.multiplyMod(alpha_abs, self.prod_B_mod_q[i].operand, q);
            const sum = subIfGe(conv[i] + correction, q);
            const diff = mod_arith.subMod(conv[i], correction, q);
            output.data[i * output.degree + c] = (sum & neg) | (diff & ~neg);
        }
    }
};

fn invertValue(value: u64, modulus: u64) errors.Error!u64 {
    return mod_arith.tryInvert(value % modulus, modulus) orelse error.InvalidArgument;
}

fn twoPow64Mod(modulus: u64) u64 {
    return @intCast((@as(u128, 1) << 64) % modulus);
}

fn subIfGe(value: u64, modulus: u64) u64 {
    return if (value >= modulus) value - modulus else value;
}

/// All-ones when `a < b`, otherwise zero.
fn lessThanMask(a: u64, b: u64) u64 {
    return if (a < b) std.math.maxInt(u64) else 0;
}

fn bitCountOf(limbs: []const u64) usize {
    var i = limbs.len;
    while (i > 0) {
        i -= 1;
        if (limbs[i] != 0) {
            return i * 64 + uint.bitLength(limbs[i]);
        }
    }
    return 0;
}

fn mulByU64InPlace(prod: []u64, used: usize, factor: u64) usize {
    var carry: u128 = 0;
    var i: usize = 0;
    while (i < used) : (i += 1) {
        const acc = @as(u128, prod[i]) * factor + carry;
        prod[i] = @truncate(acc);
        carry = acc >> 64;
    }
    while (carry != 0) {
        std.debug.assert(i < prod.len);
        prod[i] = @truncate(carry);
        carry >>= 64;
        i += 1;
    }
    return i;
}

test "initCkks builds only the q-side data" {
    const allocator = std.testing.allocator;
    var tool = try RnsTool.initCkks(allocator, 2048, &.{ 12289, 40961 });
    defer tool.deinit();

    try std.testing.expectEqual(@as(usize, 2), tool.baseQ().size());
    try std.testing.expectEqual(@as(u64, 40961), tool.q_last);
    try std.testing.expectEqual(@as(u64, 0), tool.plain_modulus);
    try std.testing.expectEqual(@as(usize, 1), tool.inv_q_last_mod_q.len);
    try std.testing.expectEqual(@as(usize, 0), tool.baseBskNttTables().len);
    try std.testing.expectEqual(@as(usize, 0), tool.baseB().size());
}

test "divideAndRoundQLastNtt matches big-int reference" {
    const allocator = std.testing.allocator;
    const q0: u64 = 12289;
    const q1: u64 = 40961;
    const degree: usize = 1024;
    var tool = try RnsTool.initCkks(allocator, degree, &.{ q0, q1 });
    defer tool.deinit();

    var tables: [2]ntt.NttTables = undefined;
    tables[0] = try ntt.NttTables.init(allocator, q0, degree);
    defer tables[0].deinit();
    tables[1] = try ntt.NttTables.init(allocator, q1, degree);
    defer tables[1].deinit();

    // Choose coefficients so the CRT value stays far below q0*q1; the expected
    // result is round(x / q1) mod q0.
    const degree_usize = degree;
    const input = try allocator.alloc(u64, 2 * degree_usize);
    defer allocator.free(input);
    const output = try allocator.alloc(u64, degree_usize);
    defer allocator.free(output);

    var seed: u64 = 0x0123456789abcdef;
    for (0..degree_usize) |c| {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const x: u64 = seed % 30_000_000;
        input[c] = x % q0;
        input[degree_usize + c] = x % q1;
        @setEvalBranchQuota(10000);
    }

    // Transform to NTT form.
    for (0..2) |i| {
        ntt.forward(&tables[i], input[i * degree_usize ..][0..degree_usize]);
    }

    try tool.divideAndRoundQLastNtt(
        try views.RnsView.init(input, degree_usize),
        &tables,
        try views.RnsView.initWithBase(output, degree_usize, 1),
    );

    // Verify via inverse NTT: round(x / q1) mod q0.
    ntt.inverse(&tables[0], output[0..degree_usize]);
    seed = 0x0123456789abcdef;
    for (0..degree_usize) |c| {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const x: u64 = seed % 30_000_000;
        const expected = (x + q1 / 2) / q1 % q0;
        try std.testing.expectEqual(expected, output[c]);
    }
}

test "RNSTool constructs bases for BFV" {
    const allocator = std.testing.allocator;
    var tool = try RnsTool.init(allocator, 2048, &.{ 12289, 40961 }, 65537);
    defer tool.deinit();

    try std.testing.expectEqual(@as(usize, 2), tool.baseQ().size());
    // Tight sizing keeps one B prime for this small q: m_sk*B already
    // satisfies the 62-bit Shenoy-Kumaresan bound.
    try std.testing.expectEqual(@as(usize, 1), tool.baseB().size());
    try std.testing.expectEqual(@as(usize, 2), tool.baseBsk().size());
    try std.testing.expectEqual(@as(usize, 3), tool.baseBskMTilde().size());
    try std.testing.expectEqual(@as(usize, 2), tool.baseBskNttTables().len);
    try std.testing.expectEqual(@as(usize, 2), tool.baseTGamma().size());
    try std.testing.expect(tool.m_sk > tool.gamma);
    try std.testing.expectEqual(@as(u64, 1 << 32), tool.m_tilde);
}

test "divideAndRoundQLast matches big-int reference" {
    const allocator = std.testing.allocator;
    const q0: u64 = 17;
    const q1: u64 = 19;
    const t: u64 = 65537;
    var tool = try RnsTool.init(allocator, 8, &.{ q0, q1 }, t);
    defer tool.deinit();

    const degree = 8;
    var input: [2 * degree]u64 = undefined;
    var output: [1 * degree]u64 = undefined;
    for (0..degree) |c| {
        const x: u64 = (c * 37 + 11) % (q0 * q1);
        input[c] = x % q0;
        input[degree + c] = x % q1;
    }
    const in = try views.RnsView.init(&input, degree);
    const out = try views.RnsView.init(&output, degree);
    tool.divideAndRoundQLast(in, out);

    for (0..degree) |c| {
        const x: u64 = (c * 37 + 11) % (q0 * q1);
        const expected = ((x + q1 / 2) / q1) % q0;
        try std.testing.expectEqual(expected, output[c]);
    }
}

test "decryptScaleAndRound matches big-int reference" {
    const allocator = std.testing.allocator;
    const q0: u64 = 17;
    const q1: u64 = 19;
    const t: u64 = 65537;
    var tool = try RnsTool.init(allocator, 8, &.{ q0, q1 }, t);
    defer tool.deinit();

    const degree = 8;
    var phase: [2 * degree]u64 = undefined;
    var output: [degree]u64 = undefined;
    for (0..degree) |c| {
        const x: u64 = (c * 29 + 7) % (q0 * q1);
        phase[c] = x % q0;
        phase[degree + c] = x % q1;
    }
    const phase_view = try views.RnsView.init(&phase, degree);
    const out = try views.PolyView.init(&output, degree);
    tool.decryptScaleAndRound(phase_view, out);

    for (0..degree) |c| {
        const x: u64 = (c * 29 + 7) % (q0 * q1);
        const expected: u64 = @intCast((@as(u128, t) * x + (q0 * q1) / 2) / (q0 * q1) % t);
        try std.testing.expectEqual(expected, output[c]);
    }
}

fn limbsIsGreater(a: []const u64, b: []const u64) bool {
    var i = @max(a.len, b.len);
    while (i > 0) {
        i -= 1;
        const av = if (i < a.len) a[i] else 0;
        const bv = if (i < b.len) b[i] else 0;
        if (av != bv) return av > bv;
    }
    return false;
}

fn baseProdU128(base: *const rns.RnsBase) u128 {
    std.debug.assert(base.prod_limbs <= 2);
    var value: u128 = 0;
    var i = base.prod_limbs;
    while (i > 0) {
        i -= 1;
        value = (value << 64) | base.base_prod[i];
    }
    return value;
}

/// Big-integer reference for `decryptModt`: rebuild the CRT value in `[0, Q)`
/// with `uint` limbs, then apply the centered-representative rule.
fn expectDecryptModtMatchesCrt(
    allocator: std.mem.Allocator,
    base: *const rns.RnsBase,
    phase: []const u64,
    degree: usize,
    t: u64,
    output: []const u64,
) !void {
    const q_size = base.size();
    const limb_count = base.limb_count;
    const prod = base.base_prod[0..base.prod_limbs];

    const half = try allocator.alloc(u64, limb_count);
    defer allocator.free(half);
    var half_remainder: [1]u64 = undefined;
    try uint.divModLimbs(half, &half_remainder, prod, &.{2});

    const acc = try allocator.alloc(u64, limb_count + 2);
    defer allocator.free(acc);
    const term = try allocator.alloc(u64, limb_count + 2);
    defer allocator.free(term);
    const x = try allocator.alloc(u64, limb_count);
    defer allocator.free(x);
    const diff = try allocator.alloc(u64, limb_count);
    defer allocator.free(diff);
    const quotient = try allocator.alloc(u64, limb_count + 3);
    defer allocator.free(quotient);

    for (0..degree) |c| {
        @memset(acc, 0);
        for (0..q_size) |i| {
            @memset(term, 0);
            const punctured = base.puncturedProd(i);
            @memcpy(term[0..punctured.len], punctured);
            var used = punctured.len;
            used = mulByU64InPlace(term, used, base.invPuncturedProdMod(i));
            used = mulByU64InPlace(term, used, phase[i * degree + c]);
            _ = uint.addLimbs(acc, acc, term[0..used]);
        }
        try uint.divModLimbs(quotient, x, acc, prod);

        const expected: u64 = if (limbsIsGreater(x, half)) blk: {
            _ = uint.subLimbs(diff, prod, x);
            const negative = rns.moduloLimbs(diff, t);
            break :blk (t - negative) % t;
        } else rns.moduloLimbs(x, t);
        try std.testing.expectEqual(expected, output[c]);
    }
}

fn fillRandomPhase(phase: []u64, degree: usize, moduli: []const u64, seed: u64) void {
    var rng = seed;
    for (0..degree) |c| {
        for (moduli, 0..) |q, i| {
            rng = rng *% 6364136223846793005 +% 1442695040888963407;
            phase[i * degree + c] = rng % q;
        }
    }
}

fn fillCraftedPhase(base: *const rns.RnsBase, phase: []u64, degree: usize, values: []const u128) void {
    for (values, 0..) |value, c| {
        for (0..base.size()) |i| {
            phase[i * degree + c] = @intCast(value % base.at(i));
        }
    }
}

test "decryptModt inverts the centered lift" {
    const allocator = std.testing.allocator;
    const degree = 1024;
    const moduli = [_]u64{ 40961, 65537 };
    const t: u64 = 12289;
    var tool = try RnsTool.init(allocator, degree, &moduli, t);
    defer tool.deinit();

    const phase = try allocator.alloc(u64, moduli.len * degree);
    defer allocator.free(phase);
    @memset(phase, 0);

    const values = [_]u64{ 0, 1, (t - 1) / 2, (t + 1) / 2, t - 1 };
    for (values, 0..) |p, c| {
        for (moduli, 0..) |q, i| {
            phase[i * degree + c] = if (p >= (t + 1) / 2) (p + q - t) % q else p;
        }
    }

    const output = try allocator.alloc(u64, degree);
    defer allocator.free(output);
    try tool.decryptModt(
        try views.RnsView.init(phase, degree),
        try views.PolyView.init(output, degree),
    );

    for (values, 0..) |p, c| try std.testing.expectEqual(p, output[c]);
}

test "decryptModt matches big-int CRT reference (two moduli)" {
    const allocator = std.testing.allocator;
    const degree = 1024;
    const moduli = [_]u64{ 40961, 65537 };
    const t: u64 = 17;
    var tool = try RnsTool.init(allocator, degree, &moduli, t);
    defer tool.deinit();

    const phase = try allocator.alloc(u64, moduli.len * degree);
    defer allocator.free(phase);
    fillRandomPhase(phase, degree, &moduli, 0x123456789abcdef);

    const big_q = baseProdU128(&tool.base_q);
    const half = big_q / 2;
    fillCraftedPhase(&tool.base_q, phase, degree, &.{ half - 1, half, half + 1 });

    const output = try allocator.alloc(u64, degree);
    defer allocator.free(output);
    try tool.decryptModt(
        try views.RnsView.init(phase, degree),
        try views.PolyView.init(output, degree),
    );
    try expectDecryptModtMatchesCrt(allocator, &tool.base_q, phase, degree, t, output);
}

test "decryptModt matches big-int CRT reference (three moduli)" {
    const allocator = std.testing.allocator;
    const degree = 1024;
    const moduli = [_]u64{ 12289, 40961, 65537 };
    const t: u64 = 17;
    var tool = try RnsTool.init(allocator, degree, &moduli, t);
    defer tool.deinit();

    const phase = try allocator.alloc(u64, moduli.len * degree);
    defer allocator.free(phase);
    fillRandomPhase(phase, degree, &moduli, 0xfedcba9876543210);

    const big_q = baseProdU128(&tool.base_q);
    const half = big_q / 2;
    fillCraftedPhase(&tool.base_q, phase, degree, &.{ half - 1, half, half + 1 });

    const output = try allocator.alloc(u64, degree);
    defer allocator.free(output);
    try tool.decryptModt(
        try views.RnsView.init(phase, degree),
        try views.PolyView.init(output, degree),
    );
    try expectDecryptModtMatchesCrt(allocator, &tool.base_q, phase, degree, t, output);
}

test "modTAndDivideQLastNtt rejects invalid views and table counts" {
    const allocator = std.testing.allocator;
    const degree = 1024;
    const moduli = [_]u64{ 40961, 65537 };
    const t: u64 = 12289;
    var tool = try RnsTool.init(allocator, degree, &moduli, t);
    defer tool.deinit();

    const tables = try allocator.alloc(ntt.NttTables, moduli.len);
    defer {
        for (tables) |*table| table.deinit();
        allocator.free(tables);
    }
    for (tables, 0..) |*table, i| table.* = try ntt.NttTables.init(allocator, moduli[i], degree);

    const input_data = try allocator.alloc(u64, moduli.len * degree);
    defer allocator.free(input_data);
    const output_data = try allocator.alloc(u64, degree);
    defer allocator.free(output_data);
    const wide_output_data = try allocator.alloc(u64, moduli.len * degree);
    defer allocator.free(wide_output_data);
    @memset(input_data, 0);
    @memset(output_data, 0);
    @memset(wide_output_data, 0);

    const input = try views.RnsView.init(input_data, degree);
    const output = try views.RnsView.initWithBase(output_data, degree, 1);
    // Sanity-check the accepted shape.
    try tool.modTAndDivideQLastNtt(input, tables, output);

    const short_input = try views.RnsView.init(input_data[0..degree], degree);
    try std.testing.expectError(
        error.InvalidArgument,
        tool.modTAndDivideQLastNtt(short_input, tables, output),
    );

    const wide_output = try views.RnsView.init(wide_output_data, degree);
    try std.testing.expectError(
        error.InvalidArgument,
        tool.modTAndDivideQLastNtt(input, tables, wide_output),
    );

    try std.testing.expectError(
        error.InvalidArgument,
        tool.modTAndDivideQLastNtt(input, tables[0..1], output),
    );
}
