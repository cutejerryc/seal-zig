//! SEAL-compatible `CKKSEncoder`: slots of complex doubles, the matrix
//! representative index map, and the encode/decode paths of SEAL 4.7.3
//! `ckks.h/.cpp`. All floating-point arithmetic mirrors SEAL statement by
//! statement (strict `f64`, no contraction) so encodings agree with the C++
//! oracle up to the documented 1-ulp libm differences in the root tables.

const std = @import("std");
const errors = @import("errors.zig");
const common = @import("common.zig");
const context = @import("context.zig");
const plaintext = @import("plaintext.zig");
const ckks_fft = @import("core/ckks_fft.zig");
const ntt = @import("core/ntt.zig");
const mod_arith = @import("core/mod_arith.zig");
const uint = @import("core/uint.zig");

const Complex = ckks_fft.Complex;

const two_pow_64: f64 = 18446744073709551616.0;

pub const CkksEncoder = struct {
    allocator: std.mem.Allocator,
    /// Borrowed; must outlive the encoder.
    ctx: *const context.SealContext,
    slots: usize,
    matrix_reps_index_map: []usize,
    complex_roots: ckks_fft.ComplexRoots,
    /// 1..(n-1)-th powers of the root in bit-reversed order; index 0 is (0, 0).
    root_powers: []Complex,
    /// 1..(n-1)-th powers of the inverse root in scrambled order; index 0 is
    /// (0, 0).
    inv_root_powers: []Complex,

    pub fn init(allocator: std.mem.Allocator, ctx: *const context.SealContext) errors.Error!CkksEncoder {
        if (!ctx.parametersSet()) return error.InvalidArgument;
        const first = ctx.firstContextData();
        if (first.params.scheme != .ckks) return error.InvalidArgument;

        const coeff_count = first.params.poly_modulus_degree;
        const slots = coeff_count >> 1;
        const logn = std.math.log2_int(usize, coeff_count);
        const m = @as(u64, coeff_count) << 1;

        const map = try allocator.alloc(usize, coeff_count);
        errdefer allocator.free(map);

        // Copy from the matrix to the value vectors (SEAL's constructor):
        // positions in bit-reversed order with generator 3 over 2N.
        var pos: u64 = 1;
        for (0..slots) |i| {
            const index1 = (pos - 1) >> 1;
            const index2 = (m - pos - 1) >> 1;
            map[i] = @intCast(common.reverseBits(index1, @intCast(logn)));
            map[slots | i] = @intCast(common.reverseBits(index2, @intCast(logn)));
            pos *= 3;
            pos &= m - 1;
        }

        var complex_roots = try ckks_fft.ComplexRoots.init(allocator, m);
        errdefer complex_roots.deinit();
        const root_powers = try ckks_fft.rootPowers(allocator, &complex_roots, coeff_count);
        errdefer allocator.free(root_powers);
        const inv_root_powers = try ckks_fft.invRootPowers(allocator, &complex_roots, coeff_count);
        errdefer allocator.free(inv_root_powers);

        return .{
            .allocator = allocator,
            .ctx = ctx,
            .slots = slots,
            .matrix_reps_index_map = map,
            .complex_roots = complex_roots,
            .root_powers = root_powers,
            .inv_root_powers = inv_root_powers,
        };
    }

    pub fn deinit(self: *CkksEncoder) void {
        self.allocator.free(self.matrix_reps_index_map);
        self.allocator.free(self.root_powers);
        self.allocator.free(self.inv_root_powers);
        self.complex_roots.deinit();
        self.* = undefined;
    }

    pub fn slotCount(self: *const CkksEncoder) usize {
        return self.slots;
    }

    /// Encodes a vector of complex values into an NTT-form plaintext at the
    /// given level, zero-padding to `slotCount()`. Mirrors SEAL
    /// `CKKSEncoder::encode_internal(const T*, ...)`.
    pub fn encodeVector(
        self: *const CkksEncoder,
        values: []const Complex,
        parms_id: context.ParmsId,
        scale: f64,
        destination: *plaintext.Plaintext,
    ) errors.Error!void {
        const level = try self.validatedLevel(parms_id, scale);
        const coeff_modulus_size = level.params.coeff_modulus.len;
        const coeff_count = level.params.poly_modulus_degree;

        for (values) |value| {
            if (!isFiniteComplex(value)) return error.InvalidArgument;
        }

        const ntt_tables = level.ntt_tables;
        const n = self.slots * 2;
        const logn = std.math.log2_int(usize, n);

        const conj_values = try self.allocator.alloc(Complex, n);
        defer self.allocator.free(conj_values);
        @memset(conj_values, .{ .re = 0, .im = 0 });
        for (values, 0..) |value, i| {
            conj_values[self.matrix_reps_index_map[i]] = value;
            conj_values[self.matrix_reps_index_map[i + self.slots]] =
                .{ .re = value.re, .im = -value.im };
        }
        const fix = scale / @as(f64, @floatFromInt(n));
        ckks_fft.transformFromRev(conj_values, @intCast(logn), self.inv_root_powers, fix);

        var max_coeff: f64 = 0;
        for (conj_values) |value| {
            const coeff = @abs(value.re);
            if (std.math.isNan(coeff)) return error.InvalidArgument;
            max_coeff = @max(max_coeff, coeff);
        }
        if (!std.math.isFinite(max_coeff)) return error.InvalidArgument;
        const max_coeff_bit_count = safeCeilLog2Int(@max(max_coeff, 1.0)) + 1;
        if (max_coeff_bit_count >= level.total_coeff_modulus_bit_count) {
            return error.InvalidArgument;
        }

        destination.parms_id = context.parms_id_zero;
        try destination.resize(coeff_count * coeff_modulus_size);

        if (max_coeff_bit_count <= 64) {
            for (0..n) |i| {
                const coeffd = @round(conj_values[i].re);
                const is_negative = std.math.signbit(coeffd);
                const magnitude = @abs(coeffd);
                if (!isSafeUint64Cast(magnitude)) return error.InvalidArgument;
                const coeffu: u64 = @intFromFloat(magnitude);
                self.writeCoeffRepeated(destination.data, coeff_count, coeff_modulus_size, i, coeffu, is_negative, level);
            }
        } else if (max_coeff_bit_count <= 128) {
            for (0..n) |i| {
                const coeffd = @round(conj_values[i].re);
                const is_negative = std.math.signbit(coeffd);
                const magnitude = @abs(coeffd);
                const low = @mod(magnitude, two_pow_64);
                const high = magnitude / two_pow_64;
                if (!isSafeUint64Cast(low) or !isSafeUint64Cast(high)) return error.InvalidArgument;
                const coeffu = [2]u64{ @intFromFloat(low), @intFromFloat(high) };
                self.writeCoeffRepeated128(destination.data, coeff_count, coeff_modulus_size, i, &coeffu, is_negative, level);
            }
        } else {
            // Slow case: full multi-precision decomposition per coefficient.
            const coeffu = try self.allocator.alloc(u64, coeff_modulus_size);
            defer self.allocator.free(coeffu);
            const base_q = &level.rns_tool.base_q;
            for (0..n) |i| {
                var coeffd = @round(conj_values[i].re);
                const is_negative = std.math.signbit(coeffd);
                coeffd = @abs(coeffd);

                @memset(coeffu, 0);
                var used: usize = 0;
                while (coeffd >= 1) {
                    const low = @mod(coeffd, two_pow_64);
                    if (!isSafeUint64Cast(low)) return error.InvalidArgument;
                    if (used >= coeffu.len) return error.InvalidArgument;
                    coeffu[used] = @intFromFloat(low);
                    used += 1;
                    coeffd /= two_pow_64;
                }
                base_q.decompose(coeffu);

                for (0..coeff_modulus_size) |j| {
                    const q = level.params.coeff_modulus[j].value;
                    var residue = coeffu[j];
                    if (is_negative) residue = if (residue == 0) 0 else q - residue;
                    destination.data[i + (j * coeff_count)] = residue;
                }
            }
        }

        // Transform to NTT domain.
        for (0..coeff_modulus_size) |i| {
            ntt.forward(&ntt_tables[i], destination.data[i * coeff_count ..][0..coeff_count]);
        }

        destination.parms_id = parms_id;
        destination.scale = scale;
    }

    /// Encodes a vector of real values (SEAL's `std::vector<double>` overload).
    pub fn encodeRealVector(
        self: *const CkksEncoder,
        values: []const f64,
        parms_id: context.ParmsId,
        scale: f64,
        destination: *plaintext.Plaintext,
    ) errors.Error!void {
        const complex_values = try self.allocator.alloc(Complex, values.len);
        defer self.allocator.free(complex_values);
        for (values, 0..) |value, i| complex_values[i] = .{ .re = value, .im = 0 };
        return self.encodeVector(complex_values, parms_id, scale, destination);
    }

    /// Encodes a real scalar, repeated across all slots (SEAL's `double`
    /// overload). The result is the constant polynomial
    /// `round(value * scale)` marked as NTT-form, exactly as SEAL writes it.
    pub fn encodeScalar(
        self: *const CkksEncoder,
        value: f64,
        parms_id: context.ParmsId,
        scale: f64,
        destination: *plaintext.Plaintext,
    ) errors.Error!void {
        const level = try self.validatedLevel(parms_id, scale);
        const coeff_modulus_size = level.params.coeff_modulus.len;
        const coeff_count = level.params.poly_modulus_degree;

        if (!std.math.isFinite(value)) return error.InvalidArgument;

        const scaled = value * scale;
        if (!std.math.isFinite(scaled)) return error.InvalidArgument;

        // SEAL uses static_cast<int>(log2(...)) — truncation, not ceil.
        const coeff_bit_count: usize = if (@abs(scaled) < 1.0)
            2
        else
            @as(usize, @intFromFloat(@log2(@abs(scaled)))) + 2;
        if (coeff_bit_count >= level.total_coeff_modulus_bit_count) {
            return error.InvalidArgument;
        }

        destination.parms_id = context.parms_id_zero;
        try destination.resize(coeff_count * coeff_modulus_size);

        const coeffd = @round(scaled);
        const is_negative = std.math.signbit(coeffd);
        const magnitude = @abs(coeffd);

        if (coeff_bit_count <= 64) {
            if (!isSafeUint64Cast(magnitude)) return error.InvalidArgument;
            const coeffu: u64 = @intFromFloat(magnitude);
            self.fillRepeated(destination.data, coeff_count, coeff_modulus_size, &.{coeffu}, is_negative, level);
        } else if (coeff_bit_count <= 128) {
            const low = @mod(magnitude, two_pow_64);
            const high = magnitude / two_pow_64;
            if (!isSafeUint64Cast(low) or !isSafeUint64Cast(high)) return error.InvalidArgument;
            const coeffu = [2]u64{ @intFromFloat(low), @intFromFloat(high) };
            self.fillRepeated(destination.data, coeff_count, coeff_modulus_size, &coeffu, is_negative, level);
        } else {
            const coeffu = try self.allocator.alloc(u64, coeff_modulus_size);
            defer self.allocator.free(coeffu);
            @memset(coeffu, 0);
            var rest = magnitude;
            var used: usize = 0;
            while (rest >= 1) {
                const low = @mod(rest, two_pow_64);
                if (!isSafeUint64Cast(low)) return error.InvalidArgument;
                if (used >= coeffu.len) return error.InvalidArgument;
                coeffu[used] = @intFromFloat(low);
                used += 1;
                rest /= two_pow_64;
            }
            level.rns_tool.base_q.decompose(coeffu);
            self.fillRepeatedDecomposed(destination.data, coeff_count, coeff_modulus_size, coeffu, is_negative, level);
        }

        destination.parms_id = parms_id;
        destination.scale = scale;
    }

    /// Encodes an integer with scale 1.0, repeated across all slots (SEAL's
    /// `int64_t` overload). Handles `minInt(i64)` correctly via magnitude.
    pub fn encodeInt64(
        self: *const CkksEncoder,
        value: i64,
        parms_id: context.ParmsId,
        destination: *plaintext.Plaintext,
    ) errors.Error!void {
        const level = self.ctx.getContextData(parms_id) orelse return error.InvalidArgument;
        const coeff_modulus_size = level.params.coeff_modulus.len;
        const coeff_count = level.params.poly_modulus_degree;

        const magnitude: u64 = if (value < 0) 0 -% @as(u64, @bitCast(value)) else @as(u64, @bitCast(value));

        const coeff_bit_count = uint.bitLength(magnitude) + 2;
        if (coeff_bit_count >= level.total_coeff_modulus_bit_count) {
            return error.InvalidArgument;
        }

        destination.parms_id = context.parms_id_zero;
        try destination.resize(coeff_count * coeff_modulus_size);

        const is_negative = value < 0;
        self.fillRepeated(destination.data, coeff_count, coeff_modulus_size, &.{magnitude}, is_negative, level);

        destination.parms_id = parms_id;
        destination.scale = 1.0;
    }

    /// Decodes an NTT-form plaintext into `slots` complex values. Mirrors
    /// SEAL `CKKSEncoder::decode_internal`; `destination.len` must be
    /// `slotCount()`.
    pub fn decode(self: *const CkksEncoder, plain: *const plaintext.Plaintext, destination: []Complex) errors.Error!void {
        if (destination.len != self.slots) return error.InvalidArgument;
        if (!plain.isNttForm()) return error.InvalidArgument;
        const level = self.ctx.getContextData(plain.parms_id) orelse return error.InvalidArgument;

        const coeff_modulus_size = level.params.coeff_modulus.len;
        const coeff_count = level.params.poly_modulus_degree;
        const ntt_tables = level.ntt_tables;

        // Scale must be positive, normal, and within the modulus bounds.
        if (!std.math.isNormal(plain.scale) or plain.scale <= 0 or
            @as(i32, @intFromFloat(@log2(plain.scale))) >= @as(i32, @intCast(level.total_coeff_modulus_bit_count)))
        {
            return error.InvalidArgument;
        }

        const logn = std.math.log2_int(usize, coeff_count);
        const inv_scale = 1.0 / plain.scale;

        const plain_copy = try self.allocator.alloc(u64, plain.coeff_count);
        defer self.allocator.free(plain_copy);
        @memcpy(plain_copy, plain.data[0..plain.coeff_count]);

        // Transform each polynomial out of the NTT domain.
        for (0..coeff_modulus_size) |i| {
            ntt.inverse(&ntt_tables[i], plain_copy[i * coeff_count ..][0..coeff_count]);
        }

        // CRT-compose into multi-precision coefficients, [N][limb_count].
        const limbs = level.rns_tool.base_q.limb_count;
        const composed = try self.allocator.alloc(u64, coeff_count * limbs);
        defer self.allocator.free(composed);
        level.rns_tool.base_q.composeArray(plain_copy, composed, coeff_count);

        // Repack into the SEAL layout [N][coeff_modulus_size] (zero high
        // limbs) so the threshold comparison and accumulation mirror SEAL.
        const wide = try self.allocator.alloc(u64, coeff_count * coeff_modulus_size);
        defer self.allocator.free(wide);
        @memset(wide, 0);
        for (0..coeff_count) |c| {
            @memcpy(wide[c * coeff_modulus_size ..][0..limbs], composed[c * limbs ..][0..limbs]);
        }

        const res = try self.allocator.alloc(Complex, coeff_count);
        defer self.allocator.free(res);
        @memset(res, .{ .re = 0, .im = 0 });
        const threshold = level.upper_half_threshold;
        const decryption_modulus = level.total_coeff_modulus;
        for (0..coeff_count) |i| {
            const coefficient = wide[i * coeff_modulus_size ..][0..coeff_modulus_size];
            if (uint.cmpLimbs(coefficient, threshold) >= 0) {
                // Upper half: subtract prod(q) with per-limb borrow tracking,
                // accumulating the negative representative limb by limb.
                var scaled_two_pow_64 = inv_scale;
                for (0..coeff_modulus_size) |j| {
                    if (coefficient[j] > decryption_modulus[j]) {
                        const diff = coefficient[j] - decryption_modulus[j];
                        const addend = @as(f64, @floatFromInt(diff)) * scaled_two_pow_64;
                        res[i] = addComplex(res[i], .{ .re = addend, .im = 0 });
                    } else {
                        const diff = decryption_modulus[j] - coefficient[j];
                        const subend = @as(f64, @floatFromInt(diff)) * scaled_two_pow_64;
                        res[i] = subComplex(res[i], .{ .re = subend, .im = 0 });
                    }
                    scaled_two_pow_64 *= two_pow_64;
                }
            } else {
                var scaled_two_pow_64 = inv_scale;
                for (0..coeff_modulus_size) |j| {
                    if (coefficient[j] != 0) {
                        const addend = @as(f64, @floatFromInt(coefficient[j])) * scaled_two_pow_64;
                        res[i] = addComplex(res[i], .{ .re = addend, .im = 0 });
                    }
                    scaled_two_pow_64 *= two_pow_64;
                }
            }
        }

        ckks_fft.transformToRev(res, @intCast(logn), self.root_powers, null);

        for (0..self.slots) |i| {
            destination[i] = res[self.matrix_reps_index_map[i]];
        }
    }

    fn validatedLevel(
        self: *const CkksEncoder,
        parms_id: context.ParmsId,
        scale: f64,
    ) errors.Error!*const context.ContextData {
        const level = self.ctx.getContextData(parms_id) orelse return error.InvalidArgument;
        if (level.params.coeff_modulus.len * level.params.poly_modulus_degree > std.math.maxInt(usize) / 8) {
            return error.InvalidArgument;
        }
        if (!std.math.isNormal(scale) or scale <= 0 or
            @as(i32, @intFromFloat(@log2(scale))) + 1 >= @as(i32, @intCast(level.total_coeff_modulus_bit_count)))
        {
            return error.InvalidArgument;
        }
        return level;
    }

    fn writeCoeffRepeated(
        self: *const CkksEncoder,
        data: []u64,
        coeff_count: usize,
        coeff_modulus_size: usize,
        i: usize,
        coeffu: u64,
        is_negative: bool,
        level: *const context.ContextData,
    ) void {
        _ = self;
        for (0..coeff_modulus_size) |j| {
            const q = level.params.coeff_modulus[j].value;
            const residue = mod_arith.barrettReduce64(coeffu, q);
            data[i + (j * coeff_count)] = if (is_negative)
                (if (residue == 0) 0 else q - residue)
            else
                residue;
        }
    }

    fn writeCoeffRepeated128(
        self: *const CkksEncoder,
        data: []u64,
        coeff_count: usize,
        coeff_modulus_size: usize,
        i: usize,
        coeffu: *const [2]u64,
        is_negative: bool,
        level: *const context.ContextData,
    ) void {
        _ = self;
        for (0..coeff_modulus_size) |j| {
            const q = level.params.coeff_modulus[j].value;
            const residue = mod_arith.barrettReduce128(coeffu[0], coeffu[1], q);
            data[i + (j * coeff_count)] = if (is_negative)
                (if (residue == 0) 0 else q - residue)
            else
                residue;
        }
    }

    fn fillRepeated(
        self: *const CkksEncoder,
        data: []u64,
        coeff_count: usize,
        coeff_modulus_size: usize,
        coeffu: []const u64,
        is_negative: bool,
        level: *const context.ContextData,
    ) void {
        _ = self;
        for (0..coeff_modulus_size) |j| {
            const q = level.params.coeff_modulus[j].value;
            var residue: u64 = 0;
            if (coeffu.len == 1) {
                residue = mod_arith.barrettReduce64(coeffu[0], q);
            } else {
                // Two-limb case (SEAL `barrett_reduce_128`).
                residue = mod_arith.barrettReduce128(coeffu[0], coeffu[1], q);
            }
            if (is_negative) residue = if (residue == 0) 0 else q - residue;
            const row = data[j * coeff_count ..][0..coeff_count];
            @memset(row, residue);
        }
    }

    fn fillRepeatedDecomposed(
        self: *const CkksEncoder,
        data: []u64,
        coeff_count: usize,
        coeff_modulus_size: usize,
        coeffu: []const u64,
        is_negative: bool,
        level: *const context.ContextData,
    ) void {
        _ = self;
        for (0..coeff_modulus_size) |j| {
            const q = level.params.coeff_modulus[j].value;
            var residue = coeffu[j];
            if (is_negative) residue = if (residue == 0) 0 else q - residue;
            const row = data[j * coeff_count ..][0..coeff_count];
            @memset(row, residue);
        }
    }
};

fn isFiniteComplex(value: Complex) bool {
    return std.math.isFinite(value.re) and std.math.isFinite(value.im);
}

/// SEAL `is_safe_uint64_cast`: finite, non-negative, below 2^64.
fn isSafeUint64Cast(x: f64) bool {
    return std.math.isFinite(x) and x >= 0.0 and x < two_pow_64;
}

/// SEAL `safe_ceil_log2_int`: ceil(log2(x)) for finite positive x.
fn safeCeilLog2Int(x: f64) usize {
    std.debug.assert(std.math.isFinite(x) and x > 0.0);
    return @intFromFloat(@ceil(@log2(x)));
}

fn addComplex(a: Complex, b: Complex) Complex {
    return .{ .re = a.re + b.re, .im = a.im + b.im };
}

fn subComplex(a: Complex, b: Complex) Complex {
    return .{ .re = a.re - b.re, .im = a.im - b.im };
}
