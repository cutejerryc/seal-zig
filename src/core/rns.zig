//! RNS bases and SEAL-compatible base conversion.
//!
//! A base is an ordered tuple of pairwise coprime moduli `q_i`; an RNS
//! polynomial stores its coefficient vectors modulus-major. `RnsBase`
//! precomputes the product `q = prod q_i`, the punctured products `q/q_i`, and
//! `(q/q_i)^-1 mod q_i`, exactly as SEAL `RNSBase`.
//!
//! `BaseConverter.fastConvert` mirrors SEAL `BaseConverter::fast_convert`:
//!   out_j = sum_i [in_i * (q/q_i)^-1]_{q_i} * [(q/q_i)]_{p_j} mod p_j.
//! This is an *approximate* conversion. The reconstructed value is
//! `x + k*q` for a small `k`, not `x mod p_j`; BFV's RNSTool performs the
//! correction with `fastFloor`/`smMrq`. Tests compare against that exact
//! formula, not against a plain CRT reduction.

const std = @import("std");
const errors = @import("../errors.zig");
const limits = @import("../limits.zig");
const uint = @import("uint.zig");
const mod_arith = @import("mod_arith.zig");
const views = @import("views.zig");

const max_dim = limits.max_coeff_mod_count + 4;

pub const RnsBase = struct {
    allocator: std.mem.Allocator,
    moduli: []u64,
    base_prod: []u64,
    /// `base_size * limb_count`, row `i` is `prod_{j != i} q_j`.
    punctured_prods: []u64,
    inv_punctured_prod_mod: []u64,
    limb_count: usize,
    prod_limbs: usize,

    pub fn init(allocator: std.mem.Allocator, moduli: []const u64) errors.Error!RnsBase {
        if (moduli.len == 0) return error.InvalidArgument;

        var total_bits: usize = 0;
        for (moduli, 0..) |q, i| {
            if (q < 2 or q >> @intCast(limits.max_mod_bits) != 0) return error.InvalidArgument;
            for (moduli[0..i]) |prev| {
                if (gcd(q, prev) != 1) return error.InvalidArgument;
            }
            total_bits += uint.bitLength(q);
        }
        const limb_count = @max(@as(usize, 1), (total_bits + 63) / 64);

        const owned_moduli = try allocator.dupe(u64, moduli);
        errdefer allocator.free(owned_moduli);
        const base_prod = try allocator.alloc(u64, limb_count);
        errdefer allocator.free(base_prod);
        const punctured_prods = try allocator.alloc(u64, moduli.len * limb_count);
        errdefer allocator.free(punctured_prods);
        const inv_punctured_prod_mod = try allocator.alloc(u64, moduli.len);
        errdefer allocator.free(inv_punctured_prod_mod);

        @memset(base_prod, 0);
        base_prod[0] = 1;
        var prod_limbs: usize = 1;
        for (owned_moduli) |q| {
            prod_limbs = mulProdByU64(base_prod, prod_limbs, q);
        }

        var rem: [1]u64 = undefined;
        for (owned_moduli, 0..) |q, i| {
            const row = punctured_prods[i * limb_count ..][0..limb_count];
            try uint.divModLimbs(row, &rem, base_prod, &.{q});
            const value = moduloLimbs(row, q);
            inv_punctured_prod_mod[i] = mod_arith.tryInvert(value, q) orelse
                return error.InvalidArgument;
        }

        return .{
            .allocator = allocator,
            .moduli = owned_moduli,
            .base_prod = base_prod,
            .punctured_prods = punctured_prods,
            .inv_punctured_prod_mod = inv_punctured_prod_mod,
            .limb_count = limb_count,
            .prod_limbs = prod_limbs,
        };
    }

    pub fn deinit(self: *RnsBase) void {
        self.allocator.free(self.moduli);
        self.allocator.free(self.base_prod);
        self.allocator.free(self.punctured_prods);
        self.allocator.free(self.inv_punctured_prod_mod);
        self.* = undefined;
    }

    pub fn size(self: *const RnsBase) usize {
        return self.moduli.len;
    }

    pub fn at(self: *const RnsBase, index: usize) u64 {
        return self.moduli[index];
    }

    pub fn puncturedProd(self: *const RnsBase, index: usize) []const u64 {
        std.debug.assert(index < self.moduli.len);
        return self.punctured_prods[index * self.limb_count ..][0..self.limb_count];
    }

    pub fn invPuncturedProdMod(self: *const RnsBase, index: usize) u64 {
        return self.inv_punctured_prod_mod[index];
    }

    pub fn baseProdModulo(self: *const RnsBase, modulus: u64) u64 {
        return moduloLimbs(self.base_prod, modulus);
    }

    pub fn bitCount(self: *const RnsBase) usize {
        var i = self.prod_limbs;
        while (i > 0) {
            i -= 1;
            if (self.base_prod[i] != 0) {
                return i * 64 + uint.bitLength(self.base_prod[i]);
            }
        }
        return 0;
    }

    pub fn hasModulus(self: *const RnsBase, modulus: u64) bool {
        for (self.moduli) |q| if (q == modulus) return true;
        return false;
    }

    /// A base with no moduli. Only useful as an inert placeholder (its
    /// `deinit` is a no-op); CKKS builds an `RnsTool` without the BEHZ bases.
    pub fn empty(allocator: std.mem.Allocator) RnsBase {
        return .{
            .allocator = allocator,
            .moduli = &.{},
            .base_prod = &.{},
            .punctured_prods = &.{},
            .inv_punctured_prod_mod = &.{},
            .limb_count = 0,
            .prod_limbs = 0,
        };
    }

    /// SEAL `RNSBase::decompose`: reads the little-endian multi-precision
    /// integer in `value[0..limb_count]` and overwrites `value[0..size]` with
    /// its residue modulo each base element. Requires
    /// `value.len >= max(size, limb_count)`; a single-element base is a no-op.
    pub fn decompose(self: *const RnsBase, value: []u64) void {
        std.debug.assert(value.len >= self.moduli.len);
        std.debug.assert(value.len >= self.limb_count);
        if (self.moduli.len <= 1) return;

        var scratch: [64]u64 = undefined;
        const limbs = self.limb_count;
        std.debug.assert(limbs <= scratch.len);
        @memcpy(scratch[0..limbs], value[0..limbs]);
        for (self.moduli, 0..) |q, i| {
            value[i] = moduloLimbs(scratch[0..limbs], q);
        }
    }

    /// SEAL `RNSBase::compose_array` for a coefficient-major output: `input`
    /// holds `count` integers in RNS form (`size` residues per integer,
    /// modulus-major), `output` receives `count` little-endian multi-precision
    /// integers of `limb_count` limbs each, reduced modulo `prod(q)`.
    pub fn composeArray(self: *const RnsBase, input: []const u64, output: []u64, count: usize) void {
        const base_size = self.moduli.len;
        const limbs = self.limb_count;
        std.debug.assert(input.len >= base_size * count);
        std.debug.assert(output.len >= count * limbs);
        std.debug.assert(limbs <= max_dim);
        if (base_size == 0) return;
        if (base_size == 1) {
            for (0..count) |c| {
                @memset(output[c * limbs ..][0..limbs], 0);
                output[c * limbs] = input[c];
            }
            return;
        }

        var acc: [max_dim]u64 = undefined;
        var term: [max_dim]u64 = undefined;
        for (0..count) |c| {
            @memset(acc[0..limbs], 0);
            for (0..base_size) |j| {
                const residue = input[j * count + c];
                if (residue == 0) continue;
                // term = (q / q_j) * (residue * (q / q_j)^-1 mod q_j); this is
                // below prod(q), so it fits in `limbs` limbs.
                const product = mod_arith.multiplyMod(residue, self.inv_punctured_prod_mod[j], self.moduli[j]);
                @memset(term[0..limbs], 0);
                var carry: u64 = 0;
                for (0..limbs) |k| {
                    const wide = @as(u128, self.punctured_prods[j * limbs + k]) * product + carry;
                    term[k] = @truncate(wide);
                    carry = @truncate(wide >> 64);
                }
                std.debug.assert(carry == 0);

                _ = uint.addLimbs(acc[0..limbs], acc[0..limbs], term[0..limbs]);
                if (uint.cmpLimbs(acc[0..limbs], self.base_prod[0..limbs]) >= 0) {
                    _ = uint.subLimbs(acc[0..limbs], acc[0..limbs], self.base_prod[0..limbs]);
                }
            }
            @memcpy(output[c * limbs ..][0..limbs], acc[0..limbs]);
        }
    }
};

fn mulProdByU64(prod: []u64, used: usize, factor: u64) usize {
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

/// Interprets little-endian limbs as a non-negative integer modulo `modulus`.
pub fn moduloLimbs(limbs: []const u64, modulus: u64) u64 {
    std.debug.assert(modulus > 0);
    var result: u64 = 0;
    var i = limbs.len;
    while (i > 0) {
        i -= 1;
        const acc = (@as(u128, result) << 64) | limbs[i];
        result = @intCast(acc % modulus);
    }
    return result;
}

pub const BaseConverter = struct {
    allocator: std.mem.Allocator,
    /// Shallow copies: the two bases own their memory and must outlive this
    /// converter. `deinit` does not free them.
    ibase: RnsBase,
    obase: RnsBase,
    /// Row `j` holds `[scale_j * (q/q_i)]_{p_j}` for all `i`.
    matrix: []u64,
    /// `a_i * (q/q_i)^-1 mod q_i`, with optional input scale `a_i`.
    scaled_inv: []u64,

    /// A converter over two empty bases. Only useful as an inert placeholder
    /// for `RnsTool` builds that skip the BEHZ machinery (CKKS).
    pub fn empty(allocator: std.mem.Allocator) BaseConverter {
        return .{
            .allocator = allocator,
            .ibase = RnsBase.empty(allocator),
            .obase = RnsBase.empty(allocator),
            .matrix = &.{},
            .scaled_inv = &.{},
        };
    }

    pub fn init(allocator: std.mem.Allocator, ibase: RnsBase, obase: RnsBase) errors.Error!BaseConverter {
        return initScaled(allocator, ibase, obase, null, null);
    }

    /// SEAL's scaled BaseConverter constructor. Scales are per-modulus
    /// factors; null means all ones.
    pub fn initScaled(
        allocator: std.mem.Allocator,
        ibase: RnsBase,
        obase: RnsBase,
        ibase_scale: ?[]const u64,
        obase_scale: ?[]const u64,
    ) errors.Error!BaseConverter {
        const in_size = ibase.size();
        const out_size = obase.size();
        if (ibase_scale) |scale| {
            if (scale.len != in_size) return error.InvalidArgument;
        }
        if (obase_scale) |scale| {
            if (scale.len != out_size) return error.InvalidArgument;
        }

        const matrix = try allocator.alloc(u64, in_size * out_size);
        errdefer allocator.free(matrix);
        for (0..out_size) |j| {
            const p = obase.at(j);
            const out_scale = if (obase_scale) |scale| scale[j] % p else 1;
            for (0..in_size) |i| {
                const base_entry = moduloLimbs(ibase.puncturedProd(i), p);
                matrix[j * in_size + i] = mod_arith.multiplyMod(base_entry, out_scale, p);
            }
        }

        const scaled_inv = try allocator.alloc(u64, in_size);
        errdefer allocator.free(scaled_inv);
        for (0..in_size) |i| {
            const q = ibase.at(i);
            const inv = ibase.invPuncturedProdMod(i);
            scaled_inv[i] = if (ibase_scale) |scale|
                mod_arith.multiplyMod(inv, scale[i] % q, q)
            else
                inv;
        }

        if (in_size > max_dim) return error.InvalidArgument;

        return .{
            .allocator = allocator,
            .ibase = ibase,
            .obase = obase,
            .matrix = matrix,
            .scaled_inv = scaled_inv,
        };
    }

    pub fn deinit(self: *BaseConverter) void {
        self.allocator.free(self.matrix);
        self.allocator.free(self.scaled_inv);
        self.* = undefined;
    }

    /// Computes the first conversion row for one coefficient:
    /// `out[i] = in_i * a_i * (q/q_i)^-1 mod q_i`. RNSTool feeds these values
    /// into its correction steps.
    pub fn firstStep(self: *const BaseConverter, input: views.RnsView, c: usize, out: []u64) void {
        const in_size = self.ibase.size();
        std.debug.assert(input.base_size == in_size);
        std.debug.assert(c < input.degree);
        std.debug.assert(out.len >= in_size);
        for (0..in_size) |i| {
            out[i] = mod_arith.multiplyMod(
                input.data[i * input.degree + c],
                self.scaled_inv[i],
                self.ibase.at(i),
            );
        }
    }

    /// SEAL `fast_convert`: approximate conversion from `input`'s base to
    /// `output`'s base. See the module comment for the exact formula.
    pub fn fastConvert(self: *const BaseConverter, input: views.RnsView, output: views.RnsView) void {
        const in_size = self.ibase.size();
        const out_size = self.obase.size();
        std.debug.assert(input.base_size == in_size);
        std.debug.assert(output.base_size == out_size);
        std.debug.assert(input.degree == output.degree);

        var first: [max_dim]u64 = undefined;
        for (0..input.degree) |c| {
            self.firstStep(input, c, first[0..in_size]);
            for (0..out_size) |j| {
                const p = self.obase.at(j);
                const row = self.matrix[j * in_size ..][0..in_size];
                var acc: u64 = 0;
                for (row, first[0..in_size]) |coefficient, value| {
                    acc = mod_arith.addMod(acc, mod_arith.multiplyMod(value, coefficient, p), p);
                }
                output.data[j * output.degree + c] = acc;
            }
        }
    }
};

test "RnsBase CRT data" {
    const allocator = std.testing.allocator;
    var base = try RnsBase.init(allocator, &.{ 3, 5 });
    defer base.deinit();

    try std.testing.expectEqual(@as(usize, 2), base.size());
    try std.testing.expectEqual(@as(u64, 15), base.base_prod[0]);
    try std.testing.expectEqualSlices(u64, &.{5}, base.puncturedProd(0));
    try std.testing.expectEqualSlices(u64, &.{3}, base.puncturedProd(1));
    try std.testing.expectEqual(@as(u64, 2), base.invPuncturedProdMod(0));
    try std.testing.expectEqual(@as(u64, 2), base.invPuncturedProdMod(1));
    try std.testing.expectEqual(@as(usize, 4), base.bitCount());
    try std.testing.expectEqual(@as(u64, 0), base.baseProdModulo(3));
    try std.testing.expectEqual(@as(u64, 0), base.baseProdModulo(5));
}

test "RnsBase handles multi-limb products" {
    const allocator = std.testing.allocator;
    const q0: u64 = 2305843009213693921;
    const q1: u64 = 2305843009213693951;
    var base = try RnsBase.init(allocator, &.{ q0, q1 });
    defer base.deinit();

    const expected: u128 = @as(u128, q0) * q1;
    const actual = @as(u128, base.base_prod[0]) | (@as(u128, base.base_prod[1]) << 64);
    try std.testing.expectEqual(@as(usize, 2), base.limb_count);
    try std.testing.expectEqual(expected, actual);
    try std.testing.expectEqualSlices(u64, &.{ q1, 0 }, base.puncturedProd(0));
    try std.testing.expectEqualSlices(u64, &.{ q0, 0 }, base.puncturedProd(1));
    try std.testing.expectEqual(@as(usize, 122), base.bitCount());

    // q1 = q0 + 30, so q1 mod q0 = 30 and q0 mod q1 = q0.
    try std.testing.expectEqual(@as(u64, 30), moduloLimbs(base.puncturedProd(0), q0));
    try std.testing.expectEqual(q0, moduloLimbs(base.puncturedProd(1), q1));
    try std.testing.expectEqual(
        @as(u64, 1),
        mod_arith.multiplyMod(@as(u64, 30), base.invPuncturedProdMod(0), q0),
    );
}

test "base conversion matches the SEAL fast-convert formula" {
    const allocator = std.testing.allocator;
    var ibase = try RnsBase.init(allocator, &.{ 3, 5 });
    defer ibase.deinit();
    var obase = try RnsBase.init(allocator, &.{ 7, 11 });
    defer obase.deinit();
    var conv = try BaseConverter.init(allocator, ibase, obase);
    defer conv.deinit();

    // x ≡ 1 mod 3, x ≡ 2 mod 5. The fast sum is 22 = 7 + 15, so the output is
    // 22 mod 7 = 1, 22 mod 11 = 0. A plain CRT reduction would be (0, 7), but
    // SEAL's fast_convert deliberately leaves the q-multiple for RNSTool.
    var in_data: [2 * 4]u64 = undefined;
    var out_data: [2 * 4]u64 = undefined;
    for (0..4) |i| {
        in_data[i] = 1;
        in_data[4 + i] = 2;
    }
    const in = try views.RnsView.init(&in_data, 4);
    const out = try views.RnsView.init(&out_data, 4);
    conv.fastConvert(in, out);

    for (0..4) |i| {
        try std.testing.expectEqual(@as(u64, 1), out_data[i]);
        try std.testing.expectEqual(@as(u64, 0), out_data[4 + i]);
    }
}

test "scaled base conversion" {
    const allocator = std.testing.allocator;
    var ibase = try RnsBase.init(allocator, &.{ 3, 5 });
    defer ibase.deinit();
    var obase = try RnsBase.init(allocator, &.{ 7, 11 });
    defer obase.deinit();
    var conv = try BaseConverter.initScaled(
        allocator,
        ibase,
        obase,
        &.{ 2, 3 },
        &.{ 5, 6 },
    );
    defer conv.deinit();

    var in_data: [2 * 4]u64 = undefined;
    var out_data: [2 * 4]u64 = undefined;
    for (0..4) |i| {
        in_data[i] = 1;
        in_data[4 + i] = 2;
    }
    const in = try views.RnsView.init(&in_data, 4);
    const out = try views.RnsView.init(&out_data, 4);
    conv.fastConvert(in, out);

    // t = [1*2*2 mod 3, 2*3*2 mod 5] = [1, 2]
    // out_0 = 1*5*5 + 2*3*5 = 55 mod 7 = 6
    // out_1 = 1*5*6 + 2*3*6 = 66 mod 11 = 0
    for (0..4) |i| {
        try std.testing.expectEqual(@as(u64, 6), out_data[i]);
        try std.testing.expectEqual(@as(u64, 0), out_data[4 + i]);
    }
}

test "fast conversion agrees with the u128 reference at N=2048" {
    const allocator = std.testing.allocator;
    var ibase = try RnsBase.init(allocator, &.{ 12289, 40961 });
    defer ibase.deinit();
    var obase = try RnsBase.init(allocator, &.{ 65537, 114689 });
    defer obase.deinit();
    var conv = try BaseConverter.init(allocator, ibase, obase);
    defer conv.deinit();

    const degree = 2048;
    const in_data = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(in_data);
    const out_data = try allocator.alloc(u64, 2 * degree);
    defer allocator.free(out_data);

    var rng: u64 = 0x123456789abcdef;
    for (0..degree) |c| {
        rng = rng *% 6364136223846793005 +% 1442695040888963407;
        in_data[c] = rng % 12289;
        rng = rng *% 6364136223846793005 +% 1442695040888963407;
        in_data[degree + c] = rng % 40961;
    }

    const in = try views.RnsView.init(in_data, degree);
    const out = try views.RnsView.init(out_data, degree);
    conv.fastConvert(in, out);

    for (0..degree) |c| {
        const t0: u64 = @intCast((@as(u128, in_data[c]) * ibase.invPuncturedProdMod(0)) % 12289);
        const t1: u64 = @intCast((@as(u128, in_data[degree + c]) * ibase.invPuncturedProdMod(1)) % 40961);
        const y = @as(u128, t0) * 40961 + @as(u128, t1) * 12289;
        try std.testing.expectEqual(@as(u64, @intCast(y % 65537)), out_data[c]);
        try std.testing.expectEqual(@as(u64, @intCast(y % 114689)), out_data[degree + c]);
    }
}

test "decompose matches residues and composeArray inverts it" {
    const allocator = std.testing.allocator;
    var base = try RnsBase.init(allocator, &.{ 12289, 40961, 65537 });
    defer base.deinit();

    const limbs = base.limb_count;
    var value: [max_dim]u64 = @splat(0);
    const x: u128 = 489_489_386_717;
    value[0] = @truncate(x);
    value[1] = @truncate(x >> 64);

    // Keep the original integer: `decompose` overwrites `value` in place.
    var original: [max_dim]u64 = @splat(0);
    @memcpy(original[0..limbs], value[0..limbs]);

    base.decompose(value[0..]);

    const expected: [3]u64 = .{
        @intCast(x % 12289),
        @intCast(x % 40961),
        @intCast(x % 65537),
    };
    try std.testing.expectEqualSlices(u64, &expected, value[0..3]);

    const count = 5;
    const input = try allocator.alloc(u64, 3 * count);
    defer allocator.free(input);
    const output = try allocator.alloc(u64, count * limbs);
    defer allocator.free(output);
    for (0..count) |c| {
        for (0..3) |j| {
            input[j * count + c] = if (c == 0) expected[j] else @mod(c * 977 + j * 61, base.at(j));
        }
    }
    base.composeArray(input, output, count);
    try std.testing.expectEqual(@as(usize, limbs), base.limb_count);
    try std.testing.expectEqualSlices(u64, original[0..limbs], output[0..limbs]);
    // Every other coefficient must rebuild its own integer.
    for (1..count) |c| {
        var rebuilt: u128 = 0;
        for (0..limbs) |k| {
            rebuilt |= @as(u128, output[c * limbs + k]) << @intCast(64 * k);
        }
        for (0..3) |j| {
            try std.testing.expectEqual(
                @as(u64, @intCast(rebuilt % base.at(j))),
                input[j * count + c],
            );
        }
    }
}

test "composeArray single-modulus base copies residues" {
    const allocator = std.testing.allocator;
    var base = try RnsBase.init(allocator, &.{65537});
    defer base.deinit();

    const input = [_]u64{ 1, 65536, 12345 };
    var output: [3]u64 = undefined;
    base.composeArray(&input, &output, 3);
    try std.testing.expectEqualSlices(u64, &input, &output);
}
