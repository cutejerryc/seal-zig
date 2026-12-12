//! SEAL-compatible `Ciphertext`: an RNS polynomial tuple at one context level.
//!
//! Serialization matches `Ciphertext::save_members` in SEAL 4.7.3:
//! header + parms_id (4 x u64) + is_ntt_form (1 byte) + size + poly degree +
//! coeff modulus size + f64 scale + correction factor + DynArray<u64>.
//!
//! P1 supports only unseeded ciphertexts. Seeded ciphertexts use a compact
//! single-polynomial representation followed by a PRNG info object; detecting
//! that representation is supported, expanding it is deferred to P2.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const hash = @import("hash.zig");
const serialization = @import("serialization.zig");
const context = @import("context.zig");

const seed_marker: u64 = std.math.maxInt(u64);
/// `UniformRandomGeneratorInfo::SaveSize(none)` in SEAL 4.7.3.
const prng_info_size: usize = limits.seal_header_size + 1 + limits.prng_seed_byte_count;

pub const Ciphertext = struct {
    allocator: std.mem.Allocator,
    parms_id: hash.ParmsId = context.parms_id_zero,
    is_ntt_form: bool = false,
    scale: f64 = 1.0,
    correction_factor: u64 = 1,
    size: usize = 0,
    poly_modulus_degree: usize = 0,
    coeff_modulus_size: usize = 0,
    data: []u64,

    pub fn init(allocator: std.mem.Allocator) errors.Error!Ciphertext {
        return .{
            .allocator = allocator,
            .data = try allocator.alloc(u64, 0),
        };
    }

    pub fn deinit(self: *Ciphertext) void {
        self.allocator.free(self.data);
        self.* = undefined;
    }

    pub fn clone(self: *const Ciphertext, allocator: std.mem.Allocator) errors.Error!Ciphertext {
        return .{
            .allocator = allocator,
            .parms_id = self.parms_id,
            .is_ntt_form = self.is_ntt_form,
            .scale = self.scale,
            .correction_factor = self.correction_factor,
            .size = self.size,
            .poly_modulus_degree = self.poly_modulus_degree,
            .coeff_modulus_size = self.coeff_modulus_size,
            .data = try allocator.dupe(u64, self.data),
        };
    }

    pub fn totalCoeffCount(self: *const Ciphertext) usize {
        return self.size * self.poly_modulus_degree * self.coeff_modulus_size;
    }

    /// Returns the `index`-th polynomial. Each polynomial is stored in
    /// modulus-major order, matching SEAL's `data(index)`.
    pub fn poly(self: *Ciphertext, index: usize) []u64 {
        std.debug.assert(index < self.size);
        const stride = self.poly_modulus_degree * self.coeff_modulus_size;
        std.debug.assert(self.data.len >= self.size * stride);
        return self.data[index * stride ..][0..stride];
    }

    pub fn polyConst(self: *const Ciphertext, index: usize) []const u64 {
        std.debug.assert(index < self.size);
        const stride = self.poly_modulus_degree * self.coeff_modulus_size;
        std.debug.assert(self.data.len >= self.size * stride);
        return self.data[index * stride ..][0..stride];
    }

    /// P1 has no separate capacity field, so reserving is equivalent to
    /// resizing to `size_capacity`; `size` becomes `size_capacity`.
    pub fn reserve(
        self: *Ciphertext,
        ctx: *const context.SealContext,
        parms_id: hash.ParmsId,
        size_capacity: usize,
    ) errors.Error!void {
        try self.resize(ctx, parms_id, size_capacity);
    }

    pub fn resize(
        self: *Ciphertext,
        ctx: *const context.SealContext,
        parms_id: hash.ParmsId,
        size: usize,
    ) errors.Error!void {
        if (!ctx.parametersSet() or size < limits.min_ciphertext_size or size > limits.max_ciphertext_size) {
            return error.InvalidArgument;
        }
        const level = ctx.getContextData(parms_id) orelse return error.InvalidArgument;
        const degree = level.params.poly_modulus_degree;
        const cms = level.params.coeff_modulus.len;
        if (degree == 0 or cms == 0) return error.InvalidArgument;

        try self.resizeWithShape(size, degree, cms);
        self.parms_id = level.parms_id;
    }

    /// Resizes to `size` polynomials of `degree` x `cms` words, zero-filling
    /// without touching the metadata.
    pub fn resizeWithShape(self: *Ciphertext, size: usize, degree: usize, cms: usize) errors.Error!void {
        const total = std.math.mul(usize, size, degree) catch return error.InvalidArgument;
        const total_words = std.math.mul(usize, total, cms) catch return error.InvalidArgument;

        if (total_words != self.data.len) {
            const new_data = try self.allocator.alloc(u64, total_words);
            @memset(new_data, 0);
            if (self.data.len != 0) {
                @memcpy(new_data[0..@min(self.data.len, total_words)], self.data[0..@min(self.data.len, total_words)]);
            }
            self.allocator.free(self.data);
            self.data = new_data;
        }

        self.size = size;
        self.poly_modulus_degree = degree;
        self.coeff_modulus_size = cms;
    }

    pub fn release(self: *Ciphertext) void {
        self.allocator.free(self.data);
        self.data = self.allocator.alloc(u64, 0) catch unreachable;
        self.parms_id = context.parms_id_zero;
        self.is_ntt_form = false;
        self.scale = 1.0;
        self.correction_factor = 1;
        self.size = 0;
        self.poly_modulus_degree = 0;
        self.coeff_modulus_size = 0;
    }

    /// True when the in-memory buffer is in SEAL's compact seeded form.
    pub fn hasSeedMarker(self: *const Ciphertext) bool {
        if (self.size != 2 or self.coeff_modulus_size == 0 or self.poly_modulus_degree == 0) return false;
        const half = self.poly_modulus_degree * self.coeff_modulus_size;
        if (half < (prng_info_size + 7) / 8 + 1) return false;
        return self.data.len >= 2 * half and self.data[half] == seed_marker;
    }

    pub fn saveSize(self: *const Ciphertext) usize {
        std.debug.assert(self.data.len == self.totalCoeffCount());
        return limits.seal_header_size +
            32 + 1 + 8 + 8 + 8 + 8 + 8 +
            limits.seal_header_size + 8 + self.data.len * 8;
    }

    pub fn save(self: *const Ciphertext, writer: *serialization.Writer) errors.Error!void {
        std.debug.assert(self.data.len == self.totalCoeffCount());
        try serialization.writeHeader(writer, .{
            .version_minor = if (self.is_ntt_form) 1 else 0,
            .size = self.saveSize(),
        });
        try self.saveMembers(writer);
    }

    /// The serialized payload without the top-level header, as used by
    /// SEAL's `PublicKey` and `KSwitchKeys` wrappers.
    pub fn saveMembers(self: *const Ciphertext, writer: *serialization.Writer) errors.Error!void {
        std.debug.assert(self.data.len == self.totalCoeffCount());
        for (self.parms_id) |word| try writer.writeU64(word);
        try writer.writeU8(@intFromBool(self.is_ntt_form));
        try writer.writeU64(self.size);
        try writer.writeU64(self.poly_modulus_degree);
        try writer.writeU64(self.coeff_modulus_size);
        try writer.writeF64(self.scale);
        try writer.writeU64(self.correction_factor);
        try serialization.writeDynArrayU64(writer, self.data);
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!Ciphertext {
        var reader = serialization.Reader.init(bytes);
        const result = try loadFromReader(allocator, ctx, &reader);
        if (reader.remaining() != 0) {
            var copy = result;
            copy.deinit();
            return error.InvalidArgument;
        }
        return result;
    }

    pub fn loadFromReader(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        reader: *serialization.Reader,
    ) errors.Error!Ciphertext {
        if (!ctx.parametersSet()) return error.InvalidArgument;
        const header = try serialization.readHeader(reader);

        var id: hash.ParmsId = undefined;
        for (&id) |*word| word.* = try reader.readU64();
        const is_ntt_byte = try reader.readU8();
        if (is_ntt_byte > 1) return error.InvalidArgument;
        const size_u64 = try reader.readU64();
        const degree_u64 = try reader.readU64();
        const cms_u64 = try reader.readU64();
        const scale = try reader.readF64();
        const correction_factor = try reader.readU64();

        if (size_u64 > limits.max_ciphertext_size or degree_u64 > limits.max_poly_modulus_degree or
            cms_u64 > limits.max_coeff_mod_count)
        {
            return error.InvalidArgument;
        }
        const size: usize = @intCast(size_u64);
        const degree: usize = @intCast(degree_u64);
        const cms: usize = @intCast(cms_u64);
        if (size < limits.min_ciphertext_size or degree == 0 or cms == 0) return error.InvalidArgument;
        if (correction_factor == 0) return error.InvalidArgument;

        const level = ctx.getContextData(id) orelse return error.InvalidArgument;
        if (level.params.poly_modulus_degree != degree or level.params.coeff_modulus.len != cms) {
            return error.InvalidArgument;
        }

        // SEAL `is_metadata_valid_for`: CKKS carries arbitrary positive
        // normal scales; BFV requires correction factor 1; BGV requires a
        // non-zero factor below t and invertible modulo t.
        const scheme = ctx.firstContextData().params.scheme;
        const plain_modulus = ctx.firstContextData().params.plain_modulus.value;
        switch (scheme) {
            .ckks => {
                const common = @import("common.zig");
                if (!common.isPositiveNormal(scale)) return error.InvalidArgument;
                if (correction_factor != 1) return error.InvalidArgument;
            },
            .bgv => {
                if (scale != 1.0) return error.InvalidArgument;
                if (correction_factor >= plain_modulus or gcd(correction_factor, plain_modulus) != 1) {
                    return error.InvalidArgument;
                }
            },
            else => {
                if (scale != 1.0) return error.InvalidArgument;
                if (correction_factor != 1) return error.InvalidArgument;
            },
        }

        const total = std.math.mul(usize, size, degree) catch return error.InvalidArgument;
        const total_words = std.math.mul(usize, total, cms) catch return error.InvalidArgument;
        const unseeded_size = limits.seal_header_size +
            32 + 1 + 8 + 8 + 8 + 8 + 8 +
            limits.seal_header_size + 8 + total_words * 8;
        if (header.size != unseeded_size) {
            // A size-2 ciphertext with one polynomial of data plus a PRNG info
            // object is SEAL's seeded representation, not corruption.
            const half = degree * cms;
            const seeded_size = limits.seal_header_size +
                32 + 1 + 8 + 8 + 8 + 8 + 8 +
                limits.seal_header_size + 8 + half * 8 +
                prng_info_size;
            if (size == 2 and header.size == seeded_size) return error.Unsupported;
            return error.InvalidArgument;
        }

        const values = try serialization.readDynArrayU64(reader, allocator, total_words);
        errdefer allocator.free(values);
        if (values.len != total_words) return error.InvalidArgument;

        if (size == 2) {
            const half = degree * cms;
            if (values.len >= 2 * half and half >= (prng_info_size + 7) / 8 + 1 and
                values[half] == seed_marker)
            {
                return error.Unsupported;
            }
        }

        return .{
            .allocator = allocator,
            .parms_id = id,
            .is_ntt_form = is_ntt_byte == 1,
            .scale = scale,
            .correction_factor = correction_factor,
            .size = size,
            .poly_modulus_degree = degree,
            .coeff_modulus_size = cms,
            .data = values,
        };
    }
};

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

fn testContext(allocator: std.mem.Allocator) !context.SealContext {
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const m = try @import("modulus.zig").Modulus.init(0x7ffe0001);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(65537);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

test "Ciphertext save/load roundtrip" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);
    try std.testing.expectEqual(@as(usize, 2), ct.size);
    try std.testing.expectEqual(@as(usize, 1), ct.coeff_modulus_size);
    try std.testing.expectEqual(@as(usize, 4096), ct.totalCoeffCount());
    for (ct.data, 0..) |*value, i| value.* = i + 0x1000;

    const bytes = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try ct.save(&writer);
    // Coefficient-form ciphertexts use SEAL format minor version 0.
    try std.testing.expectEqual(@as(u8, 0), bytes[4]);

    var loaded = try Ciphertext.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expect(!loaded.is_ntt_form);
    try std.testing.expectEqual(ct.size, loaded.size);
    try std.testing.expectEqual(ct.poly_modulus_degree, loaded.poly_modulus_degree);
    try std.testing.expectEqual(ct.coeff_modulus_size, loaded.coeff_modulus_size);
    try std.testing.expectEqual(ct.scale, loaded.scale);
    try std.testing.expectEqual(ct.correction_factor, loaded.correction_factor);
    try std.testing.expectEqualSlices(u64, &ct.parms_id, &loaded.parms_id);
    try std.testing.expectEqualSlices(u64, ct.data, loaded.data);

    var clone = try loaded.clone(allocator);
    defer clone.deinit();
    try std.testing.expectEqualSlices(u64, loaded.data, clone.data);
    try std.testing.expect(clone.data.ptr != loaded.data.ptr);
}

test "Ciphertext NTT form uses format minor 1" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);
    ct.is_ntt_form = true;

    const bytes = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try ct.save(&writer);
    try std.testing.expectEqual(@as(u8, 1), bytes[4]);

    var loaded = try Ciphertext.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expect(loaded.is_ntt_form);
}

test "Ciphertext poly view" {
    const allocator = std.testing.allocator;
    var ct = try Ciphertext.init(allocator);
    defer ct.deinit();
    try std.testing.expectEqual(@as(usize, 0), ct.data.len);
    allocator.free(ct.data);
    ct.data = try allocator.alloc(u64, 8);
    ct.size = 2;
    ct.poly_modulus_degree = 4;
    ct.coeff_modulus_size = 1;
    for (ct.data, 0..) |*value, i| value.* = i;

    try std.testing.expectEqual(@as(usize, 8), ct.totalCoeffCount());
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 2, 3 }, ct.poly(0));
    try std.testing.expectEqualSlices(u64, &.{ 4, 5, 6, 7 }, ct.poly(1));
    try std.testing.expect(ct.poly(1).ptr == ct.data.ptr + 4);
}

test "Ciphertext rejects mismatched metadata and truncation" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);

    const bytes = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(bytes);
    {
        var writer = serialization.Writer.init(bytes);
        try ct.save(&writer);
    }

    var mutated = try allocator.dupe(u8, bytes);
    defer allocator.free(mutated);

    const degree_offset = 57;
    std.mem.writeInt(u64, mutated[degree_offset..][0..8], 1024, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, mutated));
    std.mem.writeInt(u64, mutated[degree_offset..][0..8], 2048, .little);

    const cms_offset = 65;
    std.mem.writeInt(u64, mutated[cms_offset..][0..8], 2, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, mutated));
    std.mem.writeInt(u64, mutated[cms_offset..][0..8], 1, .little);

    mutated[16] ^= 0xFF;
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, mutated));
    mutated[16] ^= 0xFF;

    mutated[48] = 2;
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, mutated));
    mutated[48] = 0;

    std.mem.writeInt(u64, mutated[81..][0..8], 0, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, mutated));
    std.mem.writeInt(u64, mutated[81..][0..8], 1, .little);

    try std.testing.expectError(
        error.InvalidArgument,
        Ciphertext.load(allocator, &ctx, mutated[0 .. mutated.len - 1]),
    );
}

test "Ciphertext rejects seed marker" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var ct = try Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(&ctx, ctx.firstParmsId(), 2);
    ct.data[ct.poly_modulus_degree * ct.coeff_modulus_size] = seed_marker;
    try std.testing.expect(ct.hasSeedMarker());

    const bytes = try allocator.alloc(u8, ct.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try ct.save(&writer);
    try std.testing.expectError(error.Unsupported, Ciphertext.load(allocator, &ctx, bytes));
}

fn schemeTestContext(
    allocator: std.mem.Allocator,
    scheme: @import("params.zig").Scheme,
    degree: usize,
    coeff_modulus: []const u64,
    plain_modulus: u64,
) !context.SealContext {
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, scheme);
    defer parms.deinit();
    try parms.setPolyModulusDegree(degree);
    const mods = try allocator.alloc(@import("modulus.zig").Modulus, coeff_modulus.len);
    defer allocator.free(mods);
    for (coeff_modulus, 0..) |value, i| {
        mods[i] = try @import("modulus.zig").Modulus.init(value);
    }
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(plain_modulus);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

/// Serializes a size-2 NTT ciphertext with `correction_factor` and returns
/// the bytes; the caller owns them.
fn savedCiphertextWithCorrectionFactor(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    correction_factor: u64,
) ![]u8 {
    var ct = try Ciphertext.init(allocator);
    defer ct.deinit();
    try ct.resize(ctx, ctx.firstParmsId(), 2);
    ct.is_ntt_form = true;
    ct.correction_factor = correction_factor;
    for (ct.data, 0..) |*value, i| value.* = (i * 7 + 3) % 40961;

    const bytes = try allocator.alloc(u8, ct.saveSize());
    errdefer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try ct.save(&writer);
    return bytes;
}

test "BGV ciphertext load accepts correction factor coprime to t" {
    const allocator = std.testing.allocator;
    var ctx = try schemeTestContext(allocator, .bgv, 1024, &.{40961}, 12289);
    defer ctx.deinit();

    const bytes = try savedCiphertextWithCorrectionFactor(allocator, &ctx, 2);
    defer allocator.free(bytes);

    var loaded = try Ciphertext.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(u64, 2), loaded.correction_factor);
    try std.testing.expect(loaded.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), loaded.size);
    try std.testing.expectEqual(@as(usize, 1), loaded.coeff_modulus_size);

    const resaved = try allocator.alloc(u8, loaded.saveSize());
    defer allocator.free(resaved);
    var writer = serialization.Writer.init(resaved);
    try loaded.save(&writer);
    try std.testing.expectEqualSlices(u8, bytes, resaved);
}

test "BGV ciphertext load rejects zero and non-coprime correction factors" {
    const allocator = std.testing.allocator;
    var ctx = try schemeTestContext(allocator, .bgv, 1024, &.{40961}, 12289);
    defer ctx.deinit();

    const bytes = try savedCiphertextWithCorrectionFactor(allocator, &ctx, 2);
    defer allocator.free(bytes);

    std.mem.writeInt(u64, bytes[81..][0..8], 0, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, bytes));

    // correction factor equal to t is out of range.
    std.mem.writeInt(u64, bytes[81..][0..8], 12289, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, bytes));
}

test "BGV ciphertext load checks coprimality for composite t" {
    const allocator = std.testing.allocator;
    // t = 15 is composite; the context is still valid (Q > t, q = 1 mod 2N).
    var ctx = try schemeTestContext(allocator, .bgv, 1024, &.{40961}, 15);
    defer ctx.deinit();
    try std.testing.expect(!ctx.firstContextData().qualifiers.using_batching);

    const bytes = try savedCiphertextWithCorrectionFactor(allocator, &ctx, 2);
    defer allocator.free(bytes);

    var loaded = try Ciphertext.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(u64, 2), loaded.correction_factor);

    std.mem.writeInt(u64, bytes[81..][0..8], 3, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, bytes));

    std.mem.writeInt(u64, bytes[81..][0..8], 15, .little);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, bytes));
}

test "BFV ciphertext load still requires correction factor one" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    const bytes = try savedCiphertextWithCorrectionFactor(allocator, &ctx, 2);
    defer allocator.free(bytes);
    try std.testing.expectError(error.InvalidArgument, Ciphertext.load(allocator, &ctx, bytes));
}
