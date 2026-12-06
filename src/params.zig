//! `EncryptionParameters` with SEAL-compatible `parms_id` and serialization.
//!
//! Layout matches `EncryptionParameters::save_members`: scheme byte, u64
//! poly_modulus_degree, u64 coeff count, nested `Modulus` objects, then the
//! plain modulus (always serialized, even when zero).

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const hash = @import("hash.zig");
const serialization = @import("serialization.zig");
const modulus = @import("modulus.zig");

pub const Scheme = enum(u8) {
    none = 0,
    bfv = 1,
    ckks = 2,
    bgv = 3,
};

pub const EncryptionParameters = struct {
    allocator: std.mem.Allocator,
    scheme: Scheme,
    poly_modulus_degree: usize,
    coeff_modulus: []modulus.Modulus,
    plain_modulus: modulus.Modulus,

    pub fn init(allocator: std.mem.Allocator, scheme: Scheme) errors.Error!EncryptionParameters {
        return .{
            .allocator = allocator,
            .scheme = scheme,
            .poly_modulus_degree = 0,
            .coeff_modulus = try allocator.alloc(modulus.Modulus, 0),
            .plain_modulus = modulus.Modulus.zero(),
        };
    }

    pub fn deinit(self: *EncryptionParameters) void {
        self.allocator.free(self.coeff_modulus);
        self.* = undefined;
    }

    pub fn clone(self: *const EncryptionParameters, allocator: std.mem.Allocator) errors.Error!EncryptionParameters {
        return .{
            .allocator = allocator,
            .scheme = self.scheme,
            .poly_modulus_degree = self.poly_modulus_degree,
            .coeff_modulus = try allocator.dupe(modulus.Modulus, self.coeff_modulus),
            .plain_modulus = self.plain_modulus,
        };
    }

    pub fn setPolyModulusDegree(self: *EncryptionParameters, degree: usize) errors.Error!void {
        if (degree != 0) {
            if (self.scheme == .none) return error.InvalidArgument;
            if (degree < limits.min_poly_modulus_degree or
                degree > limits.max_poly_modulus_degree or
                !std.math.isPowerOfTwo(degree))
            {
                return error.InvalidArgument;
            }
        }
        self.poly_modulus_degree = degree;
    }

    pub fn setCoeffModulus(self: *EncryptionParameters, moduli: []const modulus.Modulus) errors.Error!void {
        if (self.scheme == .none) {
            if (moduli.len != 0) return error.InvalidArgument;
        } else {
            if (moduli.len == 0 or moduli.len > limits.max_coeff_mod_count) {
                return error.InvalidArgument;
            }
        }
        for (moduli) |m| {
            if (m.value <= 1 or m.value >> @intCast(limits.max_user_mod_bits) != 0) {
                return error.InvalidArgument;
            }
        }

        const copy = try self.allocator.dupe(modulus.Modulus, moduli);
        self.allocator.free(self.coeff_modulus);
        self.coeff_modulus = copy;
    }

    pub fn setPlainModulus(self: *EncryptionParameters, value: u64) errors.Error!void {
        if (value != 0 and self.scheme != .bfv and self.scheme != .bgv) {
            return error.InvalidArgument;
        }
        if (value == 1 or value >> @intCast(limits.max_user_mod_bits) != 0) {
            return error.InvalidArgument;
        }
        self.plain_modulus = try modulus.Modulus.init(value);
    }

    pub fn parmsId(self: *const EncryptionParameters) hash.ParmsId {
        var words: [limits.max_coeff_mod_count + 3]u64 = undefined;
        words[0] = @backingInt(self.scheme);
        words[1] = @intCast(self.poly_modulus_degree);
        for (self.coeff_modulus, 0..) |m, i| {
            words[2 + i] = m.value;
        }
        words[2 + self.coeff_modulus.len] = self.plain_modulus.value;
        return hash.parmsId(words[0 .. 3 + self.coeff_modulus.len]);
    }

    pub fn saveSize(self: *const EncryptionParameters) usize {
        return limits.seal_header_size +
            1 + 8 + 8 +
            self.coeff_modulus.len * 24 +
            24;
    }

    pub fn save(self: *const EncryptionParameters, writer: *serialization.Writer) errors.Error!void {
        try serialization.writeHeader(writer, .{ .size = self.saveSize() });
        try writer.writeU8(@backingInt(self.scheme));
        try writer.writeU64(@intCast(self.poly_modulus_degree));
        try writer.writeU64(self.coeff_modulus.len);
        for (self.coeff_modulus) |m| try m.save(writer);
        try self.plain_modulus.save(writer);
    }

    pub fn load(allocator: std.mem.Allocator, reader: *serialization.Reader) errors.Error!EncryptionParameters {
        const header = try serialization.readHeader(reader);
        const scheme = std.enums.fromInt(Scheme, try reader.readU8()) orelse
            return error.InvalidArgument;
        const degree_u64 = try reader.readU64();
        if (degree_u64 > limits.max_poly_modulus_degree) return error.InvalidArgument;
        const count_u64 = try reader.readU64();
        if (count_u64 > limits.max_coeff_mod_count) return error.InvalidArgument;
        const count: usize = @intCast(count_u64);
        if (header.size != limits.seal_header_size + 1 + 8 + 8 + count * 24 + 24) {
            return error.InvalidArgument;
        }

        const coeff_modulus = try allocator.alloc(modulus.Modulus, count);
        errdefer allocator.free(coeff_modulus);
        for (coeff_modulus) |*m| {
            m.* = try modulus.Modulus.load(reader);
            if (m.value >> @intCast(limits.max_user_mod_bits) != 0) return error.InvalidArgument;
        }
        const plain = try modulus.Modulus.load(reader);
        if (plain.value >> @intCast(limits.max_user_mod_bits) != 0) return error.InvalidArgument;

        const degree: usize = @intCast(degree_u64);
        if (scheme != .none and (count == 0 or degree == 0)) return error.InvalidArgument;
        if (scheme == .none and (count != 0 or degree != 0 or plain.value != 0)) {
            return error.InvalidArgument;
        }

        return .{
            .allocator = allocator,
            .scheme = scheme,
            .poly_modulus_degree = degree,
            .coeff_modulus = coeff_modulus,
            .plain_modulus = plain,
        };
    }
};

test "parmsId is Blake2b-256 of the LE word sequence" {
    var parms = try EncryptionParameters.init(std.testing.allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const m = try modulus.Modulus.init(12289);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(65537);

    const id = parms.parmsId();
    var digest_input: [32]u8 = undefined;
    var pos: usize = 0;
    for ([_]u64{ 1, 2048, 12289, 65537 }) |word| {
        std.mem.writeInt(u64, digest_input[pos..][0..8], word, .little);
        pos += 8;
    }
    const digest = hash.blake2b256(digest_input[0..pos]);
    var expected: hash.ParmsId = undefined;
    for (0..4) |i| {
        expected[i] = std.mem.readInt(u64, digest[i * 8 ..][0..8], .little);
    }
    try std.testing.expectEqualSlices(u64, &expected, &id);
}

test "EncryptionParameters save/load roundtrip" {
    const allocator = std.testing.allocator;
    var parms = try EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const mods = try modulus.CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods);
    try parms.setCoeffModulus(mods);
    try parms.setPlainModulus(65537);

    const expected_id = parms.parmsId();
    const size = parms.saveSize();
    try std.testing.expectEqual(@as(usize, 105), size);

    const buffer = try allocator.alloc(u8, size);
    defer allocator.free(buffer);
    var writer = serialization.Writer.init(buffer);
    try parms.save(&writer);
    try std.testing.expectEqual(size, writer.pos);

    var reader = serialization.Reader.init(buffer);
    var loaded = try EncryptionParameters.load(allocator, &reader);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 0), reader.remaining());
    try std.testing.expectEqual(Scheme.bfv, loaded.scheme);
    try std.testing.expectEqual(@as(usize, 2048), loaded.poly_modulus_degree);
    try std.testing.expectEqualSlices(modulus.Modulus, parms.coeff_modulus, loaded.coeff_modulus);
    try std.testing.expectEqual(parms.plain_modulus.value, loaded.plain_modulus.value);
    try std.testing.expectEqualSlices(u64, &expected_id, &loaded.parmsId());
}
