//! SEAL-compatible `Plaintext`: an optional NTT-form RNS polynomial or a
//! batching-encoded coefficient vector. Serialization layout matches
//! `Plaintext::save_members`:
//! header + parms_id (4 x u64) + coeff_count + f64 scale + DynArray<u64>.

const std = @import("std");
const errors = @import("errors.zig");
const hash = @import("hash.zig");
const serialization = @import("serialization.zig");
const context = @import("context.zig");

pub const Plaintext = struct {
    allocator: std.mem.Allocator,
    parms_id: hash.ParmsId = context.parms_id_zero,
    coeff_count: usize = 0,
    scale: f64 = 1.0,
    data: []u64,

    pub fn init(allocator: std.mem.Allocator) errors.Error!Plaintext {
        return .{
            .allocator = allocator,
            .data = try allocator.alloc(u64, 0),
        };
    }

    pub fn deinit(self: *Plaintext) void {
        self.allocator.free(self.data);
        self.* = undefined;
    }

    pub fn isNttForm(self: *const Plaintext) bool {
        return !std.mem.allEqual(u64, &self.parms_id, 0);
    }

    pub fn resize(self: *Plaintext, count: usize) errors.Error!void {
        if (self.isNttForm()) return error.InvalidState;
        const old_len = self.data.len;
        self.data = try self.allocator.realloc(self.data, count);
        if (count > old_len) @memset(self.data[old_len..], 0);
        self.coeff_count = count;
    }

    pub fn saveSize(self: *const Plaintext) usize {
        return 16 + 32 + 8 + 8 + 16 + 8 + self.coeff_count * 8;
    }

    pub fn save(self: *const Plaintext, writer: *serialization.Writer) errors.Error!void {
        std.debug.assert(self.data.len >= self.coeff_count);
        try serialization.writeHeader(writer, .{ .size = self.saveSize() });
        for (self.parms_id) |word| try writer.writeU64(word);
        try writer.writeU64(self.coeff_count);
        try writer.writeF64(self.scale);
        try serialization.writeDynArrayU64(writer, self.data[0..self.coeff_count]);
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!Plaintext {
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
    ) errors.Error!Plaintext {
        if (!ctx.parametersSet()) return error.InvalidArgument;
        const header = try serialization.readHeader(reader);

        var id: hash.ParmsId = undefined;
        for (&id) |*word| word.* = try reader.readU64();
        const coeff_count_u64 = try reader.readU64();
        if (coeff_count_u64 > std.math.maxInt(usize)) return error.InvalidArgument;
        const coeff_count: usize = @intCast(coeff_count_u64);
        const scale = try reader.readF64();

        const ntt_form = !std.mem.allEqual(u64, &id, 0);
        const degree = ctx.firstContextData().params.poly_modulus_degree;
        if (ntt_form) {
            const level = ctx.getContextData(id) orelse return error.InvalidArgument;
            if (level.params.coeff_modulus.len * degree != coeff_count) {
                return error.InvalidArgument;
            }
        } else if (coeff_count > degree) {
            return error.InvalidArgument;
        }
        if (header.size != 16 + 32 + 8 + 8 + 16 + 8 + coeff_count * 8) {
            return error.InvalidArgument;
        }

        const values = try serialization.readDynArrayU64(reader, allocator, coeff_count);
        errdefer allocator.free(values);
        if (values.len != coeff_count) return error.InvalidArgument;

        return .{
            .allocator = allocator,
            .parms_id = id,
            .coeff_count = coeff_count,
            .scale = scale,
            .data = values,
        };
    }
};

test "Plaintext save/load roundtrip" {
    const allocator = std.testing.allocator;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const m = try @import("modulus.zig").Modulus.init(0x7ffe0001);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    var plain = try Plaintext.init(allocator);
    defer plain.deinit();
    try plain.resize(8);
    for (plain.data, 0..) |*value, i| value.* = i * 3 + 1;

    const bytes = try allocator.alloc(u8, plain.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try plain.save(&writer);

    var loaded = try Plaintext.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqualSlices(u64, plain.data, loaded.data);
    try std.testing.expectEqual(plain.coeff_count, loaded.coeff_count);
    try std.testing.expectEqual(plain.scale, loaded.scale);
    try std.testing.expect(!loaded.isNttForm());
}

test "Plaintext load rejects truncation" {
    const allocator = std.testing.allocator;
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const m = try @import("modulus.zig").Modulus.init(0x7ffe0001);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(65537);
    var ctx = try context.SealContext.init(allocator, &parms, true, .tc128);
    defer ctx.deinit();

    try std.testing.expectError(error.InvalidArgument, Plaintext.load(allocator, &ctx, &.{0}));
}
