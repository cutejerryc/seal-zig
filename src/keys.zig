//! SEAL-compatible key containers: `SecretKey`, `PublicKey`, `KSwitchKeys`,
//! `RelinKeys`, and `GaloisKeys`.
//!
//! - `SecretKey` serializes exactly like `Plaintext`: parms_id + coeff_count +
//!   f64 scale + DynArray<u64>.
//! - `PublicKey` wraps a size-2 NTT-form `Ciphertext` at the key level and
//!   reuses its serialization.
//! - `KSwitchKeys` stores a two-dimensional array of public keys:
//!   parms_id + keys_dim1 + per-group (keys_dim2 + PublicKey objects).
//! - `RelinKeys` is the one-dimensional specialization (`keys_dim1 == 1`).
//! - `GaloisKeys` has one group per odd Galois element slot
//!   (`keys_dim1 == N`); empty groups denote ungenerated keys.

const std = @import("std");
const errors = @import("errors.zig");
const limits = @import("limits.zig");
const hash = @import("hash.zig");
const serialization = @import("serialization.zig");
const context = @import("context.zig");
const ciphertext = @import("ciphertext.zig");

fn isZeroParmsId(id: hash.ParmsId) bool {
    return std.mem.allEqual(u64, &id, 0);
}

pub const SecretKey = struct {
    allocator: std.mem.Allocator,
    parms_id: hash.ParmsId = context.parms_id_zero,
    coeff_modulus_size: usize = 0,
    scale: f64 = 1.0,
    data: []u64,

    pub fn init(allocator: std.mem.Allocator) errors.Error!SecretKey {
        return .{
            .allocator = allocator,
            .data = try allocator.alloc(u64, 0),
        };
    }

    pub fn deinit(self: *SecretKey) void {
        self.allocator.free(self.data);
        self.* = undefined;
    }

    pub fn saveSize(self: *const SecretKey) usize {
        return limits.seal_header_size +
            32 + 8 + 8 +
            limits.seal_header_size + 8 + self.data.len * 8;
    }

    pub fn save(self: *const SecretKey, writer: *serialization.Writer) errors.Error!void {
        try serialization.writeHeader(writer, .{ .size = self.saveSize() });
        for (self.parms_id) |word| try writer.writeU64(word);
        try writer.writeU64(self.data.len);
        try writer.writeF64(self.scale);
        try serialization.writeDynArrayU64(writer, self.data);
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!SecretKey {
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
    ) errors.Error!SecretKey {
        if (!ctx.parametersSet()) return error.InvalidArgument;
        const header = try serialization.readHeader(reader);

        var id: hash.ParmsId = undefined;
        for (&id) |*word| word.* = try reader.readU64();
        const coeff_count_u64 = try reader.readU64();
        if (coeff_count_u64 > std.math.maxInt(usize)) return error.InvalidArgument;
        const coeff_count: usize = @intCast(coeff_count_u64);
        const scale = try reader.readF64();

        if (isZeroParmsId(id) or !std.mem.eql(u64, &id, &ctx.keyParmsId())) {
            return error.InvalidArgument;
        }
        const key_data = ctx.keyContextData();
        const degree = key_data.params.poly_modulus_degree;
        const cms = key_data.params.coeff_modulus.len;
        if (degree == 0 or cms == 0 or coeff_count % degree != 0) return error.InvalidArgument;
        if (coeff_count / degree != cms) return error.InvalidArgument;
        if (header.size != limits.seal_header_size + 32 + 8 + 8 + limits.seal_header_size + 8 +
            coeff_count * 8)
        {
            return error.InvalidArgument;
        }

        const values = try serialization.readDynArrayU64(reader, allocator, coeff_count);
        errdefer allocator.free(values);
        if (values.len != coeff_count) return error.InvalidArgument;

        return .{
            .allocator = allocator,
            .parms_id = id,
            .coeff_modulus_size = cms,
            .scale = scale,
            .data = values,
        };
    }
};

pub const PublicKey = struct {
    allocator: std.mem.Allocator,
    ct: ciphertext.Ciphertext,

    pub fn init(allocator: std.mem.Allocator) errors.Error!PublicKey {
        return .{
            .allocator = allocator,
            .ct = try ciphertext.Ciphertext.init(allocator),
        };
    }

    pub fn deinit(self: *PublicKey) void {
        self.ct.deinit();
        self.* = undefined;
    }

    pub fn saveSize(self: *const PublicKey) usize {
        return self.ct.saveSize();
    }

    pub fn save(self: *const PublicKey, writer: *serialization.Writer) errors.Error!void {
        try serialization.writeHeader(writer, .{ .size = self.saveSize() });
        try self.ct.saveMembers(writer);
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!PublicKey {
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
    ) errors.Error!PublicKey {
        var ct = try ciphertext.Ciphertext.loadFromReader(allocator, ctx, reader);
        errdefer ct.deinit();
        if (!ct.is_ntt_form or ct.size != 2 or
            !std.mem.eql(u64, &ct.parms_id, &ctx.keyParmsId()))
        {
            return error.InvalidArgument;
        }
        return .{ .allocator = allocator, .ct = ct };
    }
};

pub const KSwitchKeys = struct {
    allocator: std.mem.Allocator,
    parms_id: hash.ParmsId = context.parms_id_zero,
    keys: [][]PublicKey,

    pub fn init(allocator: std.mem.Allocator) errors.Error!KSwitchKeys {
        return .{
            .allocator = allocator,
            .keys = try allocator.alloc([]PublicKey, 0),
        };
    }

    pub fn deinit(self: *KSwitchKeys) void {
        for (self.keys) |group| {
            for (group) |*key| key.deinit();
            self.allocator.free(group);
        }
        self.allocator.free(self.keys);
        self.* = undefined;
    }

    pub fn saveSize(self: *const KSwitchKeys) usize {
        var size: usize = limits.seal_header_size + 32 + 8;
        for (self.keys) |group| {
            size += 8;
            for (group) |*key| size += key.saveSize();
        }
        return size;
    }

    pub fn save(self: *const KSwitchKeys, writer: *serialization.Writer) errors.Error!void {
        try serialization.writeHeader(writer, .{ .size = self.saveSize() });
        for (self.parms_id) |word| try writer.writeU64(word);
        try writer.writeU64(self.keys.len);
        for (self.keys) |group| {
            try writer.writeU64(group.len);
            for (group) |*key| try key.save(writer);
        }
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!KSwitchKeys {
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
    ) errors.Error!KSwitchKeys {
        if (!ctx.parametersSet()) return error.InvalidArgument;
        const header = try serialization.readHeader(reader);

        var id: hash.ParmsId = undefined;
        for (&id) |*word| word.* = try reader.readU64();
        if (isZeroParmsId(id) or !std.mem.eql(u64, &id, &ctx.keyParmsId())) {
            return error.InvalidArgument;
        }

        const dim1_u64 = try reader.readU64();
        const max_dim1 = ctx.keyContextData().params.poly_modulus_degree;
        if (dim1_u64 > max_dim1 or dim1_u64 > std.math.maxInt(usize)) {
            return error.InvalidArgument;
        }
        const dim1: usize = @intCast(dim1_u64);
        const max_dim2 = ctx.firstContextData().params.coeff_modulus.len;

        const keys = try allocator.alloc([]PublicKey, dim1);
        errdefer allocator.free(keys);
        var groups_done: usize = 0;
        errdefer for (keys[0..groups_done]) |group| {
            for (group) |*key| key.deinit();
            allocator.free(group);
        };

        var expected_size: usize = limits.seal_header_size + 32 + 8;
        var group_index: usize = 0;
        while (group_index < dim1) : (group_index += 1) {
            const dim2_u64 = try reader.readU64();
            if (dim2_u64 > max_dim2 or dim2_u64 > std.math.maxInt(usize)) {
                return error.InvalidArgument;
            }
            const dim2: usize = @intCast(dim2_u64);
            expected_size += 8;
            keys[group_index] = try allocator.alloc(PublicKey, dim2);
            errdefer allocator.free(keys[group_index]);
            var loaded: usize = 0;
            errdefer for (keys[group_index][0..loaded]) |*key| key.deinit();

            while (loaded < dim2) : (loaded += 1) {
                keys[group_index][loaded] = try PublicKey.loadFromReader(allocator, ctx, reader);
                expected_size += keys[group_index][loaded].saveSize();
            }
            groups_done += 1;
        }

        if (header.size != expected_size) return error.InvalidArgument;

        return .{
            .allocator = allocator,
            .parms_id = id,
            .keys = keys,
        };
    }
};

/// SEAL `GaloisKeys`: a `KSwitchKeys` whose first dimension is the key
/// context degree. The group at index `(elt - 1) / 2` holds the switching key
/// for the odd Galois element `elt`; an empty group means it was not generated.
pub const GaloisKeys = struct {
    allocator: std.mem.Allocator,
    inner: KSwitchKeys,

    pub fn init(allocator: std.mem.Allocator) errors.Error!GaloisKeys {
        return .{
            .allocator = allocator,
            .inner = try KSwitchKeys.init(allocator),
        };
    }

    pub fn deinit(self: *GaloisKeys) void {
        self.inner.deinit();
        self.* = undefined;
    }

    pub fn saveSize(self: *const GaloisKeys) usize {
        return self.inner.saveSize();
    }

    pub fn save(self: *const GaloisKeys, writer: *serialization.Writer) errors.Error!void {
        try self.inner.save(writer);
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!GaloisKeys {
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
    ) errors.Error!GaloisKeys {
        var inner = try KSwitchKeys.loadFromReader(allocator, ctx, reader);
        errdefer inner.deinit();
        if (inner.keys.len != ctx.keyContextData().params.poly_modulus_degree) {
            return error.InvalidArgument;
        }
        return .{ .allocator = allocator, .inner = inner };
    }

    /// SEAL `GaloisKeys::has_key`: only odd elements in `[1, 2N)` index a slot.
    pub fn hasKey(self: *const GaloisKeys, elt: u32) bool {
        if (elt == 0 or (elt & 1) == 0) return false;
        const index: usize = (elt - 1) >> 1;
        return index < self.inner.keys.len and self.inner.keys[index].len > 0;
    }

    /// SEAL `GaloisKeys::get_index`, assuming `elt` is a valid odd element.
    pub fn getIndex(elt: u32) u32 {
        return (elt - 1) >> 1;
    }

    pub fn key(self: *const GaloisKeys, elt: u32) errors.Error![]const PublicKey {
        if (!self.hasKey(elt)) return error.InvalidArgument;
        return self.inner.keys[@intCast(getIndex(elt))];
    }
};

pub const RelinKeys = struct {
    allocator: std.mem.Allocator,
    inner: KSwitchKeys,

    pub fn init(allocator: std.mem.Allocator) errors.Error!RelinKeys {
        return .{
            .allocator = allocator,
            .inner = try KSwitchKeys.init(allocator),
        };
    }

    pub fn deinit(self: *RelinKeys) void {
        self.inner.deinit();
        self.* = undefined;
    }

    pub fn saveSize(self: *const RelinKeys) usize {
        return self.inner.saveSize();
    }

    pub fn save(self: *const RelinKeys, writer: *serialization.Writer) errors.Error!void {
        try self.inner.save(writer);
    }

    pub fn load(
        allocator: std.mem.Allocator,
        ctx: *const context.SealContext,
        bytes: []const u8,
    ) errors.Error!RelinKeys {
        return .{
            .allocator = allocator,
            .inner = try KSwitchKeys.load(allocator, ctx, bytes),
        };
    }
};

fn testContext(allocator: std.mem.Allocator) !context.SealContext {
    var parms = try @import("params.zig").EncryptionParameters.init(allocator, .bfv);
    defer parms.deinit();
    try parms.setPolyModulusDegree(2048);
    const m = try @import("modulus.zig").Modulus.init(0x7ffe0001);
    try parms.setCoeffModulus(&.{m});
    try parms.setPlainModulus(65537);
    return context.SealContext.init(allocator, &parms, true, .tc128);
}

fn makePublicKey(ctx: *const context.SealContext, allocator: std.mem.Allocator) !PublicKey {
    var pk = try PublicKey.init(allocator);
    errdefer pk.deinit();
    try pk.ct.resize(ctx, ctx.keyParmsId(), 2);
    pk.ct.is_ntt_form = true;
    for (pk.ct.data, 0..) |*value, i| value.* = i + 1;
    return pk;
}

test "SecretKey save/load roundtrip" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var key = try SecretKey.init(allocator);
    defer key.deinit();
    key.parms_id = ctx.keyParmsId();
    key.coeff_modulus_size = ctx.keyContextData().params.coeff_modulus.len;
    key.data = try allocator.realloc(key.data, 2048 * key.coeff_modulus_size);
    for (key.data, 0..) |*value, i| value.* = i;

    const bytes = try allocator.alloc(u8, key.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try key.save(&writer);

    var loaded = try SecretKey.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqualSlices(u64, &key.parms_id, &loaded.parms_id);
    try std.testing.expectEqual(key.coeff_modulus_size, loaded.coeff_modulus_size);
    try std.testing.expectEqualSlices(u64, key.data, loaded.data);
}

test "PublicKey save/load roundtrip" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var pk = try makePublicKey(&ctx, allocator);
    defer pk.deinit();

    const bytes = try allocator.alloc(u8, pk.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try pk.save(&writer);

    var loaded = try PublicKey.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expect(loaded.ct.is_ntt_form);
    try std.testing.expectEqual(@as(usize, 2), loaded.ct.size);
    try std.testing.expectEqualSlices(u64, pk.ct.data, loaded.ct.data);
}

test "KSwitchKeys nested layout roundtrip" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var keys = try KSwitchKeys.init(allocator);
    defer keys.deinit();
    keys.parms_id = ctx.keyParmsId();
    allocator.free(keys.keys);
    keys.keys = try allocator.alloc([]PublicKey, 1);
    keys.keys[0] = try allocator.alloc(PublicKey, 1);
    keys.keys[0][0] = try makePublicKey(&ctx, allocator);

    const bytes = try allocator.alloc(u8, keys.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try keys.save(&writer);

    var loaded = try KSwitchKeys.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded.keys.len);
    try std.testing.expectEqual(@as(usize, 1), loaded.keys[0].len);
    try std.testing.expectEqualSlices(u64, &keys.parms_id, &loaded.parms_id);
    try std.testing.expectEqualSlices(u64, keys.keys[0][0].ct.data, loaded.keys[0][0].ct.data);

    var relin = try RelinKeys.init(allocator);
    defer relin.deinit();
    allocator.free(relin.inner.keys);
    relin.inner.parms_id = keys.parms_id;
    relin.inner.keys = try allocator.alloc([]PublicKey, 1);
    relin.inner.keys[0] = try allocator.alloc(PublicKey, 1);
    relin.inner.keys[0][0] = try makePublicKey(&ctx, allocator);

    const relin_bytes = try allocator.alloc(u8, relin.saveSize());
    defer allocator.free(relin_bytes);
    var relin_writer = serialization.Writer.init(relin_bytes);
    try relin.save(&relin_writer);

    var loaded_relin = try RelinKeys.load(allocator, &ctx, relin_bytes);
    defer loaded_relin.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded_relin.inner.keys.len);
    try std.testing.expectEqualSlices(u64, relin.inner.keys[0][0].ct.data, loaded_relin.inner.keys[0][0].ct.data);
}

test "SecretKey rejects wrong coefficient count" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var key = try SecretKey.init(allocator);
    defer key.deinit();
    key.parms_id = ctx.keyParmsId();
    key.data = try allocator.realloc(key.data, 2048);

    const bytes = try allocator.alloc(u8, key.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try key.save(&writer);

    std.mem.writeInt(u64, bytes[48..][0..8], 2048 * 2, .little);
    try std.testing.expectError(error.InvalidArgument, SecretKey.load(allocator, &ctx, bytes));
}

test "GaloisKeys exposes keys by Galois element" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var gk = try GaloisKeys.init(allocator);
    defer gk.deinit();
    gk.inner.parms_id = ctx.keyParmsId();
    allocator.free(gk.inner.keys);
    gk.inner.keys = try allocator.alloc([]PublicKey, 2048);
    for (gk.inner.keys) |*group| group.* = &.{};

    gk.inner.keys[1] = try allocator.alloc(PublicKey, 1);
    gk.inner.keys[1][0] = try makePublicKey(&ctx, allocator);
    gk.inner.keys[2047] = try allocator.alloc(PublicKey, 1);
    gk.inner.keys[2047][0] = try makePublicKey(&ctx, allocator);

    try std.testing.expect(gk.hasKey(3));
    try std.testing.expect(gk.hasKey(4095));
    try std.testing.expect(!gk.hasKey(0));
    try std.testing.expect(!gk.hasKey(1));
    try std.testing.expect(!gk.hasKey(2));
    try std.testing.expect(!gk.hasKey(5));
    try std.testing.expect(!gk.hasKey(4096));
    try std.testing.expect(!gk.hasKey(4097));
    try std.testing.expect(!gk.hasKey(std.math.maxInt(u32)));

    try std.testing.expectEqual(@as(u32, 0), GaloisKeys.getIndex(1));
    try std.testing.expectEqual(@as(u32, 1), GaloisKeys.getIndex(3));
    try std.testing.expectEqual(@as(u32, 2047), GaloisKeys.getIndex(4095));

    const elt_3 = try gk.key(3);
    try std.testing.expectEqual(@as(usize, 1), elt_3.len);
    try std.testing.expectEqualSlices(u64, gk.inner.keys[1][0].ct.data, elt_3[0].ct.data);
    try std.testing.expectEqualSlices(u64, gk.inner.keys[2047][0].ct.data, (try gk.key(4095))[0].ct.data);

    try std.testing.expectError(error.InvalidArgument, gk.key(0));
    try std.testing.expectError(error.InvalidArgument, gk.key(5));
    try std.testing.expectError(error.InvalidArgument, gk.key(4097));
}

test "GaloisKeys load requires the key context degree" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    // A one-group KSwitchKeys is valid for relinearization but not Galois keys.
    var ksk = try KSwitchKeys.init(allocator);
    defer ksk.deinit();
    ksk.parms_id = ctx.keyParmsId();
    allocator.free(ksk.keys);
    ksk.keys = try allocator.alloc([]PublicKey, 1);
    ksk.keys[0] = try allocator.alloc(PublicKey, 1);
    ksk.keys[0][0] = try makePublicKey(&ctx, allocator);

    const short_bytes = try allocator.alloc(u8, ksk.saveSize());
    defer allocator.free(short_bytes);
    var short_writer = serialization.Writer.init(short_bytes);
    try ksk.save(&short_writer);
    try std.testing.expectError(error.InvalidArgument, GaloisKeys.load(allocator, &ctx, short_bytes));

    // A full-size container of empty groups is accepted.
    var gk = try GaloisKeys.init(allocator);
    defer gk.deinit();
    gk.inner.parms_id = ctx.keyParmsId();
    allocator.free(gk.inner.keys);
    gk.inner.keys = try allocator.alloc([]PublicKey, 2048);
    for (gk.inner.keys) |*group| group.* = &.{};

    const bytes = try allocator.alloc(u8, gk.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try gk.save(&writer);

    var loaded = try GaloisKeys.load(allocator, &ctx, bytes);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 2048), loaded.inner.keys.len);
    for (loaded.inner.keys) |group| try std.testing.expectEqual(@as(usize, 0), group.len);
    try std.testing.expect(!loaded.hasKey(3));
}

test "KSwitchKeys rejects oversized dimensions" {
    const allocator = std.testing.allocator;
    var ctx = try testContext(allocator);
    defer ctx.deinit();

    var keys = try KSwitchKeys.init(allocator);
    defer keys.deinit();
    keys.parms_id = ctx.keyParmsId();
    allocator.free(keys.keys);
    keys.keys = try allocator.alloc([]PublicKey, 1);
    keys.keys[0] = try allocator.alloc(PublicKey, 1);
    keys.keys[0][0] = try makePublicKey(&ctx, allocator);

    const bytes = try allocator.alloc(u8, keys.saveSize());
    defer allocator.free(bytes);
    var writer = serialization.Writer.init(bytes);
    try keys.save(&writer);

    var mutated = try allocator.dupe(u8, bytes);
    defer allocator.free(mutated);

    std.mem.writeInt(u64, mutated[48..][0..8], 2049, .little);
    try std.testing.expectError(error.InvalidArgument, KSwitchKeys.load(allocator, &ctx, mutated));
    std.mem.writeInt(u64, mutated[48..][0..8], 1, .little);

    std.mem.writeInt(u64, mutated[56..][0..8], 2, .little);
    try std.testing.expectError(error.InvalidArgument, KSwitchKeys.load(allocator, &ctx, mutated));
    std.mem.writeInt(u64, mutated[56..][0..8], 1, .little);

    try std.testing.expectError(
        error.InvalidArgument,
        KSwitchKeys.load(allocator, &ctx, mutated[0 .. mutated.len - 1]),
    );
}
