//! Loader for the P1 BFV known-answer-test JSON produced by
//! `tests/oracle/oracle.cpp` (Microsoft SEAL 4.7.3).
//!
//! The JSON stores every integer as a `0x...` string and every byte blob as
//! lower-case hex. `std.json` cannot coerce those strings into integer fields,
//! so the file is first parsed into `std.json.Value`, then converted here.

const std = @import("std");

pub const RawScenario = struct {
    allocator: std.mem.Allocator,

    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    params_bytes: []u8,
    parms_id: [4]u64,
    secret_key: []u8,
    public_key: []u8,
    relin_keys: []u8,
    plaintext: []u8,
    ciphertext: []u8,
    sum: []u8,
    product: []u8,
    product_relin: []u8,
    decrypted_sum: []u64,
    decrypted_product_relin: []u64,
    noise_budget: u32,
    ntt_modulus: u64,
    ntt_input: []u64,
    ntt_output: []u64,
    prng_prefix: []u8,

    pub fn deinit(self: *RawScenario) void {
        const a = self.allocator;
        a.free(self.seal_commit);
        a.free(self.coeff_modulus);
        a.free(self.params_bytes);
        a.free(self.secret_key);
        a.free(self.public_key);
        a.free(self.relin_keys);
        a.free(self.plaintext);
        a.free(self.ciphertext);
        a.free(self.sum);
        a.free(self.product);
        a.free(self.product_relin);
        a.free(self.decrypted_sum);
        a.free(self.decrypted_product_relin);
        a.free(self.ntt_input);
        a.free(self.ntt_output);
        a.free(self.prng_prefix);
    }
};

pub fn load(allocator: std.mem.Allocator, json_bytes: []const u8) !RawScenario {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_bytes, .{});
    defer parsed.deinit();
    const root = parsed.value;
    if (root != .object) return error.InvalidArgument;
    const obj = root.object;

    var result: RawScenario = undefined;
    result.allocator = allocator;

    result.seal_commit = try dupField(allocator, obj, "seal_commit");
    errdefer allocator.free(result.seal_commit);

    result.poly_modulus_degree = @intCast(try intField(obj, "poly_modulus_degree"));
    result.scheme = @intCast(try hexU64Field(obj, "scheme"));
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    errdefer allocator.free(result.coeff_modulus);

    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    errdefer allocator.free(result.params_bytes);

    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    errdefer allocator.free(result.secret_key);
    result.public_key = try hexBytesField(allocator, obj, "public_key");
    errdefer allocator.free(result.public_key);
    result.relin_keys = try hexBytesField(allocator, obj, "relin_keys");
    errdefer allocator.free(result.relin_keys);
    result.plaintext = try hexBytesField(allocator, obj, "plaintext");
    errdefer allocator.free(result.plaintext);
    result.ciphertext = try hexBytesField(allocator, obj, "ciphertext");
    errdefer allocator.free(result.ciphertext);
    result.sum = try hexBytesField(allocator, obj, "sum");
    errdefer allocator.free(result.sum);
    result.product = try hexBytesField(allocator, obj, "product");
    errdefer allocator.free(result.product);
    result.product_relin = try hexBytesField(allocator, obj, "product_relin");
    errdefer allocator.free(result.product_relin);

    result.decrypted_sum = try hexU64ArrayField(allocator, obj, "decrypted_sum");
    errdefer allocator.free(result.decrypted_sum);
    result.decrypted_product_relin = try hexU64ArrayField(allocator, obj, "decrypted_product_relin");
    errdefer allocator.free(result.decrypted_product_relin);

    result.noise_budget = @intCast(try hexU64Field(obj, "noise_budget"));
    result.ntt_modulus = try hexU64Field(obj, "ntt_modulus");
    result.ntt_input = try hexU64ArrayField(allocator, obj, "ntt_input");
    errdefer allocator.free(result.ntt_input);
    result.ntt_output = try hexU64ArrayField(allocator, obj, "ntt_output");
    errdefer allocator.free(result.ntt_output);
    result.prng_prefix = try hexBytesField(allocator, obj, "prng_prefix");

    return result;
}

fn field(obj: std.json.ObjectMap, name: []const u8) !std.json.Value {
    return obj.get(name) orelse error.InvalidArgument;
}

fn stringField(obj: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = try field(obj, name);
    return switch (value) {
        .string => |s| s,
        else => error.InvalidArgument,
    };
}

fn intField(obj: std.json.ObjectMap, name: []const u8) !u64 {
    const value = try field(obj, name);
    return switch (value) {
        .integer => |i| if (i < 0) error.InvalidArgument else @intCast(i),
        else => error.InvalidArgument,
    };
}

fn dupField(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]u8 {
    return allocator.dupe(u8, try stringField(obj, name));
}

fn hexU64Field(obj: std.json.ObjectMap, name: []const u8) !u64 {
    return parseHexU64(try stringField(obj, name));
}

fn hexU64Fixed(comptime N: usize, obj: std.json.ObjectMap, name: []const u8) ![N]u64 {
    const value = try field(obj, name);
    if (value != .array) return error.InvalidArgument;
    if (value.array.items.len != N) return error.InvalidArgument;
    var out: [N]u64 = undefined;
    for (value.array.items, 0..) |item, i| {
        out[i] = switch (item) {
            .string => |s| try parseHexU64(s),
            else => return error.InvalidArgument,
        };
    }
    return out;
}

fn hexParmsIdField(obj: std.json.ObjectMap, name: []const u8) ![4]u64 {
    const text = try stringField(obj, name);
    var bytes: [32]u8 = undefined;
    try parseHexBytesInto(&bytes, text);
    var out: [4]u64 = undefined;
    for (0..4) |i| out[i] = std.mem.readInt(u64, bytes[i * 8 ..][0..8], .little);
    return out;
}

fn hexBytesField(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]u8 {
    const text = try stringField(obj, name);
    if (text.len % 2 != 0) return error.InvalidArgument;
    const bytes = try allocator.alloc(u8, text.len / 2);
    errdefer allocator.free(bytes);
    try parseHexBytesInto(bytes, text);
    return bytes;
}

fn hexU64ArrayField(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]u64 {
    const value = try field(obj, name);
    if (value != .array) return error.InvalidArgument;
    const out = try allocator.alloc(u64, value.array.items.len);
    errdefer allocator.free(out);
    for (value.array.items, 0..) |item, i| {
        out[i] = switch (item) {
            .string => |s| try parseHexU64(s),
            else => return error.InvalidArgument,
        };
    }
    return out;
}

fn parseHexU64(text: []const u8) !u64 {
    var s = text;
    if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X")) s = s[2..];
    if (s.len == 0 or s.len > 16) return error.InvalidArgument;
    return std.fmt.parseInt(u64, s, 16) catch error.InvalidArgument;
}

fn parseHexBytesInto(out: []u8, text: []const u8) !void {
    if (text.len != out.len * 2) return error.InvalidArgument;
    for (out, 0..) |*byte, i| {
        const hi = try std.fmt.charToDigit(text[i * 2], 16);
        const lo = try std.fmt.charToDigit(text[i * 2 + 1], 16);
        byte.* = (hi << 4) | lo;
    }
}

test "loader parses the P1 KAT" {
    var raw = try load(std.testing.allocator, @embedFile("bfv_p1.json"));
    defer raw.deinit();

    try std.testing.expectEqualStrings("61cc4c779e4fac2ef13f8d3daab716298d345e2e", raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 2048), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(u8, 1), raw.scheme);
    try std.testing.expectEqualSlices(u64, &.{ 134111233, 134176769 }, raw.coeff_modulus);
    try std.testing.expectEqual(@as(u64, 65537), raw.plain_modulus);
    try std.testing.expectEqual(@as(usize, 4), raw.parms_id.len);
    try std.testing.expectEqual(@as(usize, 2048), raw.decrypted_sum.len);
    try std.testing.expectEqual(@as(u64, 0), raw.decrypted_sum[0]);
    try std.testing.expectEqual(@as(u64, 2), raw.decrypted_sum[1]);
    try std.testing.expectEqual(@as(usize, 64), raw.seed.len * 8);
}
