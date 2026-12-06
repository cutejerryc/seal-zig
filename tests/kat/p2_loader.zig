//! Loader for the P2 KAT JSON files produced by `tests/oracle/p2_oracle.cpp`
//! (Microsoft SEAL 4.7.3).
//!
//! The JSON stores every integer as a `0x...` string and every byte blob as
//! lower-case hex. Signed values use 64-bit two's complement. `std.json`
//! cannot coerce those strings into integer fields, so the file is first
//! parsed into `std.json.Value`, then converted here. Malformed input returns
//! `error.InvalidArgument`; no untrusted length is trusted.

const std = @import("std");

pub const RawBgvBasic = struct {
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
    galois_keys: []u8,
    slots: []u64,
    plaintext: []u8,
    ciphertext: []u8,
    decrypted_plaintext: []u8,
    decrypted_slots: []u64,
    noise_budget: u32,
    add: []u8,
    decrypted_add_plaintext: []u8,
    add_plain: []u8,
    sub_plain: []u8,
    multiply_plain: []u8,
    product: []u8,
    square: []u8,
    relin: []u8,
    decrypted_product_plaintext: []u8,
    decrypted_product_slots: []u64,
    noise_budget_product_relin: u32,
    rotate_rows_1: []u8,
    rotate_columns: []u8,
    decrypted_rotate_rows_slots: []u64,
    decrypted_rotate_columns_slots: []u64,
    noise_budget_rotate_rows: u32,
    noise_budget_rotate_columns: u32,

    pub fn deinit(self: *RawBgvBasic) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeBytes(a, &self.params_bytes);
        freeBytes(a, &self.secret_key);
        freeBytes(a, &self.public_key);
        freeBytes(a, &self.relin_keys);
        freeBytes(a, &self.galois_keys);
        freeU64(a, &self.slots);
        freeBytes(a, &self.plaintext);
        freeBytes(a, &self.ciphertext);
        freeBytes(a, &self.decrypted_plaintext);
        freeU64(a, &self.decrypted_slots);
        freeBytes(a, &self.add);
        freeBytes(a, &self.decrypted_add_plaintext);
        freeBytes(a, &self.add_plain);
        freeBytes(a, &self.sub_plain);
        freeBytes(a, &self.multiply_plain);
        freeBytes(a, &self.product);
        freeBytes(a, &self.square);
        freeBytes(a, &self.relin);
        freeBytes(a, &self.decrypted_product_plaintext);
        freeU64(a, &self.decrypted_product_slots);
        freeBytes(a, &self.rotate_rows_1);
        freeBytes(a, &self.rotate_columns);
        freeU64(a, &self.decrypted_rotate_rows_slots);
        freeU64(a, &self.decrypted_rotate_columns_slots);
    }
};

pub const RawBgvModswitch = struct {
    allocator: std.mem.Allocator,

    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    params_bytes: []u8,
    parms_id: [4]u64,
    first_parms_id: [4]u64,
    secret_key: []u8,
    ciphertext: []u8,
    switched: []u8,
    decrypted_switched_plaintext: []u8,
    noise_budget_switched: u32,
    correction_factor_switched: u64,
    product: []u8,
    sum_balanced: []u8,
    decrypted_sum_plaintext: []u8,
    noise_budget_sum: u32,
    correction_factor_sum: u64,

    pub fn deinit(self: *RawBgvModswitch) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeBytes(a, &self.params_bytes);
        freeBytes(a, &self.secret_key);
        freeBytes(a, &self.ciphertext);
        freeBytes(a, &self.switched);
        freeBytes(a, &self.decrypted_switched_plaintext);
        freeBytes(a, &self.product);
        freeBytes(a, &self.sum_balanced);
        freeBytes(a, &self.decrypted_sum_plaintext);
    }
};

pub const RawBatchBfv = struct {
    allocator: std.mem.Allocator,

    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    slots: []u64,
    encoded: []u8,
    decoded: []u64,
    signed_values: []i64,
    signed_encoded: []u8,
    signed_decoded: []i64,

    pub fn deinit(self: *RawBatchBfv) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeU64(a, &self.slots);
        freeBytes(a, &self.encoded);
        freeU64(a, &self.decoded);
        freeI64(a, &self.signed_values);
        freeBytes(a, &self.signed_encoded);
        freeI64(a, &self.signed_decoded);
    }
};

pub const RawGaloisBfv = struct {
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
    galois_keys: []u8,
    slots: []u64,
    plaintext: []u8,
    ciphertext: []u8,
    rotate_rows_1: []u8,
    rotate_columns: []u8,
    decrypted_rotate_rows_slots: []u64,
    decrypted_rotate_columns_slots: []u64,
    noise_budget_rotate_rows: u32,
    noise_budget_rotate_columns: u32,

    pub fn deinit(self: *RawGaloisBfv) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeBytes(a, &self.params_bytes);
        freeBytes(a, &self.secret_key);
        freeBytes(a, &self.galois_keys);
        freeU64(a, &self.slots);
        freeBytes(a, &self.plaintext);
        freeBytes(a, &self.ciphertext);
        freeBytes(a, &self.rotate_rows_1);
        freeBytes(a, &self.rotate_columns);
        freeU64(a, &self.decrypted_rotate_rows_slots);
        freeU64(a, &self.decrypted_rotate_columns_slots);
    }
};

pub fn loadBgvBasic(allocator: std.mem.Allocator, json_bytes: []const u8) !RawBgvBasic {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawBgvBasic = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .params_bytes = &.{},
        .parms_id = @splat(0),
        .secret_key = &.{},
        .public_key = &.{},
        .relin_keys = &.{},
        .galois_keys = &.{},
        .slots = &.{},
        .plaintext = &.{},
        .ciphertext = &.{},
        .decrypted_plaintext = &.{},
        .decrypted_slots = &.{},
        .noise_budget = 0,
        .add = &.{},
        .decrypted_add_plaintext = &.{},
        .add_plain = &.{},
        .sub_plain = &.{},
        .multiply_plain = &.{},
        .product = &.{},
        .square = &.{},
        .relin = &.{},
        .decrypted_product_plaintext = &.{},
        .decrypted_product_slots = &.{},
        .noise_budget_product_relin = 0,
        .rotate_rows_1 = &.{},
        .rotate_columns = &.{},
        .decrypted_rotate_rows_slots = &.{},
        .decrypted_rotate_columns_slots = &.{},
        .noise_budget_rotate_rows = 0,
        .noise_budget_rotate_columns = 0,
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    result.public_key = try hexBytesField(allocator, obj, "public_key");
    result.relin_keys = try hexBytesField(allocator, obj, "relin_keys");
    result.galois_keys = try hexBytesField(allocator, obj, "galois_keys");
    result.slots = try hexU64ArrayField(allocator, obj, "slots");
    result.plaintext = try hexBytesField(allocator, obj, "plaintext");
    result.ciphertext = try hexBytesField(allocator, obj, "ciphertext");
    result.decrypted_plaintext = try hexBytesField(allocator, obj, "decrypted_plaintext");
    result.decrypted_slots = try hexU64ArrayField(allocator, obj, "decrypted_slots");
    result.noise_budget = try u32Field(obj, "noise_budget");
    result.add = try hexBytesField(allocator, obj, "add");
    result.decrypted_add_plaintext = try hexBytesField(allocator, obj, "decrypted_add_plaintext");
    result.add_plain = try hexBytesField(allocator, obj, "add_plain");
    result.sub_plain = try hexBytesField(allocator, obj, "sub_plain");
    result.multiply_plain = try hexBytesField(allocator, obj, "multiply_plain");
    result.product = try hexBytesField(allocator, obj, "product");
    result.square = try hexBytesField(allocator, obj, "square");
    result.relin = try hexBytesField(allocator, obj, "relin");
    result.decrypted_product_plaintext = try hexBytesField(allocator, obj, "decrypted_product_plaintext");
    result.decrypted_product_slots = try hexU64ArrayField(allocator, obj, "decrypted_product_slots");
    result.noise_budget_product_relin = try u32Field(obj, "noise_budget_product_relin");
    result.rotate_rows_1 = try hexBytesField(allocator, obj, "rotate_rows_1");
    result.rotate_columns = try hexBytesField(allocator, obj, "rotate_columns");
    result.decrypted_rotate_rows_slots = try hexU64ArrayField(allocator, obj, "decrypted_rotate_rows_slots");
    result.decrypted_rotate_columns_slots = try hexU64ArrayField(allocator, obj, "decrypted_rotate_columns_slots");
    result.noise_budget_rotate_rows = try u32Field(obj, "noise_budget_rotate_rows");
    result.noise_budget_rotate_columns = try u32Field(obj, "noise_budget_rotate_columns");

    return result;
}

pub fn loadBgvModswitch(allocator: std.mem.Allocator, json_bytes: []const u8) !RawBgvModswitch {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawBgvModswitch = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .params_bytes = &.{},
        .parms_id = @splat(0),
        .first_parms_id = @splat(0),
        .secret_key = &.{},
        .ciphertext = &.{},
        .switched = &.{},
        .decrypted_switched_plaintext = &.{},
        .noise_budget_switched = 0,
        .correction_factor_switched = 0,
        .product = &.{},
        .sum_balanced = &.{},
        .decrypted_sum_plaintext = &.{},
        .noise_budget_sum = 0,
        .correction_factor_sum = 0,
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.first_parms_id = try hexParmsIdField(obj, "first_parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    result.ciphertext = try hexBytesField(allocator, obj, "ciphertext");
    result.switched = try hexBytesField(allocator, obj, "switched");
    result.decrypted_switched_plaintext = try hexBytesField(allocator, obj, "decrypted_switched_plaintext");
    result.noise_budget_switched = try u32Field(obj, "noise_budget_switched");
    result.correction_factor_switched = try hexU64Field(obj, "correction_factor_switched");
    result.product = try hexBytesField(allocator, obj, "product");
    result.sum_balanced = try hexBytesField(allocator, obj, "sum_balanced");
    result.decrypted_sum_plaintext = try hexBytesField(allocator, obj, "decrypted_sum_plaintext");
    result.noise_budget_sum = try u32Field(obj, "noise_budget_sum");
    result.correction_factor_sum = try hexU64Field(obj, "correction_factor_sum");

    return result;
}

pub fn loadBatchBfv(allocator: std.mem.Allocator, json_bytes: []const u8) !RawBatchBfv {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawBatchBfv = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .slots = &.{},
        .encoded = &.{},
        .decoded = &.{},
        .signed_values = &.{},
        .signed_encoded = &.{},
        .signed_decoded = &.{},
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.slots = try hexU64ArrayField(allocator, obj, "slots");
    result.encoded = try hexBytesField(allocator, obj, "encoded");
    result.decoded = try hexU64ArrayField(allocator, obj, "decoded");
    result.signed_values = try hexI64ArrayField(allocator, obj, "signed_values");
    result.signed_encoded = try hexBytesField(allocator, obj, "signed_encoded");
    result.signed_decoded = try hexI64ArrayField(allocator, obj, "signed_decoded");

    return result;
}

pub fn loadGaloisBfv(allocator: std.mem.Allocator, json_bytes: []const u8) !RawGaloisBfv {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawGaloisBfv = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .params_bytes = &.{},
        .parms_id = @splat(0),
        .secret_key = &.{},
        .galois_keys = &.{},
        .slots = &.{},
        .plaintext = &.{},
        .ciphertext = &.{},
        .rotate_rows_1 = &.{},
        .rotate_columns = &.{},
        .decrypted_rotate_rows_slots = &.{},
        .decrypted_rotate_columns_slots = &.{},
        .noise_budget_rotate_rows = 0,
        .noise_budget_rotate_columns = 0,
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    result.galois_keys = try hexBytesField(allocator, obj, "galois_keys");
    result.slots = try hexU64ArrayField(allocator, obj, "slots");
    result.plaintext = try hexBytesField(allocator, obj, "plaintext");
    result.ciphertext = try hexBytesField(allocator, obj, "ciphertext");
    result.rotate_rows_1 = try hexBytesField(allocator, obj, "rotate_rows_1");
    result.rotate_columns = try hexBytesField(allocator, obj, "rotate_columns");
    result.decrypted_rotate_rows_slots = try hexU64ArrayField(allocator, obj, "decrypted_rotate_rows_slots");
    result.decrypted_rotate_columns_slots = try hexU64ArrayField(allocator, obj, "decrypted_rotate_columns_slots");
    result.noise_budget_rotate_rows = try u32Field(obj, "noise_budget_rotate_rows");
    result.noise_budget_rotate_columns = try u32Field(obj, "noise_budget_rotate_columns");

    return result;
}

fn freeBytes(allocator: std.mem.Allocator, slot: *[]u8) void {
    allocator.free(slot.*);
    slot.* = &.{};
}

fn freeU64(allocator: std.mem.Allocator, slot: *[]u64) void {
    allocator.free(slot.*);
    slot.* = &.{};
}

fn freeI64(allocator: std.mem.Allocator, slot: *[]i64) void {
    allocator.free(slot.*);
    slot.* = &.{};
}

fn parseRoot(allocator: std.mem.Allocator, json_bytes: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, json_bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidArgument,
    };
}

fn objectOf(root: std.json.Value) !std.json.ObjectMap {
    return switch (root) {
        .object => |obj| obj,
        else => error.InvalidArgument,
    };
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

fn dupeField(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]u8 {
    return allocator.dupe(u8, try stringField(obj, name));
}

fn hexU64Field(obj: std.json.ObjectMap, name: []const u8) !u64 {
    return parseHexU64(try stringField(obj, name));
}

fn usizeField(obj: std.json.ObjectMap, name: []const u8) !usize {
    return std.math.cast(usize, try hexU64Field(obj, name)) orelse error.InvalidArgument;
}

fn u8Field(obj: std.json.ObjectMap, name: []const u8) !u8 {
    return std.math.cast(u8, try hexU64Field(obj, name)) orelse error.InvalidArgument;
}

fn u32Field(obj: std.json.ObjectMap, name: []const u8) !u32 {
    return std.math.cast(u32, try hexU64Field(obj, name)) orelse error.InvalidArgument;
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

fn hexI64ArrayField(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]i64 {
    const value = try field(obj, name);
    if (value != .array) return error.InvalidArgument;
    const out = try allocator.alloc(i64, value.array.items.len);
    errdefer allocator.free(out);
    for (value.array.items, 0..) |item, i| {
        out[i] = switch (item) {
            .string => |s| @bitCast(try parseHexU64(s)),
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
        const hi = std.fmt.charToDigit(text[i * 2], 16) catch return error.InvalidArgument;
        const lo = std.fmt.charToDigit(text[i * 2 + 1], 16) catch return error.InvalidArgument;
        byte.* = (hi << 4) | lo;
    }
}
