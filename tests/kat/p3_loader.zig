//! Loader for the P3 KAT JSON files produced by `tests/oracle/p3_oracle.cpp`
//! (Microsoft SEAL 4.7.3, CKKS).
//!
//! The JSON stores every integer as a `0x...` string, every byte blob as
//! lower-case hex, and every f64 as the `0x...` bit pattern of its IEEE-754
//! double. `std.json` cannot coerce those strings, so the file is first
//! parsed into `std.json.Value`, then converted here. Malformed input returns
//! `error.InvalidArgument`; no untrusted length is trusted.

const std = @import("std");

pub const RawCkksBasic = struct {
    allocator: std.mem.Allocator,

    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    scale: f64,
    params_bytes: []u8,
    parms_id: [4]u64,
    first_parms_id: [4]u64,
    key_parms_id: [4]u64,
    secret_key: []u8,
    public_key: []u8,
    relin_keys: []u8,
    vector_values_re: []f64,
    vector_values_im: []f64,
    plaintext_vector: []u8,
    plaintext_int64: []u8,
    plaintext_scalar: []u8,
    ciphertext: []u8,
    decrypted: []u8,
    decoded_re: []f64,
    decoded_im: []f64,
    sum: []u8,
    sum_decrypted: []u8,
    sum_decoded_re: []f64,
    sum_decoded_im: []f64,
    product: []u8,
    product_decrypted: []u8,
    product_decoded_re: []f64,
    product_decoded_im: []f64,
    square: []u8,
    square_decrypted: []u8,
    square_decoded_re: []f64,
    square_decoded_im: []f64,
    relin: []u8,
    relin_decrypted: []u8,
    relin_decoded_re: []f64,
    relin_decoded_im: []f64,
    rescaled: []u8,
    rescaled_decrypted: []u8,
    rescaled_decoded_re: []f64,
    rescaled_decoded_im: []f64,
    switched: []u8,
    switched_decrypted: []u8,
    switched_decoded_re: []f64,
    switched_decoded_im: []f64,

    pub fn deinit(self: *RawCkksBasic) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeBytes(a, &self.params_bytes);
        freeBytes(a, &self.secret_key);
        freeBytes(a, &self.public_key);
        freeBytes(a, &self.relin_keys);
        freeF64(a, &self.vector_values_re);
        freeF64(a, &self.vector_values_im);
        freeBytes(a, &self.plaintext_vector);
        freeBytes(a, &self.plaintext_int64);
        freeBytes(a, &self.plaintext_scalar);
        freeBytes(a, &self.ciphertext);
        freeBytes(a, &self.decrypted);
        freeF64(a, &self.decoded_re);
        freeF64(a, &self.decoded_im);
        freeBytes(a, &self.sum);
        freeBytes(a, &self.sum_decrypted);
        freeF64(a, &self.sum_decoded_re);
        freeF64(a, &self.sum_decoded_im);
        freeBytes(a, &self.product);
        freeBytes(a, &self.product_decrypted);
        freeF64(a, &self.product_decoded_re);
        freeF64(a, &self.product_decoded_im);
        freeBytes(a, &self.square);
        freeBytes(a, &self.square_decrypted);
        freeF64(a, &self.square_decoded_re);
        freeF64(a, &self.square_decoded_im);
        freeBytes(a, &self.relin);
        freeBytes(a, &self.relin_decrypted);
        freeF64(a, &self.relin_decoded_re);
        freeF64(a, &self.relin_decoded_im);
        freeBytes(a, &self.rescaled);
        freeBytes(a, &self.rescaled_decrypted);
        freeF64(a, &self.rescaled_decoded_re);
        freeF64(a, &self.rescaled_decoded_im);
        freeBytes(a, &self.switched);
        freeBytes(a, &self.switched_decrypted);
        freeF64(a, &self.switched_decoded_re);
        freeF64(a, &self.switched_decoded_im);
    }
};

pub const RawCkksEncoder = struct {
    allocator: std.mem.Allocator,

    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    scale: f64,
    params_bytes: []u8,
    parms_id: [4]u64,
    secret_key: []u8,
    root_powers: []f64,
    inv_root_powers: []f64,
    matrix_reps_index_map: []u64,
    complex_values_re: []f64,
    complex_values_im: []f64,
    plaintext_complex: []u8,
    complex_decoded_re: []f64,
    complex_decoded_im: []f64,
    plaintext_padded: []u8,
    plaintext_neg_scalar: []u8,
    plaintext_big_scalar: []u8,
    plaintext_int64: []u8,
    plain_modswitch: []u8,
    plain_modswitch_decoded_re: []f64,
    plain_modswitch_decoded_im: []f64,

    pub fn deinit(self: *RawCkksEncoder) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeBytes(a, &self.params_bytes);
        freeBytes(a, &self.secret_key);
        freeF64(a, &self.root_powers);
        freeF64(a, &self.inv_root_powers);
        freeU64(a, &self.matrix_reps_index_map);
        freeF64(a, &self.complex_values_re);
        freeF64(a, &self.complex_values_im);
        freeBytes(a, &self.plaintext_complex);
        freeF64(a, &self.complex_decoded_re);
        freeF64(a, &self.complex_decoded_im);
        freeBytes(a, &self.plaintext_padded);
        freeBytes(a, &self.plaintext_neg_scalar);
        freeBytes(a, &self.plaintext_big_scalar);
        freeBytes(a, &self.plaintext_int64);
        freeBytes(a, &self.plain_modswitch);
        freeF64(a, &self.plain_modswitch_decoded_re);
        freeF64(a, &self.plain_modswitch_decoded_im);
    }
};

pub const RawCkksRotation = struct {
    allocator: std.mem.Allocator,

    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    scale: f64,
    params_bytes: []u8,
    parms_id: [4]u64,
    secret_key: []u8,
    galois_keys: []u8,
    vector_values_re: []f64,
    vector_values_im: []f64,
    ciphertext: []u8,
    rotated_1: []u8,
    rotated_1_decrypted: []u8,
    rotated_1_decoded_re: []f64,
    rotated_1_decoded_im: []f64,
    rotated_m1: []u8,
    rotated_m1_decrypted: []u8,
    rotated_m1_decoded_re: []f64,
    rotated_m1_decoded_im: []f64,
    conjugated: []u8,
    conjugated_decrypted: []u8,
    conjugated_decoded_re: []f64,
    conjugated_decoded_im: []f64,
    rescaled: []u8,
    rescaled_rotated: []u8,
    rescaled_rotated_decrypted: []u8,
    rescaled_rotated_decoded_re: []f64,
    rescaled_rotated_decoded_im: []f64,
    rescaled_conjugated: []u8,
    rescaled_conjugated_decrypted: []u8,
    rescaled_conjugated_decoded_re: []f64,
    rescaled_conjugated_decoded_im: []f64,

    pub fn deinit(self: *RawCkksRotation) void {
        const a = self.allocator;
        freeBytes(a, &self.seal_commit);
        freeU64(a, &self.coeff_modulus);
        freeBytes(a, &self.params_bytes);
        freeBytes(a, &self.secret_key);
        freeBytes(a, &self.galois_keys);
        freeF64(a, &self.vector_values_re);
        freeF64(a, &self.vector_values_im);
        freeBytes(a, &self.ciphertext);
        freeBytes(a, &self.rotated_1);
        freeBytes(a, &self.rotated_1_decrypted);
        freeF64(a, &self.rotated_1_decoded_re);
        freeF64(a, &self.rotated_1_decoded_im);
        freeBytes(a, &self.rotated_m1);
        freeBytes(a, &self.rotated_m1_decrypted);
        freeF64(a, &self.rotated_m1_decoded_re);
        freeF64(a, &self.rotated_m1_decoded_im);
        freeBytes(a, &self.conjugated);
        freeBytes(a, &self.conjugated_decrypted);
        freeF64(a, &self.conjugated_decoded_re);
        freeF64(a, &self.conjugated_decoded_im);
        freeBytes(a, &self.rescaled);
        freeBytes(a, &self.rescaled_rotated);
        freeBytes(a, &self.rescaled_rotated_decrypted);
        freeF64(a, &self.rescaled_rotated_decoded_re);
        freeF64(a, &self.rescaled_rotated_decoded_im);
        freeBytes(a, &self.rescaled_conjugated);
        freeBytes(a, &self.rescaled_conjugated_decrypted);
        freeF64(a, &self.rescaled_conjugated_decoded_re);
        freeF64(a, &self.rescaled_conjugated_decoded_im);
    }
};

pub fn loadCkksBasic(allocator: std.mem.Allocator, json_bytes: []const u8) !RawCkksBasic {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawCkksBasic = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .scale = 0,
        .params_bytes = &.{},
        .parms_id = @splat(0),
        .first_parms_id = @splat(0),
        .key_parms_id = @splat(0),
        .secret_key = &.{},
        .public_key = &.{},
        .relin_keys = &.{},
        .vector_values_re = &.{},
        .vector_values_im = &.{},
        .plaintext_vector = &.{},
        .plaintext_int64 = &.{},
        .plaintext_scalar = &.{},
        .ciphertext = &.{},
        .decrypted = &.{},
        .decoded_re = &.{},
        .decoded_im = &.{},
        .sum = &.{},
        .sum_decrypted = &.{},
        .sum_decoded_re = &.{},
        .sum_decoded_im = &.{},
        .product = &.{},
        .product_decrypted = &.{},
        .product_decoded_re = &.{},
        .product_decoded_im = &.{},
        .square = &.{},
        .square_decrypted = &.{},
        .square_decoded_re = &.{},
        .square_decoded_im = &.{},
        .relin = &.{},
        .relin_decrypted = &.{},
        .relin_decoded_re = &.{},
        .relin_decoded_im = &.{},
        .rescaled = &.{},
        .rescaled_decrypted = &.{},
        .rescaled_decoded_re = &.{},
        .rescaled_decoded_im = &.{},
        .switched = &.{},
        .switched_decrypted = &.{},
        .switched_decoded_re = &.{},
        .switched_decoded_im = &.{},
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.scale = try f64Field(obj, "scale_hex");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.first_parms_id = try hexParmsIdField(obj, "first_parms_id");
    result.key_parms_id = try hexParmsIdField(obj, "key_parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    result.public_key = try hexBytesField(allocator, obj, "public_key");
    result.relin_keys = try hexBytesField(allocator, obj, "relin_keys");
    result.vector_values_re = try f64ArrayField(allocator, obj, "vector_values_re");
    result.vector_values_im = try f64ArrayField(allocator, obj, "vector_values_im");
    result.plaintext_vector = try hexBytesField(allocator, obj, "plaintext_vector");
    result.plaintext_int64 = try hexBytesField(allocator, obj, "plaintext_int64");
    result.plaintext_scalar = try hexBytesField(allocator, obj, "plaintext_scalar");
    result.ciphertext = try hexBytesField(allocator, obj, "ciphertext");
    result.decrypted = try hexBytesField(allocator, obj, "decrypted");
    result.decoded_re = try f64ArrayField(allocator, obj, "decoded_re");
    result.decoded_im = try f64ArrayField(allocator, obj, "decoded_im");
    result.sum = try hexBytesField(allocator, obj, "sum");
    result.sum_decrypted = try hexBytesField(allocator, obj, "sum_decrypted");
    result.sum_decoded_re = try f64ArrayField(allocator, obj, "sum_decoded_re");
    result.sum_decoded_im = try f64ArrayField(allocator, obj, "sum_decoded_im");
    result.product = try hexBytesField(allocator, obj, "product");
    result.product_decrypted = try hexBytesField(allocator, obj, "product_decrypted");
    result.product_decoded_re = try f64ArrayField(allocator, obj, "product_decoded_re");
    result.product_decoded_im = try f64ArrayField(allocator, obj, "product_decoded_im");
    result.square = try hexBytesField(allocator, obj, "square");
    result.square_decrypted = try hexBytesField(allocator, obj, "square_decrypted");
    result.square_decoded_re = try f64ArrayField(allocator, obj, "square_decoded_re");
    result.square_decoded_im = try f64ArrayField(allocator, obj, "square_decoded_im");
    result.relin = try hexBytesField(allocator, obj, "relin");
    result.relin_decrypted = try hexBytesField(allocator, obj, "relin_decrypted");
    result.relin_decoded_re = try f64ArrayField(allocator, obj, "relin_decoded_re");
    result.relin_decoded_im = try f64ArrayField(allocator, obj, "relin_decoded_im");
    result.rescaled = try hexBytesField(allocator, obj, "rescaled");
    result.rescaled_decrypted = try hexBytesField(allocator, obj, "rescaled_decrypted");
    result.rescaled_decoded_re = try f64ArrayField(allocator, obj, "rescaled_decoded_re");
    result.rescaled_decoded_im = try f64ArrayField(allocator, obj, "rescaled_decoded_im");
    result.switched = try hexBytesField(allocator, obj, "switched");
    result.switched_decrypted = try hexBytesField(allocator, obj, "switched_decrypted");
    result.switched_decoded_re = try f64ArrayField(allocator, obj, "switched_decoded_re");
    result.switched_decoded_im = try f64ArrayField(allocator, obj, "switched_decoded_im");

    return result;
}

pub fn loadCkksEncoder(allocator: std.mem.Allocator, json_bytes: []const u8) !RawCkksEncoder {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawCkksEncoder = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .scale = 0,
        .params_bytes = &.{},
        .parms_id = @splat(0),
        .secret_key = &.{},
        .root_powers = &.{},
        .inv_root_powers = &.{},
        .matrix_reps_index_map = &.{},
        .complex_values_re = &.{},
        .complex_values_im = &.{},
        .plaintext_complex = &.{},
        .complex_decoded_re = &.{},
        .complex_decoded_im = &.{},
        .plaintext_padded = &.{},
        .plaintext_neg_scalar = &.{},
        .plaintext_big_scalar = &.{},
        .plaintext_int64 = &.{},
        .plain_modswitch = &.{},
        .plain_modswitch_decoded_re = &.{},
        .plain_modswitch_decoded_im = &.{},
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.scale = try f64Field(obj, "scale_hex");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    result.root_powers = try f64ArrayField(allocator, obj, "root_powers");
    result.inv_root_powers = try f64ArrayField(allocator, obj, "inv_root_powers");
    result.matrix_reps_index_map = try hexU64ArrayField(allocator, obj, "matrix_reps_index_map");
    result.complex_values_re = try f64ArrayField(allocator, obj, "complex_values_re");
    result.complex_values_im = try f64ArrayField(allocator, obj, "complex_values_im");
    result.plaintext_complex = try hexBytesField(allocator, obj, "plaintext_complex");
    result.complex_decoded_re = try f64ArrayField(allocator, obj, "complex_decoded_re");
    result.complex_decoded_im = try f64ArrayField(allocator, obj, "complex_decoded_im");
    result.plaintext_padded = try hexBytesField(allocator, obj, "plaintext_padded");
    result.plaintext_neg_scalar = try hexBytesField(allocator, obj, "plaintext_neg_scalar");
    result.plaintext_big_scalar = try hexBytesField(allocator, obj, "plaintext_big_scalar");
    result.plaintext_int64 = try hexBytesField(allocator, obj, "plaintext_int64");
    result.plain_modswitch = try hexBytesField(allocator, obj, "plain_modswitch");
    result.plain_modswitch_decoded_re = try f64ArrayField(allocator, obj, "plain_modswitch_decoded_re");
    result.plain_modswitch_decoded_im = try f64ArrayField(allocator, obj, "plain_modswitch_decoded_im");

    return result;
}

pub fn loadCkksRotation(allocator: std.mem.Allocator, json_bytes: []const u8) !RawCkksRotation {
    var parsed = try parseRoot(allocator, json_bytes);
    defer parsed.deinit();
    const obj = try objectOf(parsed.value);

    var result: RawCkksRotation = .{
        .allocator = allocator,
        .seal_commit = &.{},
        .poly_modulus_degree = 0,
        .scheme = 0,
        .coeff_modulus = &.{},
        .plain_modulus = 0,
        .seed = @splat(0),
        .scale = 0,
        .params_bytes = &.{},
        .parms_id = @splat(0),
        .secret_key = &.{},
        .galois_keys = &.{},
        .vector_values_re = &.{},
        .vector_values_im = &.{},
        .ciphertext = &.{},
        .rotated_1 = &.{},
        .rotated_1_decrypted = &.{},
        .rotated_1_decoded_re = &.{},
        .rotated_1_decoded_im = &.{},
        .rotated_m1 = &.{},
        .rotated_m1_decrypted = &.{},
        .rotated_m1_decoded_re = &.{},
        .rotated_m1_decoded_im = &.{},
        .conjugated = &.{},
        .conjugated_decrypted = &.{},
        .conjugated_decoded_re = &.{},
        .conjugated_decoded_im = &.{},
        .rescaled = &.{},
        .rescaled_rotated = &.{},
        .rescaled_rotated_decrypted = &.{},
        .rescaled_rotated_decoded_re = &.{},
        .rescaled_rotated_decoded_im = &.{},
        .rescaled_conjugated = &.{},
        .rescaled_conjugated_decrypted = &.{},
        .rescaled_conjugated_decoded_re = &.{},
        .rescaled_conjugated_decoded_im = &.{},
    };
    errdefer result.deinit();

    result.seal_commit = try dupeField(allocator, obj, "seal_commit");
    result.poly_modulus_degree = try usizeField(obj, "poly_modulus_degree");
    result.scheme = try u8Field(obj, "scheme");
    result.coeff_modulus = try hexU64ArrayField(allocator, obj, "coeff_modulus");
    result.plain_modulus = try hexU64Field(obj, "plain_modulus");
    result.seed = try hexU64Fixed(8, obj, "seed");
    result.scale = try f64Field(obj, "scale_hex");
    result.params_bytes = try hexBytesField(allocator, obj, "params_bytes");
    result.parms_id = try hexParmsIdField(obj, "parms_id");
    result.secret_key = try hexBytesField(allocator, obj, "secret_key");
    result.galois_keys = try hexBytesField(allocator, obj, "galois_keys");
    result.vector_values_re = try f64ArrayField(allocator, obj, "vector_values_re");
    result.vector_values_im = try f64ArrayField(allocator, obj, "vector_values_im");
    result.ciphertext = try hexBytesField(allocator, obj, "ciphertext");
    result.rotated_1 = try hexBytesField(allocator, obj, "rotated_1");
    result.rotated_1_decrypted = try hexBytesField(allocator, obj, "rotated_1_decrypted");
    result.rotated_1_decoded_re = try f64ArrayField(allocator, obj, "rotated_1_decoded_re");
    result.rotated_1_decoded_im = try f64ArrayField(allocator, obj, "rotated_1_decoded_im");
    result.rotated_m1 = try hexBytesField(allocator, obj, "rotated_m1");
    result.rotated_m1_decrypted = try hexBytesField(allocator, obj, "rotated_m1_decrypted");
    result.rotated_m1_decoded_re = try f64ArrayField(allocator, obj, "rotated_m1_decoded_re");
    result.rotated_m1_decoded_im = try f64ArrayField(allocator, obj, "rotated_m1_decoded_im");
    result.conjugated = try hexBytesField(allocator, obj, "conjugated");
    result.conjugated_decrypted = try hexBytesField(allocator, obj, "conjugated_decrypted");
    result.conjugated_decoded_re = try f64ArrayField(allocator, obj, "conjugated_decoded_re");
    result.conjugated_decoded_im = try f64ArrayField(allocator, obj, "conjugated_decoded_im");
    result.rescaled = try hexBytesField(allocator, obj, "rescaled");
    result.rescaled_rotated = try hexBytesField(allocator, obj, "rescaled_rotated");
    result.rescaled_rotated_decrypted = try hexBytesField(allocator, obj, "rescaled_rotated_decrypted");
    result.rescaled_rotated_decoded_re = try f64ArrayField(allocator, obj, "rescaled_rotated_decoded_re");
    result.rescaled_rotated_decoded_im = try f64ArrayField(allocator, obj, "rescaled_rotated_decoded_im");
    result.rescaled_conjugated = try hexBytesField(allocator, obj, "rescaled_conjugated");
    result.rescaled_conjugated_decrypted = try hexBytesField(allocator, obj, "rescaled_conjugated_decrypted");
    result.rescaled_conjugated_decoded_re = try f64ArrayField(allocator, obj, "rescaled_conjugated_decoded_re");
    result.rescaled_conjugated_decoded_im = try f64ArrayField(allocator, obj, "rescaled_conjugated_decoded_im");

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

fn freeF64(allocator: std.mem.Allocator, slot: *[]f64) void {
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

fn f64Field(obj: std.json.ObjectMap, name: []const u8) !f64 {
    return @bitCast(try parseHexU64(try stringField(obj, name)));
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

/// Parses an array of `0x...` strings into f64 values via their bit patterns.
fn f64ArrayField(allocator: std.mem.Allocator, obj: std.json.ObjectMap, name: []const u8) ![]f64 {
    const value = try field(obj, name);
    if (value != .array) return error.InvalidArgument;
    const out = try allocator.alloc(f64, value.array.items.len);
    errdefer allocator.free(out);
    for (value.array.items, 0..) |item, i| {
        out[i] = switch (item) {
            .string => |s| @as(f64, @bitCast(try parseHexU64(s))),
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
