/// Hard limits shared with Microsoft SEAL 4.7.3 (`util/defines.h` and
/// `util/global_data.h`). Values are part of the serialization/parameter
/// compatibility contract; do not change them independently.
pub const min_poly_modulus_degree: usize = 2;
pub const max_poly_modulus_degree: usize = 131072;
pub const max_coeff_mod_count: usize = 256;
pub const min_ciphertext_size: usize = 2;
pub const max_ciphertext_size: usize = 16;
/// Largest bit count of an internal RNS prime (product fits in `u128` limbs).
pub const max_mod_bits: u8 = 61;
/// Largest bit count of a user-supplied modulus (the top bit is left free so
/// the product of two residues fits in a `u128`).
pub const max_user_mod_bits: u8 = 60;
pub const prng_seed_uint64_count: usize = 8;
pub const prng_seed_byte_count: usize = 64;
pub const seal_magic: u16 = 0xA15E;
pub const seal_header_size: u8 = 16;
