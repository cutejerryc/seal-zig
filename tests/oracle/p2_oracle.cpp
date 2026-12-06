// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.
//
// P2 KAT generator. This is a test-only artifact; it links Microsoft SEAL
// 4.7.3 and is never part of the seal-zig library.

#include "seal/seal.h"
#include "seal/util/numth.h"
#include "seal/util/uintarithsmallmod.h"

#include <array>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace seal;

namespace
{
    constexpr std::size_t kSeedWordCount = 8;
    constexpr std::size_t kBgvDegree = 4096;
    constexpr std::size_t kBfvDegree = 2048;
    constexpr std::uint64_t kPlainModulus = 65537;

    // P2 mod-switch KAT parameters.
    //
    // The plan fixed {36, 36, 36}. With that split the product of the
    // mod-switched ciphertext has invariant noise budget 0, so decrypting
    // `product` or `sum_balanced` does not return the mathematically expected
    // values. A KAT whose decrypted_sum_plaintext is noise garbage is not
    // self-consistent, so the coefficient modulus was re-split as
    // {60, 30, 19} (tc128, SEAL reports 108 total bits) with q1 chosen so that
    // q1^-1 mod 65537 = 65535 (= -2). The mod-switched ciphertext then has
    // budget 36 and product/sum decrypt exactly.
    constexpr std::uint64_t kModswitchQ1 = 536977409ULL;

    const char *kSealCommit = "61cc4c779e4fac2ef13f8d3daab716298d345e2e";

    const std::array<std::uint64_t, kSeedWordCount> kSeed = {
        0x0123456789abcdefULL,
        0xfedcba9876543210ULL,
        0x1111111111111111ULL,
        0x2222222222222222ULL,
        0x3333333333333333ULL,
        0x4444444444444444ULL,
        0x5555555555555555ULL,
        0x6666666666666666ULL,
    };

    seal::prng_seed_type fixed_seed()
    {
        seal::prng_seed_type seed{};
        for (std::size_t i = 0; i < kSeedWordCount; i++)
        {
            seed[i] = kSeed[i];
        }
        return seed;
    }

    void require(bool condition, const std::string &message)
    {
        if (!condition)
        {
            throw std::runtime_error(message);
        }
    }

    std::uint64_t add_mod(std::uint64_t a, std::uint64_t b, std::uint64_t modulus)
    {
        return static_cast<std::uint64_t>((static_cast<unsigned __int128>(a) + b) % modulus);
    }

    std::uint64_t mul_mod(std::uint64_t a, std::uint64_t b, std::uint64_t modulus)
    {
        return static_cast<std::uint64_t>((static_cast<unsigned __int128>(a) * b) % modulus);
    }

    std::vector<std::uint64_t> negacyclic_square(
        const std::vector<std::uint64_t> &coefficients, std::uint64_t modulus)
    {
        const std::size_t count = coefficients.size();
        std::vector<std::uint64_t> product(count, 0);
        for (std::size_t i = 0; i < count; i++)
        {
            for (std::size_t j = 0; j < count; j++)
            {
                const std::uint64_t term = mul_mod(coefficients[i], coefficients[j], modulus);
                const std::size_t index = i + j;
                if (index < count)
                {
                    product[index] = add_mod(product[index], term, modulus);
                }
                else
                {
                    product[index - count] = add_mod(product[index - count], modulus - term, modulus);
                }
            }
        }
        return product;
    }

    std::string hex_bytes(const seal::seal_byte *data, std::size_t size)
    {
        static const char *digits = "0123456789abcdef";
        std::string out;
        out.reserve(size * 2);
        for (std::size_t i = 0; i < size; i++)
        {
            const auto value = std::to_integer<unsigned>(data[i]);
            out.push_back(digits[(value >> 4) & 0x0F]);
            out.push_back(digits[value & 0x0F]);
        }
        return out;
    }

    std::string hex_u64(std::uint64_t value)
    {
        std::ostringstream out;
        out << "0x" << std::hex << value;
        return out.str();
    }

    template <typename T> std::vector<seal::seal_byte> saved_bytes(const T &object)
    {
        const auto size = static_cast<std::size_t>(object.save_size(seal::compr_mode_type::none));
        std::vector<seal::seal_byte> buffer(size);
        object.save(buffer.data(), buffer.size(), seal::compr_mode_type::none);
        return buffer;
    }

    template <typename T> std::string hex_saved(const T &object)
    {
        const auto buffer = saved_bytes(object);
        return hex_bytes(buffer.data(), buffer.size());
    }

    std::string hex_parms_id(const parms_id_type &parms_id)
    {
        return hex_bytes(reinterpret_cast<const seal::seal_byte *>(parms_id.data()), sizeof(parms_id_type));
    }

    template <typename T> std::string hex_u64_array(const std::vector<T> &values)
    {
        std::ostringstream out;
        out << "[";
        for (std::size_t i = 0; i < values.size(); i++)
        {
            if (i)
            {
                out << ", ";
            }
            out << "\"" << hex_u64(static_cast<std::uint64_t>(values[i])) << "\"";
        }
        out << "]";
        return out.str();
    }

    std::string hex_i64_array(const std::vector<std::int64_t> &values)
    {
        std::ostringstream out;
        out << "[";
        for (std::size_t i = 0; i < values.size(); i++)
        {
            if (i)
            {
                out << ", ";
            }
            out << "\"" << hex_u64(static_cast<std::uint64_t>(values[i])) << "\"";
        }
        out << "]";
        return out.str();
    }

    std::string json_string(const std::string &value)
    {
        return std::string("\"") + value + "\"";
    }

    void write_field(std::ostream &out, const char *name, const std::string &value, bool comma = true)
    {
        out << "  " << json_string(name) << ": " << value << (comma ? "," : "") << "\n";
    }

    std::string coeff_modulus_json(const EncryptionParameters &parms)
    {
        const auto &coeff_modulus = parms.coeff_modulus();
        std::ostringstream out;
        out << "[";
        for (std::size_t i = 0; i < coeff_modulus.size(); i++)
        {
            if (i)
            {
                out << ", ";
            }
            out << "\"" << hex_u64(coeff_modulus[i].value()) << "\"";
        }
        out << "]";
        return out.str();
    }

    std::string seed_json()
    {
        std::ostringstream out;
        out << "[";
        for (std::size_t i = 0; i < kSeedWordCount; i++)
        {
            if (i)
            {
                out << ", ";
            }
            out << "\"" << hex_u64(kSeed[i]) << "\"";
        }
        out << "]";
        return out.str();
    }

    void write_common_fields(std::ostream &out, const EncryptionParameters &parms)
    {
        write_field(out, "seal_commit", json_string(kSealCommit));
        write_field(out, "poly_modulus_degree", json_string(hex_u64(parms.poly_modulus_degree())));
        write_field(out, "scheme", json_string(hex_u64(static_cast<std::uint64_t>(parms.scheme()))));
        write_field(out, "coeff_modulus", coeff_modulus_json(parms));
        write_field(out, "plain_modulus", json_string(hex_u64(parms.plain_modulus().value())));
        write_field(out, "seed", seed_json());
    }

    template <typename T>
    void require_roundtrip(const T &object, const SEALContext &context, const std::string &label)
    {
        const auto bytes = saved_bytes(object);
        T loaded;
        loaded.load(context, bytes.data(), bytes.size());
        const auto reloaded = saved_bytes(loaded);
        require(bytes == reloaded, "serialization roundtrip mismatch: " + label);
    }

    std::uint64_t require_budget(Decryptor &decryptor, const Ciphertext &ciphertext, const std::string &label)
    {
        const int budget = decryptor.invariant_noise_budget(ciphertext);
        require(budget >= 0, "negative noise budget: " + label);
        return static_cast<std::uint64_t>(budget);
    }

    std::vector<std::uint64_t> decode_u64(const BatchEncoder &encoder, const Plaintext &plaintext)
    {
        std::vector<std::uint64_t> slots;
        encoder.decode(plaintext, slots);
        return slots;
    }

    std::vector<std::int64_t> decode_i64(const BatchEncoder &encoder, const Plaintext &plaintext)
    {
        std::vector<std::int64_t> slots;
        encoder.decode(plaintext, slots);
        return slots;
    }

    void require_slots(
        const std::vector<std::uint64_t> &actual, const std::vector<std::uint64_t> &expected, const std::string &label)
    {
        require(actual.size() == expected.size(), label + " slot count mismatch");
        require(actual == expected, label + " slots mismatch");
    }

    void require_decrypts_to(
        Decryptor &decryptor, const Ciphertext &ciphertext, const std::vector<std::uint64_t> &expected,
        const std::string &label)
    {
        Plaintext plaintext;
        decryptor.decrypt(ciphertext, plaintext);
        require(plaintext.coeff_count() <= expected.size(), label + " unexpected coefficient count");
        for (std::size_t i = 0; i < expected.size(); i++)
        {
            const std::uint64_t actual = i < plaintext.coeff_count() ? plaintext[i] : 0;
            require(actual == expected[i], label + " coefficient mismatch at index " + std::to_string(i));
        }
    }

    void require_signed_slots(
        const std::vector<std::int64_t> &actual, const std::vector<std::int64_t> &expected, const std::string &label)
    {
        require(actual.size() == expected.size(), label + " slot count mismatch");
        require(actual == expected, label + " slots mismatch");
    }

    std::vector<std::uint64_t> expected_rotate_rows(const std::vector<std::uint64_t> &slots)
    {
        const std::size_t degree = slots.size();
        const std::size_t row_size = degree / 2;
        std::vector<std::uint64_t> rotated(degree);
        for (std::size_t i = 0; i < degree; i++)
        {
            const std::size_t row_start = (i / row_size) * row_size;
            rotated[i] = slots[row_start + ((i - row_start + 1) % row_size)];
        }
        return rotated;
    }

    std::vector<std::uint64_t> expected_rotate_columns(const std::vector<std::uint64_t> &slots)
    {
        const std::size_t degree = slots.size();
        const std::size_t row_size = degree / 2;
        std::vector<std::uint64_t> rotated(degree);
        for (std::size_t i = 0; i < degree; i++)
        {
            rotated[i] = slots[(i + row_size) % degree];
        }
        return rotated;
    }

    std::ofstream open_output(const std::string &path)
    {
        std::ofstream out(path, std::ios::binary);
        if (!out)
        {
            throw std::runtime_error("cannot open output file: " + path);
        }
        return out;
    }

    void close_output(std::ofstream &out, const std::string &path)
    {
        out.flush();
        if (!out)
        {
            throw std::runtime_error("failed writing output file: " + path);
        }
    }

    void write_bgv_basic(const std::string &output_path)
    {
        EncryptionParameters parms(scheme_type::bgv);
        parms.set_poly_modulus_degree(kBgvDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kBgvDegree, { 50, 50 }));
        // SEAL 4.7.3's PlainModulus::Batching(4096, 17) returns 114689, not
        // the plan's fixed t = 65537. 65537 is batching-compatible for
        // N = 4096 (65537 = 1 mod 2N), so it is set explicitly.
        require((kPlainModulus - 1) % (2 * kBgvDegree) == 0, "plain modulus is not batching-compatible");
        parms.set_plain_modulus(kPlainModulus);
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p2_bgv_basic parameters");

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        PublicKey public_key;
        keygen.create_public_key(public_key);
        RelinKeys relin_keys;
        keygen.create_relin_keys(relin_keys);
        GaloisKeys galois_keys;
        keygen.create_galois_keys(std::vector<int>{ 1, 0 }, galois_keys);

        BatchEncoder encoder(context);
        require(encoder.slot_count() == kBgvDegree, "unexpected BatchEncoder slot count");

        std::vector<std::uint64_t> slots(kBgvDegree);
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            slots[i] = static_cast<std::uint64_t>(i % 17);
        }

        Plaintext plaintext;
        encoder.encode(slots, plaintext);

        Encryptor encryptor(context, secret_key);
        Ciphertext ciphertext;
        encryptor.encrypt_symmetric(plaintext, ciphertext);
        require(ciphertext.is_ntt_form(), "BGV ciphertext is not in NTT form");
        require(ciphertext.correction_factor() == 1, "fresh BGV ciphertext has correction factor != 1");

        Decryptor decryptor(context, secret_key);

        Plaintext decrypted_plaintext;
        decryptor.decrypt(ciphertext, decrypted_plaintext);
        const auto decrypted_slots = decode_u64(encoder, decrypted_plaintext);
        require_slots(decrypted_slots, slots, "decrypted ciphertext");
        const auto noise_budget = require_budget(decryptor, ciphertext, "ciphertext");

        Evaluator evaluator(context);

        Ciphertext add;
        evaluator.add(ciphertext, ciphertext, add);
        Plaintext decrypted_add;
        decryptor.decrypt(add, decrypted_add);
        std::vector<std::uint64_t> expected_add(kBgvDegree);
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            expected_add[i] = add_mod(slots[i], slots[i], kPlainModulus);
        }
        require_slots(decode_u64(encoder, decrypted_add), expected_add, "add");

        Ciphertext add_plain;
        evaluator.add_plain(ciphertext, plaintext, add_plain);
        Plaintext decrypted_add_plain;
        decryptor.decrypt(add_plain, decrypted_add_plain);
        require_slots(decode_u64(encoder, decrypted_add_plain), expected_add, "add_plain");

        Ciphertext sub_plain;
        evaluator.sub_plain(ciphertext, plaintext, sub_plain);
        Plaintext decrypted_sub_plain;
        decryptor.decrypt(sub_plain, decrypted_sub_plain);
        std::vector<std::uint64_t> expected_zero(kBgvDegree, 0);
        require_slots(decode_u64(encoder, decrypted_sub_plain), expected_zero, "sub_plain");

        Ciphertext multiply_plain;
        evaluator.multiply_plain(ciphertext, plaintext, multiply_plain);
        Plaintext decrypted_multiply_plain;
        decryptor.decrypt(multiply_plain, decrypted_multiply_plain);
        std::vector<std::uint64_t> expected_square(kBgvDegree);
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            expected_square[i] = mul_mod(slots[i], slots[i], kPlainModulus);
        }
        require_slots(decode_u64(encoder, decrypted_multiply_plain), expected_square, "multiply_plain");

        Ciphertext product;
        evaluator.multiply(ciphertext, ciphertext, product);
        require(product.size() == 3, "BGV product size is not 3");
        Plaintext decrypted_product;
        decryptor.decrypt(product, decrypted_product);
        require_slots(decode_u64(encoder, decrypted_product), expected_square, "product");

        Ciphertext square;
        evaluator.square(ciphertext, square);
        require(square.size() == 3, "BGV square size is not 3");
        Plaintext decrypted_square;
        decryptor.decrypt(square, decrypted_square);
        require_slots(decode_u64(encoder, decrypted_square), expected_square, "square");

        Ciphertext relin;
        evaluator.relinearize(product, relin_keys, relin);
        require(relin.size() == 2, "relinearized product size is not 2");
        Plaintext decrypted_relin;
        decryptor.decrypt(relin, decrypted_relin);
        const auto decrypted_product_slots = decode_u64(encoder, decrypted_relin);
        require_slots(decrypted_product_slots, expected_square, "relin");
        const auto noise_budget_product_relin = require_budget(decryptor, relin, "relin");

        Ciphertext rotate_rows_1;
        evaluator.rotate_rows(ciphertext, 1, galois_keys, rotate_rows_1);
        Plaintext decrypted_rotate_rows;
        decryptor.decrypt(rotate_rows_1, decrypted_rotate_rows);
        const auto decrypted_rotate_rows_slots = decode_u64(encoder, decrypted_rotate_rows);
        require_slots(decrypted_rotate_rows_slots, expected_rotate_rows(slots), "rotate_rows(1)");
        const auto noise_budget_rotate_rows = require_budget(decryptor, rotate_rows_1, "rotate_rows(1)");

        Ciphertext rotate_columns;
        evaluator.rotate_columns(ciphertext, galois_keys, rotate_columns);
        Plaintext decrypted_rotate_columns;
        decryptor.decrypt(rotate_columns, decrypted_rotate_columns);
        const auto decrypted_rotate_columns_slots = decode_u64(encoder, decrypted_rotate_columns);
        require_slots(decrypted_rotate_columns_slots, expected_rotate_columns(slots), "rotate_columns");
        const auto noise_budget_rotate_columns = require_budget(decryptor, rotate_columns, "rotate_columns");

        require_roundtrip(secret_key, context, "secret_key");
        require_roundtrip(public_key, context, "public_key");
        require_roundtrip(relin_keys, context, "relin_keys");
        require_roundtrip(galois_keys, context, "galois_keys");
        require_roundtrip(plaintext, context, "plaintext");
        require_roundtrip(ciphertext, context, "ciphertext");
        require_roundtrip(add, context, "add");
        require_roundtrip(add_plain, context, "add_plain");
        require_roundtrip(sub_plain, context, "sub_plain");
        require_roundtrip(multiply_plain, context, "multiply_plain");
        require_roundtrip(product, context, "product");
        require_roundtrip(square, context, "square");
        require_roundtrip(relin, context, "relin");
        require_roundtrip(rotate_rows_1, context, "rotate_rows_1");
        require_roundtrip(rotate_columns, context, "rotate_columns");

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "public_key", json_string(hex_saved(public_key)));
        write_field(out, "relin_keys", json_string(hex_saved(relin_keys)));
        write_field(out, "galois_keys", json_string(hex_saved(galois_keys)));
        write_field(out, "slots", hex_u64_array(slots));
        write_field(out, "plaintext", json_string(hex_saved(plaintext)));
        write_field(out, "ciphertext", json_string(hex_saved(ciphertext)));
        write_field(out, "decrypted_plaintext", json_string(hex_saved(decrypted_plaintext)));
        write_field(out, "decrypted_slots", hex_u64_array(decrypted_slots));
        write_field(out, "noise_budget", json_string(hex_u64(noise_budget)));
        write_field(out, "add", json_string(hex_saved(add)));
        write_field(out, "decrypted_add_plaintext", json_string(hex_saved(decrypted_add)));
        write_field(out, "add_plain", json_string(hex_saved(add_plain)));
        write_field(out, "sub_plain", json_string(hex_saved(sub_plain)));
        write_field(out, "multiply_plain", json_string(hex_saved(multiply_plain)));
        write_field(out, "product", json_string(hex_saved(product)));
        write_field(out, "square", json_string(hex_saved(square)));
        write_field(out, "relin", json_string(hex_saved(relin)));
        write_field(out, "decrypted_product_plaintext", json_string(hex_saved(decrypted_relin)));
        write_field(out, "decrypted_product_slots", hex_u64_array(decrypted_product_slots));
        write_field(
            out, "noise_budget_product_relin", json_string(hex_u64(noise_budget_product_relin)));
        write_field(out, "rotate_rows_1", json_string(hex_saved(rotate_rows_1)));
        write_field(out, "rotate_columns", json_string(hex_saved(rotate_columns)));
        write_field(out, "decrypted_rotate_rows_slots", hex_u64_array(decrypted_rotate_rows_slots));
        write_field(out, "decrypted_rotate_columns_slots", hex_u64_array(decrypted_rotate_columns_slots));
        write_field(out, "noise_budget_rotate_rows", json_string(hex_u64(noise_budget_rotate_rows)));
        write_field(out, "noise_budget_rotate_columns", json_string(hex_u64(noise_budget_rotate_columns)), false);
        out << "}\n";
        close_output(out, output_path);
    }

    void write_bgv_modswitch(const std::string &output_path)
    {
        // q0 is 60-bit, q1 is the custom 30-bit prime with q1^-1 mod t = -2,
        // and q2 is the 19-bit special prime used by key switching.
        const auto base_moduli = CoeffModulus::Create(kBgvDegree, { 60, 19 });
        std::vector<Modulus> coeff_modulus{ base_moduli[0], Modulus(kModswitchQ1), base_moduli[1] };

        EncryptionParameters parms(scheme_type::bgv);
        parms.set_poly_modulus_degree(kBgvDegree);
        parms.set_coeff_modulus(coeff_modulus);
        parms.set_plain_modulus(kPlainModulus);
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p2_bgv_modswitch parameters");

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();

        std::vector<std::uint64_t> plaintext_coeffs(kBgvDegree);
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            plaintext_coeffs[i] = static_cast<std::uint64_t>((7 * i + 3) % kPlainModulus);
        }
        Plaintext plaintext(kBgvDegree);
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            plaintext[i] = plaintext_coeffs[i];
        }

        Encryptor encryptor(context, secret_key);
        Ciphertext ciphertext;
        encryptor.encrypt_symmetric(plaintext, ciphertext);
        require(ciphertext.is_ntt_form(), "BGV ciphertext is not in NTT form");
        require(ciphertext.coeff_modulus_size() == 2, "first-level ciphertext does not have cms=2");
        require(ciphertext.correction_factor() == 1, "fresh BGV ciphertext has correction factor != 1");
        require(ciphertext.parms_id() == context.first_parms_id(), "ciphertext is not at the first level");

        Decryptor decryptor(context, secret_key);
        Plaintext decrypted_ciphertext;
        decryptor.decrypt(ciphertext, decrypted_ciphertext);
        require(
            decrypted_ciphertext.coeff_count() == kBgvDegree, "fresh ciphertext decryption has wrong length");
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            require(
                decrypted_ciphertext[i] == plaintext_coeffs[i],
                "fresh ciphertext decryption mismatch at index " + std::to_string(i));
        }

        Evaluator evaluator(context);

        Ciphertext switched;
        evaluator.mod_switch_to_next(ciphertext, switched);
        require(switched.is_ntt_form(), "switched ciphertext is not in NTT form");
        require(switched.coeff_modulus_size() == 1, "switched ciphertext does not have cms=1");

        const auto &q_last_modulus = *context.first_context_data()->parms().coeff_modulus().rbegin();
        const std::uint64_t q_last = q_last_modulus.value();
        std::uint64_t expected_cf = 0;
        require(
            seal::util::try_invert_uint_mod(q_last % kPlainModulus, kPlainModulus, expected_cf),
            "failed to invert q_last modulo t");
        require(switched.correction_factor() == expected_cf, "switched correction factor mismatch");
        require(switched.correction_factor() != 1, "switched correction factor is 1");
        require(expected_cf == 65535, "unexpected q_last^-1 mod t");

        Plaintext decrypted_switched;
        decryptor.decrypt(switched, decrypted_switched);
        require(decrypted_switched.coeff_count() == kBgvDegree, "switched decryption has wrong length");
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            require(
                decrypted_switched[i] == plaintext_coeffs[i],
                "switched decryption mismatch at index " + std::to_string(i));
        }
        const auto noise_budget_switched = require_budget(decryptor, switched, "switched");

        Ciphertext product;
        evaluator.multiply(switched, switched, product);
        require(product.is_ntt_form(), "product ciphertext is not in NTT form");
        require(product.coeff_modulus_size() == 1, "product ciphertext does not have cms=1");
        require(product.size() == 3, "product ciphertext size is not 3");
        const std::uint64_t expected_product_cf = mul_mod(expected_cf, expected_cf, kPlainModulus);
        require(product.correction_factor() == expected_product_cf, "product correction factor mismatch");
        require(product.correction_factor() != switched.correction_factor(), "correction factors did not diverge");

        std::vector<std::uint64_t> expected_product = negacyclic_square(plaintext_coeffs, kPlainModulus);
        Plaintext decrypted_product;
        decryptor.decrypt(product, decrypted_product);
        require(decrypted_product.coeff_count() == kBgvDegree, "product decryption has wrong length");
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            require(
                decrypted_product[i] == expected_product[i],
                "product decryption mismatch at index " + std::to_string(i) + ": got " +
                    std::to_string(decrypted_product[i]) + " expected " + std::to_string(expected_product[i]) +
                    " cf " + std::to_string(product.correction_factor()));
        }

        Ciphertext sum_balanced;
        evaluator.add(switched, product, sum_balanced);
        require(sum_balanced.is_ntt_form(), "sum ciphertext is not in NTT form");
        require(sum_balanced.coeff_modulus_size() == 1, "sum ciphertext does not have cms=1");
        require(sum_balanced.size() == 3, "sum ciphertext size is not 3");
        require(sum_balanced.correction_factor() != 0, "sum correction factor is zero");
        require(
            sum_balanced.correction_factor() != switched.correction_factor(),
            "sum correction factor was not balanced");

        std::vector<std::uint64_t> expected_sum(kBgvDegree);
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            expected_sum[i] = add_mod(plaintext_coeffs[i], expected_product[i], kPlainModulus);
        }
        Plaintext decrypted_sum;
        decryptor.decrypt(sum_balanced, decrypted_sum);
        require(decrypted_sum.coeff_count() == kBgvDegree, "sum decryption has wrong length");
        for (std::size_t i = 0; i < kBgvDegree; i++)
        {
            require(
                decrypted_sum[i] == expected_sum[i],
                "sum decryption mismatch at index " + std::to_string(i));
        }
        const auto noise_budget_sum = require_budget(decryptor, sum_balanced, "sum_balanced");

        require_roundtrip(secret_key, context, "secret_key");
        require_roundtrip(ciphertext, context, "ciphertext");
        require_roundtrip(switched, context, "switched");
        require_roundtrip(product, context, "product");
        require_roundtrip(sum_balanced, context, "sum_balanced");

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "first_parms_id", json_string(hex_parms_id(context.first_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "ciphertext", json_string(hex_saved(ciphertext)));
        write_field(out, "switched", json_string(hex_saved(switched)));
        write_field(out, "decrypted_switched_plaintext", json_string(hex_saved(decrypted_switched)));
        write_field(out, "noise_budget_switched", json_string(hex_u64(noise_budget_switched)));
        write_field(out, "correction_factor_switched", json_string(hex_u64(switched.correction_factor())));
        write_field(out, "product", json_string(hex_saved(product)));
        write_field(out, "sum_balanced", json_string(hex_saved(sum_balanced)));
        write_field(out, "decrypted_sum_plaintext", json_string(hex_saved(decrypted_sum)));
        write_field(out, "noise_budget_sum", json_string(hex_u64(noise_budget_sum)));
        write_field(out, "correction_factor_sum", json_string(hex_u64(sum_balanced.correction_factor())), false);
        out << "}\n";
        close_output(out, output_path);
    }

    void write_batch_bfv(const std::string &output_path)
    {
        EncryptionParameters parms(scheme_type::bfv);
        parms.set_poly_modulus_degree(kBfvDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kBfvDegree, { 27, 27 }));
        parms.set_plain_modulus(kPlainModulus);
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p2_batch_bfv parameters");

        BatchEncoder encoder(context);
        require(encoder.slot_count() == kBfvDegree, "unexpected BatchEncoder slot count");

        std::vector<std::uint64_t> slots(kBfvDegree);
        for (std::size_t i = 0; i < kBfvDegree; i++)
        {
            slots[i] = static_cast<std::uint64_t>(i % 17);
        }
        Plaintext encoded;
        encoder.encode(slots, encoded);
        const auto decoded = decode_u64(encoder, encoded);
        require_slots(decoded, slots, "unsigned batch");

        std::vector<std::int64_t> signed_values(kBfvDegree);
        for (std::size_t i = 0; i < kBfvDegree; i++)
        {
            const std::int64_t magnitude = static_cast<std::int64_t>(i % 1000);
            signed_values[i] = (i % 2 == 0) ? magnitude : -magnitude;
        }
        const std::array<std::int64_t, 7> special_values = { 0, 1, -1, 32768, -32768, 12345, -12345 };
        for (std::size_t i = 0; i < special_values.size(); i++)
        {
            signed_values[i] = special_values[i];
        }

        Plaintext signed_encoded;
        encoder.encode(signed_values, signed_encoded);
        const auto signed_decoded = decode_i64(encoder, signed_encoded);
        require_signed_slots(signed_decoded, signed_values, "signed batch");

        require_roundtrip(encoded, context, "encoded");
        require_roundtrip(signed_encoded, context, "signed_encoded");

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "slots", hex_u64_array(slots));
        write_field(out, "encoded", json_string(hex_saved(encoded)));
        write_field(out, "decoded", hex_u64_array(decoded));
        write_field(out, "signed_values", hex_i64_array(signed_values));
        write_field(out, "signed_encoded", json_string(hex_saved(signed_encoded)));
        write_field(out, "signed_decoded", hex_i64_array(signed_decoded), false);
        out << "}\n";
        close_output(out, output_path);
    }

    void write_galois_bfv(const std::string &output_path)
    {
        EncryptionParameters parms(scheme_type::bfv);
        parms.set_poly_modulus_degree(kBfvDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kBfvDegree, { 27, 27 }));
        parms.set_plain_modulus(kPlainModulus);
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p2_galois_bfv parameters");

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        GaloisKeys galois_keys;
        keygen.create_galois_keys(std::vector<int>{ 1, 0 }, galois_keys);

        BatchEncoder encoder(context);
        require(encoder.slot_count() == kBfvDegree, "unexpected BatchEncoder slot count");

        std::vector<std::uint64_t> slots(kBfvDegree);
        for (std::size_t i = 0; i < kBfvDegree; i++)
        {
            slots[i] = static_cast<std::uint64_t>(i % 17);
        }
        Plaintext plaintext;
        encoder.encode(slots, plaintext);

        Encryptor encryptor(context, secret_key);
        Ciphertext ciphertext;
        encryptor.encrypt_symmetric(plaintext, ciphertext);
        require(!ciphertext.is_ntt_form(), "BFV ciphertext is unexpectedly in NTT form");

        Decryptor decryptor(context, secret_key);
        Evaluator evaluator(context);

        Ciphertext rotate_rows_1;
        evaluator.rotate_rows(ciphertext, 1, galois_keys, rotate_rows_1);
        Plaintext decrypted_rotate_rows;
        decryptor.decrypt(rotate_rows_1, decrypted_rotate_rows);
        const auto decrypted_rotate_rows_slots = decode_u64(encoder, decrypted_rotate_rows);
        require_slots(decrypted_rotate_rows_slots, expected_rotate_rows(slots), "rotate_rows(1)");
        const auto noise_budget_rotate_rows = require_budget(decryptor, rotate_rows_1, "rotate_rows(1)");

        Ciphertext rotate_columns;
        evaluator.rotate_columns(ciphertext, galois_keys, rotate_columns);
        Plaintext decrypted_rotate_columns;
        decryptor.decrypt(rotate_columns, decrypted_rotate_columns);
        const auto decrypted_rotate_columns_slots = decode_u64(encoder, decrypted_rotate_columns);
        require_slots(decrypted_rotate_columns_slots, expected_rotate_columns(slots), "rotate_columns");
        const auto noise_budget_rotate_columns = require_budget(decryptor, rotate_columns, "rotate_columns");

        require_roundtrip(secret_key, context, "secret_key");
        require_roundtrip(galois_keys, context, "galois_keys");
        require_roundtrip(plaintext, context, "plaintext");
        require_roundtrip(ciphertext, context, "ciphertext");
        require_roundtrip(rotate_rows_1, context, "rotate_rows_1");
        require_roundtrip(rotate_columns, context, "rotate_columns");

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "galois_keys", json_string(hex_saved(galois_keys)));
        write_field(out, "slots", hex_u64_array(slots));
        write_field(out, "plaintext", json_string(hex_saved(plaintext)));
        write_field(out, "ciphertext", json_string(hex_saved(ciphertext)));
        write_field(out, "rotate_rows_1", json_string(hex_saved(rotate_rows_1)));
        write_field(out, "rotate_columns", json_string(hex_saved(rotate_columns)));
        write_field(out, "decrypted_rotate_rows_slots", hex_u64_array(decrypted_rotate_rows_slots));
        write_field(out, "decrypted_rotate_columns_slots", hex_u64_array(decrypted_rotate_columns_slots));
        write_field(out, "noise_budget_rotate_rows", json_string(hex_u64(noise_budget_rotate_rows)));
        write_field(out, "noise_budget_rotate_columns", json_string(hex_u64(noise_budget_rotate_columns)), false);
        out << "}\n";
        close_output(out, output_path);
    }
} // namespace

int main(int argc, char **argv)
{
    try
    {
        if (argc != 2)
        {
            std::cerr << "usage: p2_oracle <output-directory>\n";
            return 2;
        }

        const std::string output_dir = argv[1];
        write_bgv_basic(output_dir + "/p2_bgv_basic.json");
        write_bgv_modswitch(output_dir + "/p2_bgv_modswitch.json");
        write_batch_bfv(output_dir + "/p2_batch_bfv.json");
        write_galois_bfv(output_dir + "/p2_galois_bfv.json");
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << "p2_oracle: " << e.what() << "\n";
        return 1;
    }
}
