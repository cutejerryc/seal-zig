// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.
//
// P3 KAT generator (CKKS). This is a test-only artifact; it links Microsoft
// SEAL 4.7.3 and is never part of the seal-zig library.

#include "seal/seal.h"
#include "seal/util/croots.h"
#include "seal/util/common.h"

#include <array>
#include <complex>
#include <cstdint>
#include <cstring>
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
    constexpr std::size_t kCkksBigDegree = 8192;
    constexpr std::size_t kCkksSmallDegree = 4096;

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

    void require_close(double actual, double expected, double tolerance, const std::string &label)
    {
        require(std::fabs(actual - expected) <= tolerance, label + " value mismatch");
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

    std::string hex_f64(double value)
    {
        std::uint64_t bits = 0;
        static_assert(sizeof(bits) == sizeof(value), "unexpected double size");
        std::memcpy(&bits, &value, sizeof(bits));
        return hex_u64(bits);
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

    std::string hex_f64_array(const std::vector<double> &values)
    {
        std::ostringstream out;
        out << "[";
        for (std::size_t i = 0; i < values.size(); i++)
        {
            if (i)
            {
                out << ", ";
            }
            out << "\"" << hex_f64(values[i]) << "\"";
        }
        out << "]";
        return out.str();
    }

    std::string hex_f64_array_re(const std::vector<std::complex<double>> &values)
    {
        std::vector<double> parts(values.size());
        for (std::size_t i = 0; i < values.size(); i++)
        {
            parts[i] = values[i].real();
        }
        return hex_f64_array(parts);
    }

    std::string hex_f64_array_im(const std::vector<std::complex<double>> &values)
    {
        std::vector<double> parts(values.size());
        for (std::size_t i = 0; i < values.size(); i++)
        {
            parts[i] = values[i].imag();
        }
        return hex_f64_array(parts);
    }

    std::string hex_complex_roots(const std::vector<std::complex<double>> &values)
    {
        // Emits a single flat array of raw bit patterns: [re(0), im(0), re(1), im(1), ...].
        std::ostringstream out;
        out << "[";
        bool first = true;
        for (const auto &value : values)
        {
            if (!first)
            {
                out << ", ";
            }
            first = false;
            out << "\"" << hex_f64(value.real()) << "\", \"" << hex_f64(value.imag()) << "\"";
        }
        out << "]";
        return out.str();
    }

    std::vector<double> slots_re(const std::vector<std::complex<double>> &slots)
    {
        std::vector<double> out(slots.size());
        for (std::size_t i = 0; i < slots.size(); i++)
        {
            out[i] = slots[i].real();
        }
        return out;
    }

    std::vector<double> slots_im(const std::vector<std::complex<double>> &slots)
    {
        std::vector<double> out(slots.size());
        for (std::size_t i = 0; i < slots.size(); i++)
        {
            out[i] = slots[i].imag();
        }
        return out;
    }

    void require_slots_close(
        const std::vector<std::complex<double>> &actual, const std::vector<std::complex<double>> &expected,
        double tolerance, const std::string &label)
    {
        // `actual` holds every slot; `expected` may be a prefix (encoded values
        // are zero-padded to slot_count).
        require(actual.size() >= expected.size(), label + " slot count mismatch");
        for (std::size_t i = 0; i < expected.size(); i++)
        {
            require_close(actual[i].real(), expected[i].real(), tolerance, label + " re[" + std::to_string(i) + "]");
            require_close(actual[i].imag(), expected[i].imag(), tolerance, label + " im[" + std::to_string(i) + "]");
        }
    }

    std::vector<std::complex<double>> rotate_slots(
        const std::vector<std::complex<double>> &values, int steps, std::size_t slot_count)
    {
        // Cyclic rotation over ALL slots (values are zero-padded to slot_count).
        std::vector<std::complex<double>> slots(slot_count, { 0.0, 0.0 });
        for (std::size_t i = 0; i < values.size(); i++)
        {
            slots[i] = values[i];
        }
        std::vector<std::complex<double>> rotated(slot_count);
        const std::size_t shift = static_cast<std::size_t>(
            (steps % static_cast<int>(slot_count) + static_cast<int>(slot_count)) % static_cast<int>(slot_count));
        for (std::size_t i = 0; i < slot_count; i++)
        {
            rotated[i] = slots[(i + shift) % slot_count];
        }
        return rotated;
    }

    std::vector<std::complex<double>> conjugate_slots(const std::vector<std::complex<double>> &slots)
    {
        std::vector<std::complex<double>> out(slots.size());
        for (std::size_t i = 0; i < slots.size(); i++)
        {
            out[i] = std::conj(slots[i]);
        }
        return out;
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

    void write_ckks_basic(const std::string &output_path)
    {
        EncryptionParameters parms(scheme_type::ckks);
        parms.set_poly_modulus_degree(kCkksBigDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kCkksBigDegree, { 60, 40, 40, 60 }));
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p3_ckks_basic parameters");

        const double scale = std::pow(2.0, 40);

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        PublicKey public_key;
        keygen.create_public_key(public_key);
        RelinKeys relin_keys;
        keygen.create_relin_keys(relin_keys);

        CKKSEncoder encoder(context);
        require(encoder.slot_count() == kCkksBigDegree / 2, "unexpected CKKSEncoder slot count");

        std::vector<std::complex<double>> values = {
            { 1.0, 0.0 },  { 2.0, 0.0 },  { 0.5, 0.0 },  { -0.25, 0.0 },
            { 0.0, 1.0 },  { 1.5, -1.0 }, { 3.0, 2.0 },  { -1.0, 0.5 },
        };

        Plaintext plaintext_vector;
        encoder.encode(values, scale, plaintext_vector);
        require(plaintext_vector.is_ntt_form(), "CKKS plaintext is not in NTT form");

        Plaintext plaintext_int64;
        encoder.encode(static_cast<std::int64_t>(5), plaintext_int64);
        require(plaintext_int64.scale() == 1.0, "int64 encode scale is not 1.0");

        Plaintext plaintext_scalar;
        encoder.encode(-2.5, scale, plaintext_scalar);

        // Encode self-check: decode(encode(v)) == v within tolerance.
        {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plaintext_vector, decoded);
            require_slots_close(decoded, values, 1e-9, "encode/decode roundtrip");
        }

        Encryptor encryptor(context, secret_key);
        Ciphertext ciphertext;
        encryptor.encrypt_symmetric(plaintext_vector, ciphertext);
        require(ciphertext.is_ntt_form(), "CKKS ciphertext is not in NTT form");
        require(ciphertext.scale() == scale, "fresh CKKS ciphertext scale mismatch");

        Decryptor decryptor(context, secret_key);

        Plaintext decrypted;
        decryptor.decrypt(ciphertext, decrypted);
        std::vector<std::complex<double>> decoded;
        encoder.decode(decrypted, decoded);
        require_slots_close(decoded, values, 1e-4, "decrypted ciphertext");

        Evaluator evaluator(context);

        Ciphertext add;
        evaluator.add(ciphertext, ciphertext, add);
        Plaintext decrypted_add;
        decryptor.decrypt(add, decrypted_add);
        std::vector<std::complex<double>> decoded_add;
        encoder.decode(decrypted_add, decoded_add);
        std::vector<std::complex<double>> expected_add(values.size());
        for (std::size_t i = 0; i < values.size(); i++)
        {
            expected_add[i] = values[i] + values[i];
        }
        require_slots_close(decoded_add, expected_add, 1e-4, "add");

        Ciphertext product;
        evaluator.multiply(ciphertext, ciphertext, product);
        require(product.size() == 3, "CKKS product size is not 3");
        require(product.scale() == scale * scale, "CKKS product scale mismatch");

        Ciphertext square;
        evaluator.square(ciphertext, square);
        require(square.size() == 3, "CKKS square size is not 3");

        Ciphertext relin;
        evaluator.relinearize(product, relin_keys, relin);
        require(relin.size() == 2, "relinearized CKKS product size is not 2");

        Ciphertext rescaled;
        evaluator.rescale_to_next(relin, rescaled);
        // Rescaling divides the scale by the last prime of the ciphertext level
        // (~2^40 here), so the result lands near 2^40 again; require the level
        // change and a scale strictly below the product scale.
        require(rescaled.parms_id() != relin.parms_id(), "CKKS rescale did not change the level");
        require(rescaled.scale() < product.scale(), "CKKS rescale did not reduce the scale");
        Plaintext decrypted_rescaled;
        decryptor.decrypt(rescaled, decrypted_rescaled);
        std::vector<std::complex<double>> decoded_rescaled;
        encoder.decode(decrypted_rescaled, decoded_rescaled);
        std::vector<std::complex<double>> expected_product(values.size());
        for (std::size_t i = 0; i < values.size(); i++)
        {
            expected_product[i] = values[i] * values[i];
        }
        require_slots_close(decoded_rescaled, expected_product, 1e-3, "rescaled product");

        Ciphertext switched;
        evaluator.mod_switch_to_next(ciphertext, switched);
        require(switched.is_ntt_form(), "mod-switched CKKS ciphertext lost NTT form");
        Plaintext decrypted_switched;
        decryptor.decrypt(switched, decrypted_switched);
        std::vector<std::complex<double>> decoded_switched;
        encoder.decode(decrypted_switched, decoded_switched);
        require_slots_close(decoded_switched, values, 1e-4, "mod-switched ciphertext");

        Plaintext decrypted_product;
        decryptor.decrypt(product, decrypted_product);
        std::vector<std::complex<double>> decoded_product;
        encoder.decode(decrypted_product, decoded_product);
        require_slots_close(decoded_product, expected_product, 1e-3, "product");

        Plaintext decrypted_square;
        decryptor.decrypt(square, decrypted_square);
        std::vector<std::complex<double>> decoded_square;
        encoder.decode(decrypted_square, decoded_square);
        require_slots_close(decoded_square, expected_product, 1e-3, "square");

        Plaintext decrypted_relin;
        decryptor.decrypt(relin, decrypted_relin);
        std::vector<std::complex<double>> decoded_relin;
        encoder.decode(decrypted_relin, decoded_relin);
        require_slots_close(decoded_relin, expected_product, 1e-3, "relin");

        require_roundtrip(secret_key, context, "secret_key");
        require_roundtrip(public_key, context, "public_key");
        require_roundtrip(relin_keys, context, "relin_keys");
        require_roundtrip(plaintext_vector, context, "plaintext_vector");
        require_roundtrip(plaintext_int64, context, "plaintext_int64");
        require_roundtrip(plaintext_scalar, context, "plaintext_scalar");
        require_roundtrip(ciphertext, context, "ciphertext");
        require_roundtrip(decrypted, context, "decrypted");
        require_roundtrip(add, context, "add");
        require_roundtrip(product, context, "product");
        require_roundtrip(square, context, "square");
        require_roundtrip(relin, context, "relin");
        require_roundtrip(rescaled, context, "rescaled");
        require_roundtrip(switched, context, "switched");

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "scale_hex", json_string(hex_f64(scale)));
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "first_parms_id", json_string(hex_parms_id(context.first_parms_id())));
        write_field(out, "key_parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "public_key", json_string(hex_saved(public_key)));
        write_field(out, "relin_keys", json_string(hex_saved(relin_keys)));
        write_field(out, "vector_values_re", hex_f64_array_re(values));
        write_field(out, "vector_values_im", hex_f64_array_im(values));
        write_field(out, "plaintext_vector", json_string(hex_saved(plaintext_vector)));
        write_field(out, "plaintext_int64", json_string(hex_saved(plaintext_int64)));
        write_field(out, "plaintext_scalar", json_string(hex_saved(plaintext_scalar)));
        write_field(out, "ciphertext", json_string(hex_saved(ciphertext)));
        write_field(out, "decrypted", json_string(hex_saved(decrypted)));
        write_field(out, "decoded_re", hex_f64_array_re(decoded));
        write_field(out, "decoded_im", hex_f64_array_im(decoded));
        write_field(out, "sum", json_string(hex_saved(add)));
        write_field(out, "sum_decrypted", json_string(hex_saved(decrypted_add)));
        write_field(out, "sum_decoded_re", hex_f64_array_re(decoded_add));
        write_field(out, "sum_decoded_im", hex_f64_array_im(decoded_add));
        write_field(out, "product", json_string(hex_saved(product)));
        write_field(out, "product_decrypted", json_string(hex_saved(decrypted_product)));
        write_field(out, "product_decoded_re", hex_f64_array_re(decoded_product));
        write_field(out, "product_decoded_im", hex_f64_array_im(decoded_product));
        write_field(out, "square", json_string(hex_saved(square)));
        write_field(out, "square_decrypted", json_string(hex_saved(decrypted_square)));
        write_field(out, "square_decoded_re", hex_f64_array_re(decoded_square));
        write_field(out, "square_decoded_im", hex_f64_array_im(decoded_square));
        write_field(out, "relin", json_string(hex_saved(relin)));
        write_field(out, "relin_decrypted", json_string(hex_saved(decrypted_relin)));
        write_field(out, "relin_decoded_re", hex_f64_array_re(decoded_relin));
        write_field(out, "relin_decoded_im", hex_f64_array_im(decoded_relin));
        write_field(out, "rescaled", json_string(hex_saved(rescaled)));
        write_field(out, "rescaled_decrypted", json_string(hex_saved(decrypted_rescaled)));
        write_field(out, "rescaled_decoded_re", hex_f64_array_re(decoded_rescaled));
        write_field(out, "rescaled_decoded_im", hex_f64_array_im(decoded_rescaled));
        write_field(out, "switched", json_string(hex_saved(switched)));
        write_field(out, "switched_decrypted", json_string(hex_saved(decrypted_switched)));
        write_field(out, "switched_decoded_re", hex_f64_array_re(decoded_switched));
        write_field(out, "switched_decoded_im", hex_f64_array_im(decoded_switched), false);
        out << "}\n";
        close_output(out, output_path);
    }

    void write_ckks_encoder(const std::string &output_path)
    {
        EncryptionParameters parms(scheme_type::ckks);
        parms.set_poly_modulus_degree(kCkksSmallDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kCkksSmallDegree, { 40, 30, 30 }));
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p3_ckks_encoder parameters");

        const double scale = std::pow(2.0, 30);

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();

        CKKSEncoder encoder(context);
        require(encoder.slot_count() == kCkksSmallDegree / 2, "unexpected CKKSEncoder slot count");

        // Recompute the encoder internals exactly as CKKSEncoder's constructor
        // does. These are deterministic given N, so the bit patterns must match
        // the Zig implementation bit for bit.
        const std::size_t coeff_count = kCkksSmallDegree;
        const int logn = util::get_power_of_two(coeff_count);
        const std::uint64_t m = static_cast<std::uint64_t>(coeff_count) << 1;

        std::vector<std::size_t> matrix_reps_index_map(coeff_count);
        {
            std::uint64_t gen = 3;
            std::uint64_t pos = 1;
            const std::size_t slots = coeff_count >> 1;
            for (std::size_t i = 0; i < slots; i++)
            {
                const std::uint64_t index1 = (pos - 1) >> 1;
                const std::uint64_t index2 = (m - pos - 1) >> 1;
                matrix_reps_index_map[i] = static_cast<std::size_t>(util::reverse_bits(index1, logn));
                matrix_reps_index_map[slots | i] = static_cast<std::size_t>(util::reverse_bits(index2, logn));
                pos *= gen;
                pos &= (m - 1);
            }
        }

        util::ComplexRoots complex_roots(static_cast<std::size_t>(m), seal::MemoryManager::GetPool());
        std::vector<std::complex<double>> root_powers(coeff_count);
        std::vector<std::complex<double>> inv_root_powers(coeff_count);
        root_powers[0] = { 0.0, 0.0 };
        inv_root_powers[0] = { 0.0, 0.0 };
        for (std::size_t i = 1; i < coeff_count; i++)
        {
            root_powers[i] = complex_roots.get_root(util::reverse_bits(i, logn));
            inv_root_powers[i] = std::conj(complex_roots.get_root(util::reverse_bits(i - 1, logn) + 1));
        }
        require(std::fabs(root_powers[1].real() -
                  std::cos(2 * 3.141592653589793238462643383279502884 *
                           util::reverse_bits<std::uint64_t>(1, logn) / static_cast<double>(m))) < 1e-12,
            "root power sanity check failed");

        std::vector<std::complex<double>> complex_values = {
            { 1.0, 1.0 }, { 0.5, -0.5 }, { 2.0, 0.0 }, { -1.5, 0.25 }, { 0.0, -2.0 }, { 3.0, 1.5 },
        };
        Plaintext plaintext_complex;
        encoder.encode(complex_values, scale, plaintext_complex);
        {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plaintext_complex, decoded);
            require_slots_close(decoded, complex_values, 1e-6, "complex encode/decode roundtrip");
        }

        std::vector<std::complex<double>> padded_values = { { 0.25, 0.0 }, { -1.0, 2.0 }, { 1.0, 0.0 } };
        Plaintext plaintext_padded;
        try
        {
            encoder.encode(padded_values, scale, plaintext_padded);
        }
        catch (const std::exception &err)
        {
            throw std::runtime_error(std::string("padded: ") + err.what());
        }

        Plaintext plaintext_neg_scalar;
        try
        {
            encoder.encode(-0.75, scale, plaintext_neg_scalar);
        }
        catch (const std::exception &err)
        {
            throw std::runtime_error(std::string("neg_scalar: ") + err.what());
        }

        // |2e11 * 2^30| ~ 2^67.6 (< 70-bit first-level total but > 2^64),
        // exercising the two-limb (<= 128 bit) path.
        Plaintext plaintext_big_scalar;
        try
        {
            encoder.encode(2e11, scale, plaintext_big_scalar);
        }
        catch (const std::exception &err)
        {
            throw std::runtime_error(std::string("big_scalar: ") + err.what());
        }
        {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plaintext_big_scalar, decoded);
            for (std::size_t i = 0; i < decoded.size(); i++)
            {
                require_close(decoded[i].real(), 2e11, 2e11 * 1e-9, "big scalar decode");
                require_close(decoded[i].imag(), 0.0, 2e11 * 1e-9, "big scalar decode");
            }
        }

        Plaintext plaintext_int64;
        encoder.encode(static_cast<std::int64_t>(-123456789), plaintext_int64);

        // Plaintext modulus switching: drop the last RNS limb and decode at the
        // next level. The slot values survive exactly when the integer
        // coefficients are below the remaining prime, so this uses a dedicated
        // small-scale encode (2^20 keeps coefficients ~10^6 << q0 ~ 2^30).
        Evaluator evaluator(context);
        Plaintext plaintext_modswitch_src;
        encoder.encode(complex_values, std::pow(2.0, 20), plaintext_modswitch_src);
        Plaintext plain_modswitch;
        evaluator.mod_switch_to_next(plaintext_modswitch_src, plain_modswitch);
        {
            auto next_context_data = context.get_context_data(plain_modswitch.parms_id());
            require(next_context_data != nullptr, "mod-switched plaintext has invalid parms_id");
            std::vector<std::complex<double>> decoded;
            encoder.decode(plain_modswitch, decoded);
            require_slots_close(decoded, complex_values, 1e-4, "plaintext mod switch decode");
        }

        require_roundtrip(secret_key, context, "secret_key");
        require_roundtrip(plaintext_complex, context, "plaintext_complex");
        require_roundtrip(plaintext_padded, context, "plaintext_padded");
        require_roundtrip(plaintext_neg_scalar, context, "plaintext_neg_scalar");
        require_roundtrip(plaintext_big_scalar, context, "plaintext_big_scalar");
        require_roundtrip(plaintext_int64, context, "plaintext_int64");
        require_roundtrip(plain_modswitch, context, "plain_modswitch");

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "scale_hex", json_string(hex_f64(scale)));
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "root_powers", hex_complex_roots(root_powers));
        write_field(out, "inv_root_powers", hex_complex_roots(inv_root_powers));
        write_field(out, "matrix_reps_index_map", [&] {
            std::ostringstream arr;
            arr << "[";
            for (std::size_t i = 0; i < matrix_reps_index_map.size(); i++)
            {
                if (i)
                {
                    arr << ", ";
                }
                arr << "\"" << hex_u64(matrix_reps_index_map[i]) << "\"";
            }
            arr << "]";
            return arr.str();
        }());
        write_field(out, "complex_values_re", hex_f64_array_re(complex_values));
        write_field(out, "complex_values_im", hex_f64_array_im(complex_values));
        write_field(out, "plaintext_complex", json_string(hex_saved(plaintext_complex)));
        write_field(out, "complex_decoded_re", [&] {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plaintext_complex, decoded);
            return hex_f64_array_re(decoded);
        }());
        write_field(out, "complex_decoded_im", [&] {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plaintext_complex, decoded);
            return hex_f64_array_im(decoded);
        }());
        write_field(out, "plaintext_padded", json_string(hex_saved(plaintext_padded)));
        write_field(out, "plaintext_neg_scalar", json_string(hex_saved(plaintext_neg_scalar)));
        write_field(out, "plaintext_big_scalar", json_string(hex_saved(plaintext_big_scalar)));
        write_field(out, "plaintext_int64", json_string(hex_saved(plaintext_int64)));
        write_field(out, "plain_modswitch", json_string(hex_saved(plain_modswitch)));
        write_field(out, "plain_modswitch_decoded_re", [&] {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plain_modswitch, decoded);
            return hex_f64_array_re(decoded);
        }());
        write_field(out, "plain_modswitch_decoded_im", [&] {
            std::vector<std::complex<double>> decoded;
            encoder.decode(plain_modswitch, decoded);
            return hex_f64_array_im(decoded);
        }(), false);
        out << "}\n";
        close_output(out, output_path);
    }

    void write_ckks_rotation(const std::string &output_path)
    {
        EncryptionParameters parms(scheme_type::ckks);
        parms.set_poly_modulus_degree(kCkksBigDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kCkksBigDegree, { 60, 40, 40, 60 }));
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(fixed_seed()));

        SEALContext context(parms, true, sec_level_type::tc128);
        require(context.parameters_set(), "SEAL rejected p3_ckks_rotation parameters");

        const double scale = std::pow(2.0, 40);

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        RelinKeys relin_keys;
        keygen.create_relin_keys(relin_keys);
        GaloisKeys galois_keys;
        // Step 0 is the conjugation element (get_elt_from_step(0) == 2N-1).
        keygen.create_galois_keys(std::vector<int>{ 1, -1, 0 }, galois_keys);

        CKKSEncoder encoder(context);
        require(encoder.slot_count() == kCkksBigDegree / 2, "unexpected CKKSEncoder slot count");

        // 16 distinct values so any slot misalignment is visible.
        std::vector<std::complex<double>> values(16);
        for (std::size_t i = 0; i < values.size(); i++)
        {
            const double re = static_cast<double>(i + 1) * 0.5;
            const double im = (i % 2 == 0) ? static_cast<double>(i) * -0.25 : static_cast<double>(i) * 0.125;
            values[i] = { re, im };
        }

        Plaintext plaintext;
        encoder.encode(values, scale, plaintext);

        Encryptor encryptor(context, secret_key);
        Ciphertext ciphertext;
        encryptor.encrypt_symmetric(plaintext, ciphertext);

        Decryptor decryptor(context, secret_key);
        Evaluator evaluator(context);

        auto decode_of = [&](const Ciphertext &ct, const std::string &label) {
            Plaintext plain;
            decryptor.decrypt(ct, plain);
            std::vector<std::complex<double>> slots;
            encoder.decode(plain, slots);
            require(slots.size() == encoder.slot_count(), label + " decode slot count mismatch");
            return slots;
        };

        const auto base_slots = decode_of(ciphertext, "ciphertext");
        require_slots_close(base_slots, values, 1e-9, "base slots");

        Ciphertext rotated_1;
        evaluator.rotate_vector(ciphertext, 1, galois_keys, rotated_1);
        const auto rotated_1_slots = decode_of(rotated_1, "rotate_vector(1)");
        require_slots_close(rotated_1_slots, rotate_slots(values, 1, encoder.slot_count()), 1e-3, "rotate_vector(1) slots");

        Ciphertext rotated_m1;
        evaluator.rotate_vector(ciphertext, -1, galois_keys, rotated_m1);
        const auto rotated_m1_slots = decode_of(rotated_m1, "rotate_vector(-1)");
        require_slots_close(rotated_m1_slots, rotate_slots(values, -1, encoder.slot_count()), 1e-3, "rotate_vector(-1) slots");

        Ciphertext conjugated;
        evaluator.complex_conjugate(ciphertext, galois_keys, conjugated);
        const auto conjugated_slots = decode_of(conjugated, "complex_conjugate");
        require_slots_close(conjugated_slots, conjugate_slots(values), 1e-3, "complex_conjugate slots");

        // Rotation after a rescale: key switching at a non-first level. Enter
        // level 1 the same way example 5 does (multiply, relinearize, rescale);
        // rescaling a *fresh* ciphertext is legal but destroys precision
        // (scale/q_last ~ 1 while the invariant noise stays large), so the
        // slot-value self-checks below use the squared message.
        Ciphertext product;
        evaluator.multiply(ciphertext, ciphertext, product);
        Ciphertext relin;
        evaluator.relinearize(product, relin_keys, relin);
        Ciphertext rescaled;
        evaluator.rescale_to_next(relin, rescaled);
        require(rescaled.parms_id() != ciphertext.parms_id(), "rescale did not change the level");
        require(rescaled.size() == 2, "rescaled product size is not 2");

        std::vector<std::complex<double>> squared(values.size());
        for (std::size_t i = 0; i < values.size(); i++)
        {
            squared[i] = values[i] * values[i];
        }

        Ciphertext rescaled_rotated;
        evaluator.rotate_vector(rescaled, 1, galois_keys, rescaled_rotated);
        const auto rescaled_rotated_slots = decode_of(rescaled_rotated, "rescaled rotate_vector(1)");
        require_slots_close(
            rescaled_rotated_slots, rotate_slots(squared, 1, encoder.slot_count()), 1e-2, "rescaled rotate slots");

        Ciphertext rescaled_conjugated;
        evaluator.complex_conjugate(rescaled, galois_keys, rescaled_conjugated);
        const auto rescaled_conjugated_slots = decode_of(rescaled_conjugated, "rescaled complex_conjugate");
        require_slots_close(rescaled_conjugated_slots, conjugate_slots(squared), 1e-2, "rescaled conjugate slots");

        require_roundtrip(secret_key, context, "secret_key");
        require_roundtrip(galois_keys, context, "galois_keys");
        require_roundtrip(plaintext, context, "plaintext");
        require_roundtrip(ciphertext, context, "ciphertext");
        require_roundtrip(rotated_1, context, "rotated_1");
        require_roundtrip(rotated_m1, context, "rotated_m1");
        require_roundtrip(conjugated, context, "conjugated");
        require_roundtrip(rescaled, context, "rescaled");
        require_roundtrip(rescaled_rotated, context, "rescaled_rotated");
        require_roundtrip(rescaled_conjugated, context, "rescaled_conjugated");

        Plaintext rotated_1_decrypted;
        decryptor.decrypt(rotated_1, rotated_1_decrypted);
        Plaintext rotated_m1_decrypted;
        decryptor.decrypt(rotated_m1, rotated_m1_decrypted);
        Plaintext conjugated_decrypted;
        decryptor.decrypt(conjugated, conjugated_decrypted);
        Plaintext rescaled_rotated_decrypted;
        decryptor.decrypt(rescaled_rotated, rescaled_rotated_decrypted);
        Plaintext rescaled_conjugated_decrypted;
        decryptor.decrypt(rescaled_conjugated, rescaled_conjugated_decrypted);

        std::ofstream out = open_output(output_path);
        out << "{\n";
        write_common_fields(out, parms);
        write_field(out, "scale_hex", json_string(hex_f64(scale)));
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "galois_keys", json_string(hex_saved(galois_keys)));
        write_field(out, "vector_values_re", hex_f64_array_re(values));
        write_field(out, "vector_values_im", hex_f64_array_im(values));
        write_field(out, "ciphertext", json_string(hex_saved(ciphertext)));
        write_field(out, "rotated_1", json_string(hex_saved(rotated_1)));
        write_field(out, "rotated_1_decrypted", json_string(hex_saved(rotated_1_decrypted)));
        write_field(out, "rotated_1_decoded_re", hex_f64_array_re(rotated_1_slots));
        write_field(out, "rotated_1_decoded_im", hex_f64_array_im(rotated_1_slots));
        write_field(out, "rotated_m1", json_string(hex_saved(rotated_m1)));
        write_field(out, "rotated_m1_decrypted", json_string(hex_saved(rotated_m1_decrypted)));
        write_field(out, "rotated_m1_decoded_re", hex_f64_array_re(rotated_m1_slots));
        write_field(out, "rotated_m1_decoded_im", hex_f64_array_im(rotated_m1_slots));
        write_field(out, "conjugated", json_string(hex_saved(conjugated)));
        write_field(out, "conjugated_decrypted", json_string(hex_saved(conjugated_decrypted)));
        write_field(out, "conjugated_decoded_re", hex_f64_array_re(conjugated_slots));
        write_field(out, "conjugated_decoded_im", hex_f64_array_im(conjugated_slots));
        write_field(out, "rescaled", json_string(hex_saved(rescaled)));
        write_field(out, "rescaled_rotated", json_string(hex_saved(rescaled_rotated)));
        write_field(out, "rescaled_rotated_decrypted", json_string(hex_saved(rescaled_rotated_decrypted)));
        write_field(out, "rescaled_rotated_decoded_re", hex_f64_array_re(rescaled_rotated_slots));
        write_field(out, "rescaled_rotated_decoded_im", hex_f64_array_im(rescaled_rotated_slots));
        write_field(out, "rescaled_conjugated", json_string(hex_saved(rescaled_conjugated)));
        write_field(out, "rescaled_conjugated_decrypted", json_string(hex_saved(rescaled_conjugated_decrypted)));
        write_field(out, "rescaled_conjugated_decoded_re", hex_f64_array_re(rescaled_conjugated_slots));
        write_field(out, "rescaled_conjugated_decoded_im", hex_f64_array_im(rescaled_conjugated_slots), false);
        out << "}\n";
        close_output(out, output_path);
    }

} // namespace

int main(int argc, char *argv[])
{
    if (argc != 2)
    {
        std::cerr << "usage: p3_oracle <output-directory>" << std::endl;
        return 1;
    }
    const std::string dir = argv[1];
    try
    {
        write_ckks_basic(dir + "/p3_ckks_basic.json");
        std::cout << "wrote " << dir << "/p3_ckks_basic.json" << std::endl;
        write_ckks_encoder(dir + "/p3_ckks_encoder.json");
        std::cout << "wrote " << dir << "/p3_ckks_encoder.json" << std::endl;
        write_ckks_rotation(dir + "/p3_ckks_rotation.json");
        std::cout << "wrote " << dir << "/p3_ckks_rotation.json" << std::endl;
    }
    catch (const std::exception &err)
    {
        std::cerr << "oracle failed: " << err.what() << std::endl;
        return 1;
    }
    return 0;
}
