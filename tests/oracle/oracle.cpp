// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.
//
// P1 KAT generator. This is a test-only artifact; it links Microsoft SEAL
// 4.7.3 and is never part of the seal-zig library.

#include "seal/seal.h"
#include "seal/util/ntt.h"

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
    constexpr std::size_t kPolyModulusDegree = 2048;
    constexpr std::uint64_t kPlainModulus = 65537;
    constexpr std::size_t kSeedWordCount = 8;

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

    template <typename T> std::string hex_saved(const T &object)
    {
        auto size = object.save_size(seal::compr_mode_type::none);
        std::vector<seal::seal_byte> buffer(static_cast<std::size_t>(size));
        object.save(buffer.data(), buffer.size(), seal::compr_mode_type::none);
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

    std::string json_string(const std::string &value)
    {
        return std::string("\"") + value + "\"";
    }

    void write_field(std::ostream &out, const char *name, const std::string &value, bool comma = true)
    {
        out << "  " << json_string(name) << ": " << value << (comma ? "," : "") << "\n";
    }
} // namespace

int main(int argc, char **argv)
{
    try
    {
        if (argc != 3 || std::string(argv[1]) != "bfv-scenario")
        {
            std::cerr << "usage: seal_oracle bfv-scenario <out.json>\n";
            return 2;
        }
        const std::string output_path = argv[2];

        seal::prng_seed_type seed{};
        for (std::size_t i = 0; i < kSeedWordCount; i++)
        {
            seed[i] = kSeed[i];
        }

        EncryptionParameters parms(scheme_type::bfv);
        parms.set_poly_modulus_degree(kPolyModulusDegree);
        parms.set_coeff_modulus(CoeffModulus::Create(kPolyModulusDegree, { 27, 27 }));
        parms.set_plain_modulus(kPlainModulus);
        parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(seed));

        SEALContext context(parms, true, sec_level_type::tc128);
        if (!context.parameters_set())
        {
            throw std::runtime_error("SEAL rejected the P1 parameters");
        }

        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        PublicKey public_key;
        keygen.create_public_key(public_key);
        RelinKeys relin_keys;
        keygen.create_relin_keys(relin_keys);

        Plaintext plaintext;
        plaintext.resize(kPolyModulusDegree);
        for (std::size_t i = 0; i < kPolyModulusDegree; i++)
        {
            plaintext[i] = static_cast<std::uint64_t>(i % 1024);
        }

        Encryptor encryptor(context, secret_key);
        Ciphertext ciphertext;
        encryptor.encrypt_symmetric(plaintext, ciphertext);

        Evaluator evaluator(context);
        Ciphertext ct1 = ciphertext;
        Ciphertext ct2 = ciphertext;
        Ciphertext sum;
        evaluator.add(ct1, ct2, sum);
        Ciphertext product;
        evaluator.multiply(ct1, ct2, product);
        Ciphertext product_relin;
        evaluator.relinearize(product, relin_keys, product_relin);

        Decryptor decryptor(context, secret_key);
        Plaintext decrypted_sum;
        Plaintext decrypted_product_relin;
        decryptor.decrypt(sum, decrypted_sum);
        decryptor.decrypt(product_relin, decrypted_product_relin);

        std::vector<std::uint64_t> decrypted_sum_coeffs(decrypted_sum.coeff_count());
        for (std::size_t i = 0; i < decrypted_sum.coeff_count(); i++)
        {
            decrypted_sum_coeffs[i] = decrypted_sum[i];
        }
        std::vector<std::uint64_t> decrypted_product_coeffs(decrypted_product_relin.coeff_count());
        for (std::size_t i = 0; i < decrypted_product_relin.coeff_count(); i++)
        {
            decrypted_product_coeffs[i] = decrypted_product_relin[i];
        }

        auto coeff_modulus = parms.coeff_modulus();
        if (coeff_modulus.size() != 2)
        {
            throw std::runtime_error("unexpected coefficient modulus count");
        }

        const auto &ntt_modulus = coeff_modulus[0];
        seal::util::NTTTables ntt_tables(11, ntt_modulus);
        std::vector<std::uint64_t> ntt_input(kPolyModulusDegree);
        for (std::size_t i = 0; i < kPolyModulusDegree; i++)
        {
            ntt_input[i] = static_cast<std::uint64_t>(i + 1) % ntt_modulus.value();
        }
        std::vector<std::uint64_t> ntt_output = ntt_input;
        seal::util::ntt_negacyclic_harvey(ntt_output.data(), ntt_tables);

        Blake2xbPRNG prng(seed);
        std::array<seal::seal_byte, 128> prng_prefix{};
        prng.generate(prng_prefix.size(), prng_prefix.data());

        std::ofstream out(output_path, std::ios::binary);
        if (!out)
        {
            throw std::runtime_error("cannot open output file");
        }

        out << "{\n";
        write_field(out, "seal_commit", json_string("61cc4c779e4fac2ef13f8d3daab716298d345e2e"));
        write_field(out, "poly_modulus_degree", std::to_string(kPolyModulusDegree));
        write_field(out, "scheme", json_string("1"));
        std::ostringstream coeff_mods;
        coeff_mods << "[";
        for (std::size_t i = 0; i < coeff_modulus.size(); i++)
        {
            if (i)
            {
                coeff_mods << ", ";
            }
            coeff_mods << "\"" << hex_u64(coeff_modulus[i].value()) << "\"";
        }
        coeff_mods << "]";
        write_field(out, "coeff_modulus", coeff_mods.str());
        write_field(out, "plain_modulus", json_string(hex_u64(kPlainModulus)));
        std::ostringstream seed_json;
        seed_json << "[";
        for (std::size_t i = 0; i < kSeedWordCount; i++)
        {
            if (i)
            {
                seed_json << ", ";
            }
            seed_json << "\"" << hex_u64(kSeed[i]) << "\"";
        }
        seed_json << "]";
        write_field(out, "seed", seed_json.str());
        write_field(out, "params_bytes", json_string(hex_saved(parms)));
        write_field(out, "parms_id", json_string(hex_parms_id(context.key_parms_id())));
        write_field(out, "secret_key", json_string(hex_saved(secret_key)));
        write_field(out, "public_key", json_string(hex_saved(public_key)));
        write_field(out, "relin_keys", json_string(hex_saved(relin_keys)));
        write_field(out, "plaintext", json_string(hex_saved(plaintext)));
        write_field(out, "ciphertext", json_string(hex_saved(ciphertext)));
        write_field(out, "sum", json_string(hex_saved(sum)));
        write_field(out, "product", json_string(hex_saved(product)));
        write_field(out, "product_relin", json_string(hex_saved(product_relin)));
        write_field(out, "decrypted_sum", hex_u64_array(decrypted_sum_coeffs));
        write_field(out, "decrypted_product_relin", hex_u64_array(decrypted_product_coeffs));
        write_field(out, "noise_budget", json_string(hex_u64(decryptor.invariant_noise_budget(ciphertext))));
        write_field(out, "ntt_modulus", json_string(hex_u64(ntt_modulus.value())));
        write_field(out, "ntt_input", hex_u64_array(ntt_input));
        write_field(out, "ntt_output", hex_u64_array(ntt_output));
        write_field(out, "prng_prefix", json_string(hex_bytes(prng_prefix.data(), prng_prefix.size())), false);
        out << "}\n";
        if (!out)
        {
            throw std::runtime_error("failed writing output file");
        }
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << "seal_oracle: " << e.what() << "\n";
        return 1;
    }
}
