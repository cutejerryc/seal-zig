// Generates deterministic RNSTool vectors from SEAL 4.7.3 for the Zig port.
// Small parameters are used so the output can live in the repository.

#include "seal/modulus.h"
#include "seal/util/ntt.h"
#include "seal/util/pointer.h"
#include "seal/util/rns.h"
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace seal;
using namespace seal::util;

namespace
{
    std::string hex_u64(uint64_t value)
    {
        static const char *digits = "0123456789abcdef";
        std::string out(16, '0');
        for (int i = 15; i >= 0; --i)
        {
            out[i] = digits[value & 0xF];
            value >>= 4;
        }
        return out;
    }

    void print_array(const char *name, const std::vector<uint64_t> &values, bool last)
    {
        std::cout << "\n  \"" << name << "\": [";
        for (size_t i = 0; i < values.size(); i++)
        {
            if (i) std::cout << ",";
            std::cout << "\"" << hex_u64(values[i]) << "\"";
        }
        std::cout << "]" << (last ? "" : ",");
    }

    void print_u64(const char *name, uint64_t value)
    {
        std::cout << "  \"" << name << "\": \"" << hex_u64(value) << "\",\n";
    }

    void fill_poly(
        RNSIter iter, size_t base_size, const std::vector<Modulus> &base, uint64_t seed)
    {
        for (size_t i = 0; i < base_size; i++)
        {
            for (size_t c = 0; c < iter.poly_modulus_degree(); c++)
            {
                iter[i][c] = (seed + 13 * i + 29 * c) % base[i].value();
            }
        }
    }
} // namespace

int main()
{
    try
    {
        const size_t degree = 8;
        const int log_degree = 3;
        const uint64_t plain = 65537;
        std::vector<Modulus> q_moduli{ Modulus(17), Modulus(97) };
        RNSBase base_q(q_moduli, MemoryManager::GetPool());

        RNSTool tool(degree, base_q, Modulus(plain), MemoryManager::GetPool());
        const RNSBase &base_B = *tool.base_B();
        const RNSBase &base_Bsk = *tool.base_Bsk();
        const RNSBase &base_Bsk_m_tilde = *tool.base_Bsk_m_tilde();
        const RNSBase &base_t_gamma = *tool.base_t_gamma();

        std::cout << "{\n";
        print_u64("poly_modulus_degree", degree);
        print_u64("plain_modulus", plain);
        print_u64("m_sk", tool.m_sk().value());
        print_u64("gamma", tool.gamma().value());
        std::cout << "  \"base_q\": [";
        for (size_t i = 0; i < base_q.size(); i++) std::cout << (i ? "," : "") << "\"" << hex_u64(base_q[i].value()) << "\"";
        std::cout << "],\n";
        std::cout << "  \"base_B\": [";
        for (size_t i = 0; i < base_B.size(); i++) std::cout << (i ? "," : "") << "\"" << hex_u64(base_B[i].value()) << "\"";
        std::cout << "],\n";
        std::cout << "  \"base_Bsk\": [";
        for (size_t i = 0; i < base_Bsk.size(); i++) std::cout << (i ? "," : "") << "\"" << hex_u64(base_Bsk[i].value()) << "\"";
        std::cout << "],\n";
        std::cout << "  \"base_Bsk_m_tilde\": [";
        for (size_t i = 0; i < base_Bsk_m_tilde.size(); i++) std::cout << (i ? "," : "") << "\"" << hex_u64(base_Bsk_m_tilde[i].value()) << "\"";
        std::cout << "],\n";
        print_u64("q_last_mod_t", tool.q_last_mod_t());

        const size_t q_size = base_q.size();
        const size_t b_size = base_B.size();
        const size_t bsk_size = base_Bsk.size();
        const size_t bsk_m_tilde_size = base_Bsk_m_tilde.size();

        std::vector<Modulus> q_mods(q_moduli);
        Pointer<NTTTables> q_tables;
        CreateNTTTables(log_degree, q_mods, q_tables, MemoryManager::GetPool());

        // 1. fastbconv_sk: Bsk -> q
        {
            std::vector<uint64_t> in(bsk_size * degree);
            fill_poly(RNSIter(in.data(), degree), bsk_size, std::vector<Modulus>(base_Bsk.base(), base_Bsk.base() + bsk_size), 101);
            std::vector<uint64_t> out(q_size * degree);
            tool.fastbconv_sk(ConstRNSIter(in.data(), degree), RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("fastbconv_sk_in", in, false);
            print_array("fastbconv_sk_out", out, false);
        }

        // 2. sm_mrq: Bsk U {m_tilde} -> Bsk
        {
            std::vector<uint64_t> in(bsk_m_tilde_size * degree);
            fill_poly(RNSIter(in.data(), degree), bsk_m_tilde_size, std::vector<Modulus>(base_Bsk_m_tilde.base(), base_Bsk_m_tilde.base() + bsk_m_tilde_size), 211);
            std::vector<uint64_t> out(bsk_size * degree);
            tool.sm_mrq(ConstRNSIter(in.data(), degree), RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("sm_mrq_in", in, false);
            print_array("sm_mrq_out", out, false);
        }

        // 3. fast_floor: q U Bsk -> Bsk
        {
            std::vector<uint64_t> in((q_size + bsk_size) * degree);
            std::vector<Modulus> all(base_q.base(), base_q.base() + q_size);
            all.insert(all.end(), base_Bsk.base(), base_Bsk.base() + bsk_size);
            fill_poly(RNSIter(in.data(), degree), q_size + bsk_size, all, 307);
            std::vector<uint64_t> out(bsk_size * degree);
            tool.fast_floor(ConstRNSIter(in.data(), degree), RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("fast_floor_in", in, false);
            print_array("fast_floor_out", out, false);
        }

        // 4. fastbconv_m_tilde: q -> Bsk U {m_tilde}
        {
            std::vector<uint64_t> in(q_size * degree);
            fill_poly(RNSIter(in.data(), degree), q_size, q_moduli, 401);
            std::vector<uint64_t> out(bsk_m_tilde_size * degree);
            tool.fastbconv_m_tilde(ConstRNSIter(in.data(), degree), RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("fastbconv_m_tilde_in", in, false);
            print_array("fastbconv_m_tilde_out", out, false);
        }

        // 5. fastbconv_m_tilde_sm_mrq: q -> Bsk, full and lazy
        {
            std::vector<uint64_t> in(q_size * degree);
            fill_poly(RNSIter(in.data(), degree), q_size, q_moduli, 503);
            std::vector<uint64_t> out(bsk_size * degree);
            tool.fastbconv_m_tilde_sm_mrq(ConstRNSIter(in.data(), degree), false, RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("fastbconv_m_tilde_sm_mrq_in", in, false);
            print_array("fastbconv_m_tilde_sm_mrq_out", out, false);
            std::vector<uint64_t> lazy(bsk_size * degree);
            tool.fastbconv_m_tilde_sm_mrq(ConstRNSIter(in.data(), degree), true, RNSIter(lazy.data(), degree), MemoryManager::GetPool());
            print_array("fastbconv_m_tilde_sm_mrq_lazy", lazy, false);
        }

        // 6. divide_and_round_q_last: q -> q without last
        {
            std::vector<uint64_t> in(q_size * degree);
            fill_poly(RNSIter(in.data(), degree), q_size, q_moduli, 601);
            std::vector<uint64_t> out((q_size - 1) * degree);
            tool.divide_and_round_q_last(ConstRNSIter(in.data(), degree), RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("divide_and_round_in", in, false);
            print_array("divide_and_round_out", out, false);
        }

        // 7. decrypt_scale_and_round: q -> t
        {
            std::vector<uint64_t> in(q_size * degree);
            fill_poly(RNSIter(in.data(), degree), q_size, q_moduli, 701);
            std::vector<uint64_t> out(degree);
            tool.decrypt_scale_and_round(ConstRNSIter(in.data(), degree), CoeffIter(out.data()), MemoryManager::GetPool());
            print_array("decrypt_scale_in", in, false);
            print_array("decrypt_scale_out", out, false);
        }

        // 8. inverse_ntt_multiply_t_fast_floor_fastbconv_sk, normal (not Montgomery) input.
        {
            std::vector<uint64_t> in_q(q_size * degree);
            fill_poly(RNSIter(in_q.data(), degree), q_size, q_moduli, 801);
            for (size_t i = 0; i < q_size; i++)
            {
                ntt_negacyclic_harvey(RNSIter(in_q.data(), degree)[i], q_tables[i]);
            }
            std::vector<Modulus> bsk_mods(base_Bsk.base(), base_Bsk.base() + bsk_size);
            Pointer<NTTTables> bsk_tables;
            CreateNTTTables(log_degree, bsk_mods, bsk_tables, MemoryManager::GetPool());
            std::vector<uint64_t> in_bsk(bsk_size * degree);
            fill_poly(RNSIter(in_bsk.data(), degree), bsk_size, bsk_mods, 811);
            for (size_t j = 0; j < bsk_size; j++)
            {
                ntt_negacyclic_harvey(RNSIter(in_bsk.data(), degree)[j], bsk_tables[j]);
            }
            const std::vector<uint64_t> original_q = in_q;
            const std::vector<uint64_t> original_bsk = in_bsk;
            std::vector<uint64_t> out(q_size * degree);
            tool.inverse_ntt_multiply_t_fast_floor_fastbconv_sk(
                RNSIter(in_q.data(), degree), RNSIter(in_bsk.data(), degree), q_tables.get(), false,
                RNSIter(out.data(), degree), MemoryManager::GetPool());
            print_array("inverse_ntt_q_in", original_q, false);
            print_array("inverse_ntt_bsk_in", original_bsk, false);
            print_array("inverse_ntt_q_after", in_q, false);
            print_array("inverse_ntt_bsk_after", in_bsk, false);
            print_array("inverse_ntt_out", out, false);

            // Same with montgomery-form inputs (the BFV evaluator path).
            std::vector<uint64_t> in_q_mont(q_size * degree);
            fill_poly(RNSIter(in_q_mont.data(), degree), q_size, q_moduli, 901);
            for (size_t i = 0; i < q_size; i++)
            {
                ntt_negacyclic_harvey(RNSIter(in_q_mont.data(), degree)[i], q_tables[i]);
            }
            std::vector<uint64_t> in_bsk_mont(bsk_size * degree);
            fill_poly(RNSIter(in_bsk_mont.data(), degree), bsk_size, bsk_mods, 911);
            for (size_t j = 0; j < bsk_size; j++)
            {
                ntt_negacyclic_harvey(RNSIter(in_bsk_mont.data(), degree)[j], bsk_tables[j]);
            }
            const std::vector<uint64_t> original_q_mont = in_q_mont;
            const std::vector<uint64_t> original_bsk_mont = in_bsk_mont;
            std::vector<uint64_t> out_mont(q_size * degree);
            tool.inverse_ntt_multiply_t_fast_floor_fastbconv_sk(
                RNSIter(in_q_mont.data(), degree), RNSIter(in_bsk_mont.data(), degree), q_tables.get(), true,
                RNSIter(out_mont.data(), degree), MemoryManager::GetPool());
            print_array("inverse_ntt_mont_q_in", original_q_mont, false);
            print_array("inverse_ntt_mont_bsk_in", original_bsk_mont, false);
            print_array("inverse_ntt_mont_q_after", in_q_mont, false);
            print_array("inverse_ntt_mont_bsk_after", in_bsk_mont, false);
            print_array("inverse_ntt_mont_out", out_mont, true);
        }

        std::cout << "\n}\n";
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << "oracle failed: " << e.what() << std::endl;
        return 1;
    }
}
