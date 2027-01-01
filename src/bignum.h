// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://opensource.org.
#ifndef BITCOIN_BIGNUM_H
#define BITCOIN_BIGNUM_H

#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>
#include <gmp.h>

#include "util.h" // for uint64

/** Errors thrown by the bignum class */
class bignum_error : public std::runtime_error
{
public:
    explicit bignum_error(const std::string& str) : std::runtime_error(str) {}
};

/** C++ wrapper for GMP mpz_t (replaces OpenSSL BIGNUM) */
class CBigNum
{
private:
    mpz_t self;

public:
    CBigNum()
    {
        mpz_init(self);
    }

    CBigNum(const CBigNum& b)
    {
        mpz_init_set(self, b.self);
    }

    CBigNum& operator=(const CBigNum& b)
    {
        if (this != &b)
            mpz_set(self, b.self);
        return (*this);
    }

    ~CBigNum()
    {
        mpz_clear(self);
    }

    CBigNum(signed char n)      { mpz_init(self); if (n >= 0) setulong(n); else setint64(n); }
    CBigNum(short n)            { mpz_init(self); if (n >= 0) setulong(n); else setint64(n); }
    CBigNum(int n)              { mpz_init(self); if (n >= 0) setulong(n); else setint64(n); }
    CBigNum(long n)             { mpz_init(self); if (n >= 0) setulong(n); else setint64(n); }
    CBigNum(int64 n)            { mpz_init(self); setint64(n); }
    CBigNum(unsigned char n)    { mpz_init(self); setulong(n); }
    CBigNum(unsigned short n)   { mpz_init(self); setulong(n); }
    CBigNum(unsigned int n)     { mpz_init(self); setulong(n); }
    CBigNum(unsigned long n)    { mpz_init(self); setulong(n); }
    CBigNum(uint64 n)           { mpz_init(self); setuint64(n); }
    explicit CBigNum(uint256 n) { mpz_init(self); setuint256(n); }

    explicit CBigNum(const std::vector<unsigned char>& vch)
    {
        mpz_init(self);
        setvch(vch);
    }

    void setulong(unsigned long n)
    {
        mpz_set_ui(self, n);
    }

    unsigned long getulong() const
    {
        return mpz_get_ui(self);
    }

    unsigned int getuint() const
    {
        return static_cast<unsigned int>(mpz_get_ui(self));
    }

    int getint() const
    {
        unsigned long n = mpz_get_ui(self);
        if (mpz_sgn(self) >= 0)
            return (n > (unsigned long)std::numeric_limits<int>::max() ? std::numeric_limits<int>::max() : (int)n);
        else
            return (n > (unsigned long)std::numeric_limits<int>::max() ? std::numeric_limits<int>::min() : -(int)n);
    }

    void setint64(int64 sn)
    {
        if (sn < 0) {
            uint64 n = -(sn + 1);
            ++n;
            setuint64(n);
            mpz_neg(self, self);
        } else {
            setuint64((uint64)sn);
        }
    }

    void setuint64(uint64 n)
    {
        unsigned char buf[8];
        for (int i = 7; i >= 0; --i) {
            buf[i] = n & 0xff;
            n >>= 8;
        }
        mpz_import(self, 8, 1, 1, 1, 0, buf);
    }

    uint64 getuint64() const
    {
        if (mpz_sgn(self) == 0)
            return 0;
        unsigned char buf[8] = {0};
        size_t count = (mpz_sizeinbase(self, 2) + 7) / 8;
        if (count > 8) {
            mpz_t tmp;
            mpz_init(tmp);
            mpz_tdiv_r_2exp(tmp, self, 64);
            mpz_export(buf + (8 - ((mpz_sizeinbase(tmp, 2) + 7) / 8)), NULL, 1, 1, 1, 0, tmp);
            mpz_clear(tmp);
        } else {
            mpz_export(buf + (8 - count), NULL, 1, 1, 1, 0, self);
        }
        uint64 n = 0;
        for (int i = 0; i < 8; ++i)
            n = (n << 8) | buf[i];
        return n;
    }

    void setuint256(uint256 n)
    {
        // uint256 is stored little-endian in memory; import with order = -1
        mpz_import(self, sizeof(n), -1, 1, 0, 0, &n);
    }

    uint256 getuint256() const
    {
        uint256 n = 0;
        if (mpz_sgn(self) == 0)
            return n;
        size_t count = (mpz_sizeinbase(self, 2) + 7) / 8;
        if (count > sizeof(n)) {
            mpz_t tmp;
            mpz_init(tmp);
            mpz_tdiv_r_2exp(tmp, self, 256);
            mpz_export(&n, NULL, -1, 1, 0, 0, tmp);
            mpz_clear(tmp);
        } else {
            mpz_export(&n, NULL, -1, 1, 0, 0, self);
        }
        return n;
    }

    // Bitcoin CScript signed little-endian byte vector format
    void setvch(const std::vector<unsigned char>& vch)
    {
        if (vch.empty()) {
            mpz_set_ui(self, 0);
            return;
        }
        std::vector<unsigned char> tmp(vch);
        bool fNegative = (tmp.back() & 0x80) != 0;
        tmp.back() &= 0x7f;
        mpz_import(self, tmp.size(), -1, 1, 0, 0, tmp.data());
        if (fNegative && mpz_sgn(self) != 0)
            mpz_neg(self, self);
    }

    std::vector<unsigned char> getvch() const
    {
        if (mpz_sgn(self) == 0)
            return std::vector<unsigned char>();

        size_t count = (mpz_sizeinbase(self, 2) + 7) / 8;
        std::vector<unsigned char> vch(count);
        mpz_export(vch.data(), NULL, -1, 1, 0, 0, self);

        bool fNegative = mpz_sgn(self) < 0;
        if (vch.back() & 0x80) {
            vch.push_back(fNegative ? 0x80 : 0x00);
        } else if (fNegative) {
            vch.back() |= 0x80;
        }
        return vch;
    }

    CBigNum& SetCompact(unsigned int nCompact)
    {
        unsigned int nSize = nCompact >> 24;
        uint64 nWord = nCompact & 0x007fffff;
        if (nSize <= 3) {
            nWord >>= 8 * (3 - nSize);
            mpz_set_ui(self, nWord);
        } else {
            mpz_set_ui(self, nWord);
            mpz_mul_2exp(self, self, 8 * (nSize - 3));
        }
        if (nWord != 0 && (nCompact & 0x00800000) != 0)
            mpz_neg(self, self);
        return *this;
    }

    unsigned int GetCompact() const
    {
        unsigned int nSize = (mpz_sizeinbase(self, 2) + 7) / 8;
        if (mpz_sgn(self) == 0)
            nSize = 0;

        uint64 nCompact = 0;
        if (nSize <= 3) {
            nCompact = getuint64() << 8 * (3 - nSize);
        } else {
            CBigNum bn = *this >> 8 * (nSize - 3);
            nCompact = bn.getuint64();
        }
        // The 0x00800000 bit denotes the sign
        if (nCompact & 0x00800000) {
            nCompact >>= 8;
            nSize++;
        }
        nCompact |= (nSize << 24);
        nCompact |= (mpz_sgn(self) < 0 ? 0x00800000 : 0);
        return static_cast<unsigned int>(nCompact);
    }

    void SetHex(const std::string& str)
    {
        const char* psz = str.c_str();
        while (isspace(*psz))
            psz++;
        bool fNegative = false;
        if (*psz == '-') {
            fNegative = true;
            psz++;
        }
        if (psz[0] == '0' && tolower(psz[1]) == 'x')
            psz += 2;
        while (isspace(*psz))
            psz++;

        mpz_set_ui(self, 0);
        while (isxdigit(*psz)) {
            mpz_mul_2exp(self, self, 4);
            char c = *psz++;
            unsigned int val = (c >= '0' && c <= '9') ? (c - '0') :
                               (c >= 'a' && c <= 'f') ? (c - 'a' + 10) : (c - 'A' + 10);
            mpz_add_ui(self, self, val);
        }
        if (fNegative && mpz_sgn(self) != 0)
            mpz_neg(self, self);
    }

    std::string ToString(int nBase = 10) const
    {
        if (mpz_sgn(self) == 0)
            return "0";
        char* buf = mpz_get_str(NULL, nBase, self);
        std::string str(buf);
        void (*freefunc)(void *, size_t);
        mp_get_memory_functions(NULL, NULL, &freefunc);
        freefunc(buf, std::strlen(buf) + 1);
        return str;
    }

    std::string GetHex() const
    {
        return ToString(16);
    }

    unsigned int GetSerializeSize(int nType = 0, int nVersion = PROTOCOL_VERSION) const
    {
        return ::GetSerializeSize(getvch(), nType, nVersion);
    }

    template<typename Stream>
    void Serialize(Stream& s, int nType = 0, int nVersion = PROTOCOL_VERSION) const
    {
        ::Serialize(s, getvch(), nType, nVersion);
    }

    template<typename Stream>
    void Unserialize(Stream& s, int nType = 0, int nVersion = PROTOCOL_VERSION)
    {
        std::vector<unsigned char> vch;
        ::Unserialize(s, vch, nType, nVersion);
        setvch(vch);
    }

    bool operator!() const
    {
        return mpz_sgn(self) == 0;
    }

    CBigNum& operator+=(const CBigNum& b)
    {
        mpz_add(self, self, b.self);
        return *this;
    }

    CBigNum& operator-=(const CBigNum& b)
    {
        mpz_sub(self, self, b.self);
        return *this;
    }

    CBigNum& operator*=(const CBigNum& b)
    {
        mpz_mul(self, self, b.self);
        return *this;
    }

    CBigNum& operator/=(const CBigNum& b)
    {
        if (mpz_sgn(b.self) == 0)
            throw bignum_error("CBigNum::operator/= : division by zero");
        mpz_tdiv_q(self, self, b.self);
        return *this;
    }

    CBigNum& operator%=(const CBigNum& b)
    {
        if (mpz_sgn(b.self) == 0)
            throw bignum_error("CBigNum::operator%= : division by zero");
        mpz_tdiv_r(self, self, b.self);
        return *this;
    }

    CBigNum& operator<<=(unsigned int shift)
    {
        mpz_mul_2exp(self, self, shift);
        return *this;
    }

    CBigNum& operator>>=(unsigned int shift)
    {
        mpz_fdiv_q_2exp(self, self, shift);
        return *this;
    }

    CBigNum& operator++()
    {
        mpz_add_ui(self, self, 1);
        return *this;
    }

    const CBigNum operator++(int)
    {
        const CBigNum ret = *this;
        ++(*this);
        return ret;
    }

    CBigNum& operator--()
    {
        mpz_sub_ui(self, self, 1);
        return *this;
    }

    const CBigNum operator--(int)
    {
        const CBigNum ret = *this;
        --(*this);
        return ret;
    }

friend inline const CBigNum operator+(const CBigNum& a, const CBigNum& b);
friend inline const CBigNum operator-(const CBigNum& a, const CBigNum& b);
friend inline const CBigNum operator-(const CBigNum& a);
friend inline const CBigNum operator*(const CBigNum& a, const CBigNum& b);
friend inline const CBigNum operator/(const CBigNum& a, const CBigNum& b);
friend inline const CBigNum operator%(const CBigNum& a, const CBigNum& b);
friend inline const CBigNum operator<<(const CBigNum& a, unsigned int shift);
friend inline const CBigNum operator>>(const CBigNum& a, unsigned int shift);
friend inline bool operator==(const CBigNum& a, const CBigNum& b);
friend inline bool operator!=(const CBigNum& a, const CBigNum& b);
friend inline bool operator<=(const CBigNum& a, const CBigNum& b);
friend inline bool operator>=(const CBigNum& a, const CBigNum& b);
friend inline bool operator<(const CBigNum& a, const CBigNum& b);
friend inline bool operator>(const CBigNum& a, const CBigNum& b);
};
inline const CBigNum operator+(const CBigNum& a, const CBigNum& b)
{
CBigNum r;
mpz_add(r.self, a.self, b.self);
return r;
}
inline const CBigNum operator-(const CBigNum& a, const CBigNum& b)
{
CBigNum r;
mpz_sub(r.self, a.self, b.self);
return r;
}
inline const CBigNum operator-(const CBigNum& a)
{
CBigNum r(a);
mpz_neg(r.self, r.self);
return r;
}
inline const CBigNum operator*(const CBigNum& a, const CBigNum& b)
{
CBigNum r;
mpz_mul(r.self, a.self, b.self);
return r;
}
inline const CBigNum operator/(const CBigNum& a, const CBigNum& b)
{
if (mpz_sgn(b.self) == 0)
throw bignum_error("CBigNum::operator/ : division by zero");
CBigNum r;
mpz_tdiv_q(r.self, a.self, b.self);
return r;
}
inline const CBigNum operator%(const CBigNum& a, const CBigNum& b)
{
if (mpz_sgn(b.self) == 0)
throw bignum_error("CBigNum::operator% : division by zero");
CBigNum r;
mpz_tdiv_r(r.self, a.self, b.self);
return r;
}
inline const CBigNum operator<<(const CBigNum& a, unsigned int shift)
{
CBigNum r;
mpz_mul_2exp(r.self, a.self, shift);
return r;
}
inline const CBigNum operator>>(const CBigNum& a, unsigned int shift)
{
CBigNum r;
mpz_fdiv_q_2exp(r.self, a.self, shift);
return r;
}
inline bool operator==(const CBigNum& a, const CBigNum& b) { return mpz_cmp(a.self, b.self) == 0; }
inline bool operator!=(const CBigNum& a, const CBigNum& b) { return mpz_cmp(a.self, b.self) != 0; }
inline bool operator<=(const CBigNum& a, const CBigNum& b) { return mpz_cmp(a.self, b.self) <= 0; }
inline bool operator>=(const CBigNum& a, const CBigNum& b) { return mpz_cmp(a.self, b.self) >= 0; }
inline bool operator<(const CBigNum& a, const CBigNum& b)  { return mpz_cmp(a.self, b.self) < 0; }
inline bool operator>(const CBigNum& a, const CBigNum& b)  { return mpz_cmp(a.self, b.self) > 0; }
#endif
