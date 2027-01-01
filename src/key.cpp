// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://opensource.org.

#include <cstring>
#include <vector>
#include <sys/random.h>

#include "key.h"
#include "allocators.h"

#include <secp256k1.h>
#include <secp256k1_recovery.h>

// Zero-OpenSSL secure memory wipe
static inline void memory_cleanse(void *ptr, size_t len)
{
    if (ptr && len > 0) {
        explicit_bzero(ptr, len);
    }
}

// Zero-OpenSSL OS cryptographic random bytes
static void GetStrongRandBytes(unsigned char *buf, size_t num)
{
    size_t offset = 0;
    while (offset < num) {
        ssize_t ret = getrandom(buf + offset, num - offset, 0);
        if (ret < 0) {
            if (errno == EINTR) continue;
            throw key_error("GetStrongRandBytes(): getrandom() failed");
        }
        offset += static_cast<size_t>(ret);
    }
}

static secp256k1_context* secp256k1_context_sign = nullptr;
static secp256k1_context* secp256k1_context_verify = nullptr;

// Helper to ensure contexts are initialized even if called before ECC_Start()
static secp256k1_context* GetVerifyContext()
{
    if (!secp256k1_context_verify) {
        secp256k1_context_verify = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    }
    return secp256k1_context_verify;
}

static secp256k1_context* GetSignContext()
{
    if (!secp256k1_context_sign) {
        secp256k1_context_sign = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
        unsigned char vchSeed[32];
        GetStrongRandBytes(vchSeed, sizeof(vchSeed));
        (void)secp256k1_context_randomize(secp256k1_context_sign, vchSeed);
        memory_cleanse(vchSeed, sizeof(vchSeed));
    }
    return secp256k1_context_sign;
}

void ECC_Start()
{
    GetVerifyContext();
    GetSignContext();
}

void ECC_Stop()
{
    if (secp256k1_context_verify) {
        secp256k1_context_destroy(secp256k1_context_verify);
        secp256k1_context_verify = nullptr;
    }
    if (secp256k1_context_sign) {
        secp256k1_context_destroy(secp256k1_context_sign);
        secp256k1_context_sign = nullptr;
    }
}

// Parse a loose DER/BER ECDSA signature into a secp256k1_ecdsa_signature
// (matches Bitcoin Core contrib/lax_der_parsing.c for historical block compatibility)
static int ecdsa_signature_parse_der_lax(const secp256k1_context* ctx, secp256k1_ecdsa_signature* sig, const unsigned char *input, size_t inputlen)
{
    size_t rpos, rlen, spos, slen;
    size_t pos = 0;
    size_t lenbyte;
    unsigned char tmpsig[64] = {0};
    int overflow = 0;

    secp256k1_ecdsa_signature_parse_compact(ctx, sig, tmpsig);

    if (pos == inputlen || input[pos] != 0x30)
        return 0;
    pos++;

    if (pos == inputlen)
        return 0;
    lenbyte = input[pos++];
    if (lenbyte & 0x80) {
        lenbyte -= 0x80;
        if (lenbyte == 0 || pos + lenbyte > inputlen)
            return 0;
        pos += lenbyte;
    }

    if (pos == inputlen || input[pos] != 0x02)
        return 0;
    pos++;

    if (pos == inputlen)
        return 0;
    lenbyte = input[pos++];
    if (lenbyte & 0x80) {
        lenbyte -= 0x80;
        if (pos + lenbyte > inputlen)
            return 0;
        while (lenbyte > 0 && input[pos] == 0) {
            pos++;
            lenbyte--;
        }
        if (lenbyte >= sizeof(size_t))
            return 0;
        rlen = 0;
        while (lenbyte > 0) {
            rlen = (rlen << 8) + input[pos];
            pos++;
            lenbyte--;
        }
    } else {
        rlen = lenbyte;
    }
    if (pos + rlen > inputlen)
        return 0;
    rpos = pos;
    pos += rlen;

    if (pos == inputlen || input[pos] != 0x02)
        return 0;
    pos++;

    if (pos == inputlen)
        return 0;
    lenbyte = input[pos++];
    if (lenbyte & 0x80) {
        lenbyte -= 0x80;
        if (pos + lenbyte > inputlen)
            return 0;
        while (lenbyte > 0 && input[pos] == 0) {
            pos++;
            lenbyte--;
        }
        if (lenbyte >= sizeof(size_t))
            return 0;
        slen = 0;
        while (lenbyte > 0) {
            slen = (slen << 8) + input[pos];
            pos++;
            lenbyte--;
        }
    } else {
        slen = lenbyte;
    }
    if (pos + slen > inputlen)
        return 0;
    spos = pos;

    while (rlen > 0 && input[rpos] == 0) {
        rlen--;
        rpos++;
    }
    if (rlen > 32) {
        overflow = 1;
    } else if (rlen > 0) {
        std::memcpy(tmpsig + 32 - rlen, input + rpos, rlen);
    }

    while (slen > 0 && input[spos] == 0) {
        slen--;
        spos++;
    }
    if (slen > 32) {
        overflow = 1;
    } else if (slen > 0) {
        std::memcpy(tmpsig + 64 - slen, input + spos, slen);
    }

    if (!overflow) {
        overflow = !secp256k1_ecdsa_signature_parse_compact(ctx, sig, tmpsig);
    }
    if (overflow) {
        std::memset(tmpsig, 0, 64);
        secp256k1_ecdsa_signature_parse_compact(ctx, sig, tmpsig);
    }
    return 1;
}

// Import/Export OpenSSL-compatible 279-byte DER private keys for wallet.dat compatibility
static int ec_privkey_import_der(const secp256k1_context* ctx, unsigned char *out32, const unsigned char *privkey, size_t privkeylen)
{
    const unsigned char *end = privkey + privkeylen;
    std::memset(out32, 0, 32);
    if (end - privkey < 1 || *privkey != 0x30u) return 0;
    privkey++;
    if (end - privkey < 1) return 0;
    size_t lenb = 0;
    if ((*privkey & 0x80u) == 0) {
        lenb = *privkey++;
    } else {
        int lenlen = *privkey & 0x7fu;
        privkey++;
        if (lenlen < 1 || lenlen > 2 || end - privkey < lenlen) return 0;
        while (lenlen--) lenb = (lenb << 8) + *privkey++;
    }
    if (end - privkey < (ptrdiff_t)lenb) return 0;
    end = privkey + lenb;
    // Version: 0x02 0x01 0x01
    if (end - privkey < 3 || privkey[0] != 0x02u || privkey[1] != 0x01u || privkey[2] != 0x01u) return 0;
    privkey += 3;
    // Octet string: 0x04 <len> <32-byte key>
    if (end - privkey < 2 || privkey[0] != 0x04u) return 0;
    size_t oslen = privkey[1];
    privkey += 2;
    if (oslen > 32 || end - privkey < (ptrdiff_t)oslen) return 0;
    std::memcpy(out32 + (32 - oslen), privkey, oslen);
    return secp256k1_ec_seckey_verify(ctx, out32);
}

static int ec_privkey_export_der(const secp256k1_context* ctx, unsigned char *privkey, size_t *privkeylen, const unsigned char *key32, bool compressed)
{
    secp256k1_pubkey pubkey;
    size_t pubkeylen = 0;
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, key32)) {
        *privkeylen = 0;
        return 0;
    }
    if (compressed) {
        static const unsigned char begin[] = {
            0x30,0x81,0xD3,0x02,0x01,0x01,0x04,0x20
        };
        static const unsigned char middle[] = {
            0xA0,0x81,0x85,0x30,0x81,0x82,0x02,0x01,0x01,0x30,0x2C,0x06,0x07,0x2A,0x86,0x48,
            0xCE,0x3D,0x01,0x01,0x02,0x21,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFE,0xFF,0xFF,0xFC,0x2F,0x30,0x06,0x04,0x01,0x00,0x04,0x01,0x07,0x04,
            0x21,0x02,0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,0x55,0xA0,0x62,0x95,0xCE,0x87,
            0x0B,0x07,0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,0x59,0xF2,0x81,0x5B,0x16,0xF8,
            0x17,0x98,0x02,0x21,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFE,0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,
            0x8C,0xD0,0x36,0x41,0x41,0x02,0x01,0x01,0xA1,0x24,0x03,0x22,0x00
        };
        unsigned char *ptr = privkey;
        std::memcpy(ptr, begin, sizeof(begin)); ptr += sizeof(begin);
        std::memcpy(ptr, key32, 32); ptr += 32;
        std::memcpy(ptr, middle, sizeof(middle)); ptr += sizeof(middle);
        pubkeylen = 33;
        secp256k1_ec_pubkey_serialize(ctx, ptr, &pubkeylen, &pubkey, SECP256K1_EC_COMPRESSED);
        ptr += pubkeylen;
        *privkeylen = ptr - privkey;
    } else {
        static const unsigned char begin[] = {
            0x30,0x82,0x01,0x13,0x02,0x01,0x01,0x04,0x20
        };
        static const unsigned char middle[] = {
            0xA0,0x81,0xA5,0x30,0x81,0xA2,0x02,0x01,0x01,0x30,0x2C,0x06,0x07,0x2A,0x86,0x48,
            0xCE,0x3D,0x01,0x01,0x02,0x21,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFE,0xFF,0xFF,0xFC,0x2F,0x30,0x06,0x04,0x01,0x00,0x04,0x01,0x07,0x04,
            0x41,0x04,0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,0x55,0xA0,0x62,0x95,0xCE,0x87,
            0x0B,0x07,0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,0x59,0xF2,0x81,0x5B,0x16,0xF8,
            0x17,0x98,0x48,0x3A,0xDA,0x77,0x26,0xA3,0xC4,0x65,0x5D,0xA4,0xFB,0xFC,0x0E,0x11,
            0x08,0xA8,0xFD,0x17,0xB4,0x48,0xA6,0x85,0x54,0x19,0x9C,0x47,0xD0,0x8F,0xFB,0x10,
            0xD4,0xB8,0x02,0x21,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF,0xFE,0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,
            0x8C,0xD0,0x36,0x41,0x41,0x02,0x01,0x01,0xA1,0x44,0x03,0x42,0x00
        };
        unsigned char *ptr = privkey;
        std::memcpy(ptr, begin, sizeof(begin)); ptr += sizeof(begin);
        std::memcpy(ptr, key32, 32); ptr += 32;
        std::memcpy(ptr, middle, sizeof(middle)); ptr += sizeof(middle);
        pubkeylen = 65;
        secp256k1_ec_pubkey_serialize(ctx, ptr, &pubkeylen, &pubkey, SECP256K1_EC_UNCOMPRESSED);
        ptr += pubkeylen;
        *privkeylen = ptr - privkey;
    }
    return 1;
}

void CKey::SetCompressedPubKey()
{
    fCompressedPubKey = true;
    if (fSecretSet) {
        secp256k1_pubkey pubkey;
        if (secp256k1_ec_pubkey_create(GetSignContext(), &pubkey, vchSecret)) {
            vchPubKey.resize(33);
            size_t len = 33;
            secp256k1_ec_pubkey_serialize(GetSignContext(), vchPubKey.data(), &len, &pubkey, SECP256K1_EC_COMPRESSED);
        }
    } else if (vchPubKey.size() == 65) {
        secp256k1_pubkey pubkey;
        if (secp256k1_ec_pubkey_parse(GetVerifyContext(), &pubkey, vchPubKey.data(), 65)) {
            vchPubKey.resize(33);
            size_t len = 33;
            secp256k1_ec_pubkey_serialize(GetVerifyContext(), vchPubKey.data(), &len, &pubkey, SECP256K1_EC_COMPRESSED);
        }
    }
}

void CKey::Reset()
{
    memory_cleanse(vchSecret, sizeof(vchSecret));
    fSecretSet = false;
    vchPubKey.clear();
    fCompressedPubKey = false;
    fSet = false;
}

CKey::CKey()
{
    std::memset(vchSecret, 0, sizeof(vchSecret));
    Reset();
}

CKey::CKey(const CKey& b)
{
    std::memcpy(vchSecret, b.vchSecret, sizeof(vchSecret));
    fSecretSet = b.fSecretSet;
    vchPubKey = b.vchPubKey;
    fSet = b.fSet;
    fCompressedPubKey = b.fCompressedPubKey;
}

CKey& CKey::operator=(const CKey& b)
{
    if (this != &b) {
        std::memcpy(vchSecret, b.vchSecret, sizeof(vchSecret));
        fSecretSet = b.fSecretSet;
        vchPubKey = b.vchPubKey;
        fSet = b.fSet;
        fCompressedPubKey = b.fCompressedPubKey;
    }
    return (*this);
}

CKey::~CKey()
{
    memory_cleanse(vchSecret, sizeof(vchSecret));
}

bool CKey::IsNull() const
{
    return !fSet;
}

bool CKey::IsCompressed() const
{
    return fCompressedPubKey;
}

void CKey::MakeNewKey(bool fCompressed)
{
    do {
        RAND_bytes(vchSecret, sizeof(vchSecret));
    } while (!secp256k1_ec_seckey_verify(GetSignContext(), vchSecret));
    fSecretSet = true;
    fCompressedPubKey = fCompressed;
    fSet = true;
    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_create(GetSignContext(), &pubkey, vchSecret))
    throw key_error("CKey::MakeNewKey() : secp256k1_ec_pubkey_create failed");
    size_t len = fCompressed ? 33 : 65;
    vchPubKey.resize(len);
    secp256k1_ec_pubkey_serialize(GetSignContext(), vchPubKey.data(), &len, &pubkey,
    fCompressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
}

bool CKey::SetPrivKey(const CPrivKey& vchPrivKey)
{
    unsigned char sec[32];
    if (ec_privkey_import_der(GetSignContext(), sec, vchPrivKey.data(), vchPrivKey.size())) {
    // Detect whether the stored DER key had a compressed (33-byte) or uncompressed (65-byte) pubkey
    // Compressed DER keys have 0xA1 0x24 0x03 0x22 0x00 followed by 33 bytes (total ~214 bytes)
    bool fCompressed = (vchPrivKey.size() < 250);
    CSecret vchSec(sec, sec + 32);
    memory_cleanse(sec, sizeof(sec));
    return SetSecret(vchSec, fCompressed);
    }
    memory_cleanse(sec, sizeof(sec));
    Reset();
    return false;
}

bool CKey::SetSecret(const CSecret& vchSecretIn, bool fCompressed)
{
    if (vchSecretIn.size() != 32)
    throw key_error("CKey::SetSecret() : secret must be 32 bytes");
    if (!secp256k1_ec_seckey_verify(GetSignContext(), vchSecretIn.data()))
    throw key_error("CKey::SetSecret() : invalid secret key");
    std::memcpy(vchSecret, vchSecretIn.data(), 32);
    fSecretSet = true;
    fCompressedPubKey = (fCompressed || fCompressedPubKey);
    fSet = true;
    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_create(GetSignContext(), &pubkey, vchSecret))
    throw key_error("CKey::SetSecret() : secp256k1_ec_pubkey_create failed");
    size_t len = fCompressedPubKey ? 33 : 65;
    vchPubKey.resize(len);
    secp256k1_ec_pubkey_serialize(GetSignContext(), vchPubKey.data(), &len, &pubkey,
    fCompressedPubKey ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
    return true;
}

CSecret CKey::GetSecret(bool &fCompressed) const
{
    if (!fSecretSet)
    throw key_error("CKey::GetSecret() : secret key not set");
    fCompressed = fCompressedPubKey;
    return CSecret(vchSecret, vchSecret + 32);
}

CPrivKey CKey::GetPrivKey() const
{
    if (!fSecretSet)
    throw key_error("CKey::GetPrivKey() : secret key not set");
    CPrivKey vchPrivKey(279, 0);
    size_t nSize = vchPrivKey.size();
    if (!ec_privkey_export_der(GetSignContext(), vchPrivKey.data(), &nSize, vchSecret, fCompressedPubKey))
    throw key_error("CKey::GetPrivKey() : ec_privkey_export_der failed");
    vchPrivKey.resize(nSize);
    return vchPrivKey;
}

bool CKey::SetPubKey(const CPubKey& vchPubKeyIn)
{
    if (vchPubKeyIn.vchPubKey.empty()) {
    Reset();
    return false;
    }
    secp256k1_pubkey pubkey;
    if (secp256k1_ec_pubkey_parse(GetVerifyContext(), &pubkey, vchPubKeyIn.vchPubKey.data(), vchPubKeyIn.vchPubKey.size())) {
        Reset();
        vchPubKey = vchPubKeyIn.vchPubKey;
        fCompressedPubKey = (vchPubKey.size() == 33);
        fSet = true;
        return true;
    }
    Reset();
    return false;
}

CPubKey CKey::GetPubKey() const
{
    if (!fSet || vchPubKey.empty())
    throw key_error("CKey::GetPubKey() : public key not set");
    return CPubKey(vchPubKey);
}

bool CKey::Sign(uint256 hash, std::vector& vchSig)
{
    if (!fSecretSet)
    return false;
    secp256k1_ecdsa_signature sig;
    if (!secp256k1_ecdsa_sign(GetSignContext(), &sig, (const unsigned char*)&hash, vchSecret, secp256k1_nonce_function_rfc6979, nullptr)) {
        vchSig.clear();
        return false;
    }
    vchSig.resize(72);
    size_t nSize = 72;
    secp256k1_ecdsa_signature_serialize_der(GetSignContext(), vchSig.data(), &nSize, &sig);
    vchSig.resize(nSize);
    return true;
}

bool CKey::SignCompact(uint256 hash, std::vector& vchSig)
{
    if (!fSecretSet)
    return false;
    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_sign_recoverable(GetSignContext(), &sig, (const unsigned char*)&hash, vchSecret, secp256k1_nonce_function_rfc6979, nullptr))
    return false;
    vchSig.resize(65);
    int nRecId = 0;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(GetSignContext(), &vchSig[1], &nRecId, &sig);
    vchSig[0] = nRecId + 27 + (fCompressedPubKey ? 4 : 0);
    return true;
}

bool CKey::SetCompactSignature(uint256 hash, const std::vector& vchSig)
{
    if (vchSig.size() != 65)
    return false;
    int nV = vchSig[0];
    if (nV < 27 || nV >= 35)
    return false;
    bool fCompressed = (nV >= 31);
    int nRecId = (nV - 27) & 3;
    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(GetVerifyContext(), &sig, &vchSig[1], nRecId))
    return false;
    secp256k1_pubkey pubkey;
    if (!secp256k1_ecdsa_recover(GetVerifyContext(), &pubkey, &sig, (const unsigned char*)&hash))
    return false;
    Reset();
    fCompressedPubKey = fCompressed;
    size_t len = fCompressed ? 33 : 65;
    vchPubKey.resize(len);
    secp256k1_ec_pubkey_serialize(GetVerifyContext(), vchPubKey.data(), &len, &pubkey,
    fCompressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
    fSet = true;
    return true;
}

bool CKey::Verify(uint256 hash, const std::vector& vchSig)
{
    if (vchSig.empty() || !fSet || vchPubKey.empty())
    return false;
    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_parse(GetVerifyContext(), &pubkey, vchPubKey.data(), vchPubKey.size()))
    return false;
    secp256k1_ecdsa_signature sig;
    if (!ecdsa_signature_parse_der_lax(GetVerifyContext(), &sig, vchSig.data(), vchSig.size()))
    return false;
    // Normalize high-S signatures so libsecp256k1 accepts legacy malleable signatures
    secp256k1_ecdsa_signature_normalize(GetVerifyContext(), &sig, &sig);
    return secp256k1_ecdsa_verify(GetVerifyContext(), &sig, (const unsigned char*)&hash, &pubkey) == 1;
}

bool CKey::VerifyCompact(uint256 hash, const std::vector& vchSig)
{
    CKey key;
    if (!key.SetCompactSignature(hash, vchSig))
    return false;
    return GetPubKey() == key.GetPubKey();
}

bool CKey::IsValid()
{
    if (!fSet)
    return false;
    if (fSecretSet) {
        if (!secp256k1_ec_seckey_verify(GetSignContext(), vchSecret))
        return false;
        bool fCompr;
        CSecret secret = GetSecret(fCompr);
        CKey key2;
        key2.SetSecret(secret, fCompr);
        return GetPubKey() == key2.GetPubKey();
    }
    secp256k1_pubkey pubkey;
    return secp256k1_ec_pubkey_parse(GetVerifyContext(), &pubkey, vchPubKey.data(), vchPubKey.size()) == 1;
}