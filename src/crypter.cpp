// Copyright (c) 2009-2012 The Bitcoin Developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://opensource.org.

#include <cstring>
#include <vector>
#include <string>
#ifdef WIN32
#include <windows.h>
#endif

#include "crypter.h"
#include "crypto/aes.h"
#include "crypto/sha512.h"

// Exact OpenSSL EVP_BytesToKey(EVP_aes_256_cbc(), EVP_sha512(), ...) equivalent
// so existing encrypted wallet.dat files unlock identically without OpenSSL.
static int BytesToKeySHA512AES(const unsigned char* chSalt, const SecureString& strKeyData, int count, unsigned char* key, unsigned char* iv)
{
    if (!count || !key || !iv)
        return 0;

    unsigned char buf[CSHA512::OUTPUT_SIZE];
    CSHA512 di;

    di.Write((const unsigned char*)strKeyData.data(), strKeyData.size());
    if (chSalt)
        di.Write(chSalt, WALLET_CRYPTO_SALT_SIZE);
    di.Finalize(buf);

    for (int i = 0; i != count - 1; i++)
        di.Reset().Write(buf, sizeof(buf)).Finalize(buf);

    std::memcpy(key, buf, WALLET_CRYPTO_KEY_SIZE);
    std::memcpy(iv, buf + WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_KEY_SIZE);
    explicit_bzero(buf, sizeof(buf));
    return WALLET_CRYPTO_KEY_SIZE;
}

bool CCrypter::SetKeyFromPassphrase(const SecureString& strKeyData, const std::vector<unsigned char>& chSalt, const unsigned int nRounds, const unsigned int nDerivationMethod)
{
    if (nRounds < 1 || chSalt.size() != WALLET_CRYPTO_SALT_SIZE)
        return false;

    int i = 0;
    if (nDerivationMethod == 0)
        i = BytesToKeySHA512AES(chSalt.data(), strKeyData, nRounds, chKey, chIV);

    if (i != (int)WALLET_CRYPTO_KEY_SIZE)
    {
        explicit_bzero(chKey, sizeof(chKey));
        explicit_bzero(chIV, sizeof(chIV));
        return false;
    }

    fKeySet = true;
    return true;
}

bool CCrypter::SetKey(const CKeyingMaterial& chNewKey, const std::vector<unsigned char>& chNewIV)
{
    if (chNewKey.size() != WALLET_CRYPTO_KEY_SIZE || chNewIV.size() != WALLET_CRYPTO_KEY_SIZE)
        return false;

    std::memcpy(chKey, chNewKey.data(), sizeof(chKey));
    std::memcpy(chIV, chNewIV.data(), sizeof(chIV));

    fKeySet = true;
    return true;
}

bool CCrypter::Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char>& vchCiphertext)
{
    if (!fKeySet)
        return false;

    int nLen = vchPlaintext.size();
    int nCLen = nLen + AES_BLOCKSIZE;
    vchCiphertext.resize(nCLen);

    AES256CBCEncrypt enc(chKey, chIV, true);
    nCLen = enc.Encrypt(vchPlaintext.data(), nLen, vchCiphertext.data());
    if (nCLen <= 0)
        return false;

    vchCiphertext.resize(nCLen);
    return true;
}

bool CCrypter::Decrypt(const std::vector<unsigned char>& vchCiphertext, CKeyingMaterial& vchPlaintext)
{
    if (!fKeySet)
        return false;

    int nLen = vchCiphertext.size();
    vchPlaintext.resize(nLen);

    AES256CBCDecrypt dec(chKey, chIV, true);
    int nPLen = dec.Decrypt(vchCiphertext.data(), nLen, vchPlaintext.data());
    if (nPLen <= 0)
        return false;

    vchPlaintext.resize(nPLen);
    return true;
}

bool EncryptSecret(CKeyingMaterial& vMasterKey, const CSecret& vchPlaintext, const uint256& nIV, std::vector<unsigned char>& vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_KEY_SIZE);
    std::memcpy(chIV.data(), &nIV, WALLET_CRYPTO_KEY_SIZE);
    if (!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt((CKeyingMaterial)vchPlaintext, vchCiphertext);
}

bool DecryptSecret(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCiphertext, const uint256& nIV, CSecret& vchPlaintext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_KEY_SIZE);
    std::memcpy(chIV.data(), &nIV, WALLET_CRYPTO_KEY_SIZE);
    if (!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Decrypt(vchCiphertext, *((CKeyingMaterial*)&vchPlaintext));
}
