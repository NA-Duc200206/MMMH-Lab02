#include "common/crypto_utils.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <sodium.h>

#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace secnote::crypto {
namespace {

// Khởi tạo thư viện libsodium đúng một lần theo cơ chế thread-safe.
void ensureSodiumInitialized() {
    static std::once_flag init_flag;
    static bool ok = false;
    std::call_once(init_flag, []() { ok = (sodium_init() >= 0); });
    if (!ok) {
        throw std::runtime_error("Failed to initialize libsodium");
    }
}

// Hàm nội bộ mã hóa mảng byte sang Base64 theo biến thể `variant` của libsodium.
std::string encodeBase64Impl(const std::vector<std::uint8_t>& data, int variant) {
    ensureSodiumInitialized();
    if (data.empty()) return {};

    const std::size_t buf_len = sodium_base64_encoded_len(data.size(), variant);
    std::string out(buf_len, '\0');
    sodium_bin2base64(out.data(), out.size(), data.data(), data.size(), variant);
    out.resize(std::strlen(out.c_str()));
    return out;
}

// Hàm nội bộ giải mã Base64 theo biến thể `variant`; từ chối nếu còn ký tự không hợp lệ ở cuối.
std::optional<std::vector<std::uint8_t>> decodeBase64Impl(std::string_view encoded, int variant) {
    ensureSodiumInitialized();
    if (encoded.empty()) return std::vector<std::uint8_t>{};

    std::vector<std::uint8_t> out(encoded.size());
    std::size_t bin_len = 0;
    const char* b64_end = nullptr;
    const int rc = sodium_base642bin(out.data(),
                                      out.size(),
                                      encoded.data(),
                                      encoded.size(),
                                      nullptr,
                                      &bin_len,
                                      &b64_end,
                                      variant);
    if (rc != 0 || b64_end != encoded.data() + encoded.size()) {
        return std::nullopt;
    }
    out.resize(bin_len);
    return out;
}

using EvpCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

}  // namespace

std::string toBase64(const std::vector<std::uint8_t>& data) {
    return encodeBase64Impl(data, sodium_base64_VARIANT_ORIGINAL);
}

std::optional<std::vector<std::uint8_t>> fromBase64(std::string_view encoded) {
    return decodeBase64Impl(encoded, sodium_base64_VARIANT_ORIGINAL);
}

std::string toBase64Url(const std::vector<std::uint8_t>& data) {
    return encodeBase64Impl(data, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
}

std::optional<std::vector<std::uint8_t>> fromBase64Url(std::string_view encoded) {
    return decodeBase64Impl(encoded, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
}

std::vector<std::uint8_t> randomBytes(std::size_t length) {
    if (length > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("randomBytes length exceeds INT_MAX");
    }
    std::vector<std::uint8_t> buf(length);
    if (length > 0 && RAND_bytes(buf.data(), static_cast<int>(length)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    return buf;
}

void secureZero(void* ptr, std::size_t length) {
    if (ptr != nullptr && length > 0) {
        OPENSSL_cleanse(ptr, length);
    }
}

std::vector<std::uint8_t> deriveMasterKey(const std::string& password,
                                          const std::vector<std::uint8_t>& salt,
                                          bool low_cost) {
    ensureSodiumInitialized();
    if (salt.size() != crypto_pwhash_SALTBYTES) {
        throw std::invalid_argument("Argon2id salt must be 16 bytes");
    }

    const unsigned long long opslimit =
        low_cost ? crypto_pwhash_OPSLIMIT_MIN : crypto_pwhash_OPSLIMIT_INTERACTIVE;
    const std::size_t memlimit =
        low_cost ? crypto_pwhash_MEMLIMIT_MIN : crypto_pwhash_MEMLIMIT_INTERACTIVE;

    std::vector<std::uint8_t> key(kAes256KeyBytes);
    const int rc = crypto_pwhash(key.data(),
                                 key.size(),
                                 password.data(),
                                 password.size(),
                                 salt.data(),
                                 opslimit,
                                 memlimit,
                                 crypto_pwhash_ALG_ARGON2ID13);
    if (rc != 0) {
        secureZero(key.data(), key.size());
        throw std::runtime_error("crypto_pwhash failed (out of memory?)");
    }
    return key;
}

AesGcmPayload aes256GcmEncrypt(const std::vector<std::uint8_t>& plaintext,
                               const std::vector<std::uint8_t>& key,
                               const std::vector<std::uint8_t>& aad) {
    if (key.size() != kAes256KeyBytes) {
        throw std::invalid_argument("AES-256-GCM key must be 32 bytes");
    }
    if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("Input exceeds EVP INT_MAX limit");
    }

    AesGcmPayload result;
    result.iv = randomBytes(kGcmIvBytes);
    result.auth_tag.resize(kGcmTagBytes);
    result.ciphertext.resize(plaintext.size());

    EvpCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        throw std::runtime_error("EVP_EncryptInit_ex (cipher) failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kGcmIvBytes),
                            nullptr) != 1) {
        throw std::runtime_error("EVP_CTRL_GCM_SET_IVLEN failed");
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), result.iv.data()) != 1) {
        throw std::runtime_error("EVP_EncryptInit_ex (key/iv) failed");
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx.get(),
                              nullptr,
                              &len,
                              aad.data(),
                              static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("EVP_EncryptUpdate (AAD) failed");
        }
    }

    int total_len = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(),
                              result.ciphertext.data(),
                              &len,
                              plaintext.data(),
                              static_cast<int>(plaintext.size())) != 1) {
            throw std::runtime_error("EVP_EncryptUpdate (plaintext) failed");
        }
        total_len += len;
    }

    unsigned char dummy = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), &dummy, &len) != 1) {
        throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }
    total_len += len;
    result.ciphertext.resize(static_cast<std::size_t>(total_len));

    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(kGcmTagBytes),
                            result.auth_tag.data()) != 1) {
        throw std::runtime_error("EVP_CTRL_GCM_GET_TAG failed");
    }
    return result;
}

std::optional<std::vector<std::uint8_t>> aes256GcmDecrypt(
    const AesGcmPayload& payload,
    const std::vector<std::uint8_t>& key,
    const std::vector<std::uint8_t>& aad) {
    if (key.size() != kAes256KeyBytes || payload.iv.size() != kGcmIvBytes ||
        payload.auth_tag.size() != kGcmTagBytes) {
        return std::nullopt;
    }
    if (payload.ciphertext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::nullopt;
    }

    EvpCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) return std::nullopt;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        return std::nullopt;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kGcmIvBytes),
                            nullptr) != 1) {
        return std::nullopt;
    }
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), payload.iv.data()) != 1) {
        return std::nullopt;
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx.get(),
                              nullptr,
                              &len,
                              aad.data(),
                              static_cast<int>(aad.size())) != 1) {
            return std::nullopt;
        }
    }

    std::vector<std::uint8_t> plaintext(payload.ciphertext.size());
    int total_len = 0;
    if (!payload.ciphertext.empty()) {
        if (EVP_DecryptUpdate(ctx.get(),
                              plaintext.data(),
                              &len,
                              payload.ciphertext.data(),
                              static_cast<int>(payload.ciphertext.size())) != 1) {
            return std::nullopt;
        }
        total_len += len;
    }

    // OpenSSL API yêu cầu non-const void* khi đặt expected tag.
    std::vector<std::uint8_t> tag_copy = payload.auth_tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(kGcmTagBytes),
                            tag_copy.data()) != 1) {
        return std::nullopt;
    }

    unsigned char dummy = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), &dummy, &len) <= 0) {
        if (!plaintext.empty()) secureZero(plaintext.data(), plaintext.size());
        return std::nullopt;
    }
    total_len += len;
    plaintext.resize(static_cast<std::size_t>(total_len));
    return plaintext;
}

std::vector<std::uint8_t> packAesGcm(const AesGcmPayload& payload) {
    if (payload.iv.size() != kGcmIvBytes || payload.auth_tag.size() != kGcmTagBytes) {
        throw std::invalid_argument("packAesGcm requires 12B IV and 16B tag");
    }
    std::vector<std::uint8_t> blob;
    blob.reserve(kGcmIvBytes + kGcmTagBytes + payload.ciphertext.size());
    blob.insert(blob.end(), payload.iv.begin(), payload.iv.end());
    blob.insert(blob.end(), payload.auth_tag.begin(), payload.auth_tag.end());
    blob.insert(blob.end(), payload.ciphertext.begin(), payload.ciphertext.end());
    return blob;
}

std::optional<AesGcmPayload> unpackAesGcm(const std::vector<std::uint8_t>& blob) {
    if (blob.size() < kGcmIvBytes + kGcmTagBytes) {
        return std::nullopt;
    }
    AesGcmPayload payload;
    payload.iv.assign(blob.begin(), blob.begin() + static_cast<std::ptrdiff_t>(kGcmIvBytes));
    payload.auth_tag.assign(
        blob.begin() + static_cast<std::ptrdiff_t>(kGcmIvBytes),
        blob.begin() + static_cast<std::ptrdiff_t>(kGcmIvBytes + kGcmTagBytes));
    payload.ciphertext.assign(
        blob.begin() + static_cast<std::ptrdiff_t>(kGcmIvBytes + kGcmTagBytes),
        blob.end());
    return payload;
}

X25519KeyPair generateX25519KeyPair() {
    auto seed = randomBytes(kX25519KeyBytes);
    auto kp = x25519KeyPairFromSeed(seed);
    secureZero(seed.data(), seed.size());
    return kp;
}

X25519KeyPair x25519KeyPairFromSeed(const std::vector<std::uint8_t>& seed) {
    ensureSodiumInitialized();
    static_assert(crypto_scalarmult_SCALARBYTES == kX25519KeyBytes);
    static_assert(crypto_scalarmult_BYTES == kX25519KeyBytes);
    if (seed.size() != kX25519KeyBytes) {
        throw std::invalid_argument("x25519KeyPairFromSeed requires 32-byte seed");
    }

    X25519KeyPair kp;
    kp.private_key = seed;
    kp.public_key.resize(kX25519KeyBytes);
    if (crypto_scalarmult_base(kp.public_key.data(), kp.private_key.data()) != 0) {
        secureZero(kp.private_key.data(), kp.private_key.size());
        throw std::runtime_error("crypto_scalarmult_base failed");
    }
    return kp;
}

std::optional<std::vector<std::uint8_t>> x25519SharedSecret(
    const std::vector<std::uint8_t>& my_private_key,
    const std::vector<std::uint8_t>& peer_public_key) {
    ensureSodiumInitialized();
    if (my_private_key.size() != kX25519KeyBytes || peer_public_key.size() != kX25519KeyBytes) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> shared(kX25519KeyBytes);
    if (crypto_scalarmult(shared.data(), my_private_key.data(), peer_public_key.data()) != 0) {
        secureZero(shared.data(), shared.size());
        return std::nullopt;
    }
    return shared;
}

std::vector<std::uint8_t> hkdfSha256(const std::vector<std::uint8_t>& ikm,
                                     const std::vector<std::uint8_t>& salt,
                                     const std::vector<std::uint8_t>& info,
                                     std::size_t output_len) {
    if (ikm.empty() || output_len == 0) {
        throw std::invalid_argument("hkdfSha256 requires non-empty ikm and positive output_len");
    }
    if (ikm.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        salt.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        info.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("hkdfSha256 input too large");
    }

    using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    PkeyCtxPtr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), &EVP_PKEY_CTX_free);
    if (!pctx) {
        throw std::runtime_error("EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF) failed");
    }
    if (EVP_PKEY_derive_init(pctx.get()) <= 0) {
        throw std::runtime_error("EVP_PKEY_derive_init failed");
    }
    if (EVP_PKEY_CTX_set_hkdf_md(pctx.get(), EVP_sha256()) <= 0) {
        throw std::runtime_error("EVP_PKEY_CTX_set_hkdf_md failed");
    }
    if (!salt.empty()) {
        if (EVP_PKEY_CTX_set1_hkdf_salt(
                pctx.get(), salt.data(), static_cast<int>(salt.size())) <= 0) {
            throw std::runtime_error("EVP_PKEY_CTX_set1_hkdf_salt failed");
        }
    }
    if (EVP_PKEY_CTX_set1_hkdf_key(pctx.get(), ikm.data(), static_cast<int>(ikm.size())) <= 0) {
        throw std::runtime_error("EVP_PKEY_CTX_set1_hkdf_key failed");
    }
    if (!info.empty()) {
        if (EVP_PKEY_CTX_add1_hkdf_info(
                pctx.get(), info.data(), static_cast<int>(info.size())) <= 0) {
            throw std::runtime_error("EVP_PKEY_CTX_add1_hkdf_info failed");
        }
    }

    std::vector<std::uint8_t> out(output_len);
    std::size_t out_len = output_len;
    if (EVP_PKEY_derive(pctx.get(), out.data(), &out_len) <= 0 || out_len != output_len) {
        secureZero(out.data(), out.size());
        throw std::runtime_error("EVP_PKEY_derive(HKDF) failed");
    }
    return out;
}

}  // namespace secnote::crypto
