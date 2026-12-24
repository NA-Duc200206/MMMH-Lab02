// ============================================================================
// File: crypto_utils.cpp — Hạ tầng mật mã chung (Phần 2, Phần 3, Phần 4)
// Vai trò: Cung cấp các phép toán mật mã cốt lõi phía client/server theo mô hình
//          Zero-Knowledge: CSPRNG, xóa an toàn bộ nhớ, Argon2id13, AES-256-GCM,
//          trao đổi khóa ECDH X25519, HKDF-SHA256 và mã hóa Base64/Base64URL.
// Thư viện sử dụng: OpenSSL (RAND_bytes, OPENSSL_cleanse, EVP AES-GCM, HKDF)
//                   kết hợp libsodium (Argon2id13, X25519, Base64 nghiêm ngặt).
// ============================================================================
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

// ----------------------------------------------------------------------------
// decodeBase64Impl
// - Cơ chế: Giải mã Base64 nghiêm ngặt qua libsodium `sodium_base642bin`.
// - Đầu vào: Chuỗi `encoded` và biến thể `variant` (ORIGINAL hoặc URLSAFE_NO_PADDING).
// - Đầu ra / Lỗi: Mảng byte giải mã; trả std::nullopt nếu sai định dạng.
// - Bảo mật / Lưu ý: Bắt buộc `b64_end == encoded.data() + encoded.size()` để từ chối
//                    mọi ký tự rác hoặc khoảng trắng thừa ở cuối chuỗi.
// ----------------------------------------------------------------------------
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

// ----------------------------------------------------------------------------
// randomBytes
// - Thuật toán / Cơ chế: CSPRNG `RAND_bytes` của OpenSSL.
// - Đầu vào: `length` số byte cần sinh (không vượt quá INT_MAX).
// - Đầu ra / Lỗi: Vector `length` byte ngẫu nhiên mật mã học; ném exception nếu lỗi.
// - Bảo mật / Lưu ý: Dùng để sinh `note_key`, IV AES-GCM, salt, share_id, seed X25519.
// ----------------------------------------------------------------------------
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

// ----------------------------------------------------------------------------
// secureZero
// - Cơ chế: Gọi `OPENSSL_cleanse` ghi đè vùng nhớ nhạy cảm.
// - Đầu vào: Con trỏ `ptr` và độ dài `length` byte.
// - Bảo mật / Lưu ý: Ngăn trình biên dịch tối ưu bỏ lệnh xóa (dead-store elimination)
//                    với các buffer chứa Master Key, note_key, private key hoặc plaintext.
// ----------------------------------------------------------------------------
void secureZero(void* ptr, std::size_t length) {
    if (ptr != nullptr && length > 0) {
        OPENSSL_cleanse(ptr, length);
    }
}

// ----------------------------------------------------------------------------
// deriveMasterKey
// - Thuật toán / Cơ chế: Argon2id13 (`crypto_pwhash`) của libsodium.
// - Đầu vào: Mật khẩu plaintext, `salt` cố định 16 byte/tài khoản, cờ `low_cost`.
// - Đầu ra / Lỗi: Master Key 32 byte (256-bit); ném ngoại lệ nếu salt sai hoặc hết RAM.
// - Bảo mật / Lưu ý: Argon2id là hàm memory-hard chống brute-force GPU/ASIC (bản chạy
//                    thật dùng INTERACTIVE = 64 MiB; `low_cost` chỉ dùng trong unit test).
//                    Khóa này chỉ tồn tại trên RAM client, KHÔNG BAO GIỜ gửi lên server.
// ----------------------------------------------------------------------------
std::vector<std::uint8_t> deriveMasterKey(const std::string& password,
                                          const std::vector<std::uint8_t>& salt,
                                          bool low_cost) {
    ensureSodiumInitialized();
    // Bước 1: Kiểm tra salt bắt buộc dài đúng 16 byte (crypto_pwhash_SALTBYTES).
    if (salt.size() != crypto_pwhash_SALTBYTES) {
        throw std::invalid_argument("Argon2id salt must be 16 bytes");
    }

    // Bước 2: Chọn tham số chi phí CPU/RAM (MIN cho kiểm thử nhanh, INTERACTIVE 64 MiB cho chạy thật).
    const unsigned long long opslimit =
        low_cost ? crypto_pwhash_OPSLIMIT_MIN : crypto_pwhash_OPSLIMIT_INTERACTIVE;
    const std::size_t memlimit =
        low_cost ? crypto_pwhash_MEMLIMIT_MIN : crypto_pwhash_MEMLIMIT_INTERACTIVE;

    // Bước 3: Gọi Argon2id13 dẫn xuất khóa 32 byte; nếu lỗi phải xóa sạch buffer trước khi ném ngoại lệ.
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

// ----------------------------------------------------------------------------
// aes256GcmEncrypt
// - Thuật toán / Cơ chế: Mã hóa xác thực (AEAD) AES-256-GCM qua OpenSSL EVP.
// - Đầu vào: `plaintext`, khóa `key` (32B = 256-bit), dữ liệu đi kèm `aad` (tùy chọn).
// - Đầu ra / Lỗi: `AesGcmPayload` gồm `ciphertext`, `iv` (12B), `auth_tag` (16B).
// - Bảo mật / Lưu ý: Bắt buộc sinh IV 96-bit ngẫu nhiên mới mỗi lần mã hóa để không
//                    tái sử dụng cặp (key, IV) — điều kiện sống còn của chế độ GCM.
// ----------------------------------------------------------------------------
AesGcmPayload aes256GcmEncrypt(const std::vector<std::uint8_t>& plaintext,
                               const std::vector<std::uint8_t>& key,
                               const std::vector<std::uint8_t>& aad) {
    // Bước 1: Kiểm tra kích thước khóa 32 byte (256-bit) và giới hạn INT_MAX của OpenSSL EVP.
    if (key.size() != kAes256KeyBytes) {
        throw std::invalid_argument("AES-256-GCM key must be 32 bytes");
    }
    if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("Input exceeds EVP INT_MAX limit");
    }

    // Bước 2: Sinh IV ngẫu nhiên 12 byte (96-bit) mới để đảm bảo không tái sử dụng cặp (key, IV).
    AesGcmPayload result;
    result.iv = randomBytes(kGcmIvBytes);
    result.auth_tag.resize(kGcmTagBytes);
    result.ciphertext.resize(plaintext.size());

    // Bước 3: Khởi tạo EVP_CIPHER_CTX theo 2 lần gọi EVP_EncryptInit_ex:
    //   - Lần 1: chọn thuật toán AES-256-GCM để cấu hình độ dài IV = 12 byte (chuẩn NIST).
    //   - Lần 2: nạp cặp (key, IV) sau khi đã chốt kích thước IV.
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

    // Bước 4: Nạp AAD nếu có — dữ liệu này chỉ được xác thực toàn vẹn chứ không bị mã hóa.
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

    // Bước 5: Mã hóa plaintext thành ciphertext và gọi EVP_EncryptFinal_ex để hoàn tất luồng GCM.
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

    // Bước 6: Trích 16 byte (128-bit) GCM authentication tag sau khi hoàn tất mã hóa.
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(kGcmTagBytes),
                            result.auth_tag.data()) != 1) {
        throw std::runtime_error("EVP_CTRL_GCM_GET_TAG failed");
    }
    return result;
}

// ----------------------------------------------------------------------------
// aes256GcmDecrypt
// - Thuật toán / Cơ chế: Giải mã và xác thực toàn vẹn AES-256-GCM qua OpenSSL EVP.
// - Đầu vào: `payload` (ciphertext, IV 12B, tag 16B), `key` (32B), `aad` (nếu có).
// - Đầu ra / Lỗi: Plaintext nếu tag hợp lệ; trả std::nullopt nếu sai khóa/IV/AAD/tag.
// - Bảo mật / Lưu ý: Mọi byte giải mã ở Bước 4 CHỈ LÀ TẠM THỜI (chưa đáng tin) cho
//                    đến khi `EVP_DecryptFinal_ex` xác nhận GCM tag khớp. Nếu tag sai,
//                    bắt buộc gọi `secureZero` ngay để không rò rỉ dữ liệu bị giả mạo.
// ----------------------------------------------------------------------------
std::optional<std::vector<std::uint8_t>> aes256GcmDecrypt(
    const AesGcmPayload& payload,
    const std::vector<std::uint8_t>& key,
    const std::vector<std::uint8_t>& aad) {
    // Bước 1: Kiểm tra kích thước bắt buộc của key (32B), IV (12B), auth_tag (16B) và giới hạn INT_MAX.
    if (key.size() != kAes256KeyBytes || payload.iv.size() != kGcmIvBytes ||
        payload.auth_tag.size() != kGcmTagBytes) {
        return std::nullopt;
    }
    if (payload.ciphertext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::nullopt;
    }

    // Bước 2: Khởi tạo ngữ cảnh giải mã EVP với AES-256-GCM, đặt IV 12 byte và nạp key/IV.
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

    // Bước 3: Nạp lại AAD tương ứng lúc mã hóa (nếu có).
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

    // Bước 4: Giải mã ciphertext vào buffer tạm plaintext (chưa được coi là đáng tin cho đến khi tag hợp lệ).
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

    // Bước 5: Nạp expected tag 16 byte qua EVP_CTRL_GCM_SET_TAG (OpenSSL yêu cầu non-const void*).
    std::vector<std::uint8_t> tag_copy = payload.auth_tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(kGcmTagBytes),
                            tag_copy.data()) != 1) {
        return std::nullopt;
    }

    // Bước 6: EVP_DecryptFinal_ex xác thực GCM tag; nếu thất bại phải secureZero toàn bộ plaintext ngay để tránh lộ dữ liệu giả mạo.
    unsigned char dummy = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), &dummy, &len) <= 0) {
        if (!plaintext.empty()) secureZero(plaintext.data(), plaintext.size());
        return std::nullopt;
    }
    total_len += len;
    plaintext.resize(static_cast<std::size_t>(total_len));
    return plaintext;
}

// ----------------------------------------------------------------------------
// packAesGcm / unpackAesGcm
// - Cơ chế: Tuần tự hóa / tách gói `AesGcmPayload` thành một mảng byte liền mạch
//           phục vụ lưu cột BLOB `encrypted_meta` (tên file đã mã hóa).
// - Bố cục byte: [0..11]: IV (12B) | [12..27]: AuthTag (16B) | [28..]: Ciphertext.
// ----------------------------------------------------------------------------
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

// Tách gói byte [0..11]: IV | [12..27]: AuthTag | [28..]: Ciphertext về lại struct AesGcmPayload.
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

// ----------------------------------------------------------------------------
// generateX25519KeyPair
// - Thuật toán / Cơ chế: Sinh cặp khóa ECDH X25519 (Curve25519, 32B/khóa).
// - Đầu ra: `X25519KeyPair` gồm `private_key` (32B) và `public_key` (32B).
// - Bảo mật / Lưu ý: Seed tạm sinh bằng CSPRNG và được xóa sạch ngay sau khi suy diễn.
// ----------------------------------------------------------------------------
X25519KeyPair generateX25519KeyPair() {
    auto seed = randomBytes(kX25519KeyBytes);
    auto kp = x25519KeyPairFromSeed(seed);
    secureZero(seed.data(), seed.size());
    return kp;
}

// ----------------------------------------------------------------------------
// x25519KeyPairFromSeed
// - Thuật toán / Cơ chế: Nhân vô hướng điểm cơ sở `pk = sk * G` trên Curve25519.
// - Đầu vào: `seed` đúng 32 byte (tất định khi dẫn xuất từ HKDF ở bước đăng nhập).
// - Bảo mật / Lưu ý: Đảm bảo cùng một Master Key luôn tái tạo lại đúng cặp khóa
//                    định danh X25519 trên mọi thiết bị/phiên đăng nhập.
// ----------------------------------------------------------------------------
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

// ----------------------------------------------------------------------------
// x25519SharedSecret
// - Thuật toán / Cơ chế: Tính bí mật chung ECDH `shared = sk_A * pk_B = sk_B * pk_A`.
// - Đầu vào: `my_private_key` (32B) và `peer_public_key` (32B).
// - Đầu ra / Lỗi: Bí mật chung 32 byte; trả std::nullopt nếu sai kích thước hoặc điểm lỗi.
// - Bảo mật / Lưu ý: libsodium tự động từ chối điểm bậc thấp (small-subgroup /
//                    all-zero output) để chặn tấn công khóa công khai giả mạo.
// ----------------------------------------------------------------------------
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

// ----------------------------------------------------------------------------
// hkdfSha256
// - Thuật toán / Cơ chế: HKDF-SHA256 chuẩn RFC 5869 (gồm Extract và Expand).
// - Đầu vào: `ikm` (khóa đầu vào), `salt` (tùy chọn, bước Extract),
//            `info` (nhãn ngữ cảnh tách miền khóa ở bước Expand), `output_len`.
// - Đầu ra / Lỗi: Khóa đồng đều dài `output_len` byte; xóa buffer nếu lỗi.
// - Bảo mật / Lưu ý: Thay đổi `info` đảm bảo khóa dẫn xuất cho các mục đích khác
//                    nhau (khóa định danh vs session_key E2EE) hoàn toàn độc lập.
// ----------------------------------------------------------------------------
std::vector<std::uint8_t> hkdfSha256(const std::vector<std::uint8_t>& ikm,
                                     const std::vector<std::uint8_t>& salt,
                                     const std::vector<std::uint8_t>& info,
                                     std::size_t output_len) {
    // Bước 1: Kiểm tra `ikm` không rỗng, `output_len > 0` và giới hạn kích thước đầu vào của OpenSSL.
    if (ikm.empty() || output_len == 0) {
        throw std::invalid_argument("hkdfSha256 requires non-empty ikm and positive output_len");
    }
    if (ikm.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        salt.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        info.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("hkdfSha256 input too large");
    }

    // Bước 2: Khởi tạo EVP_PKEY_HKDF và chọn hàm băm cơ sở SHA-256.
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
    // Bước 3: Nạp `salt` (tùy chọn, bước Extract), `ikm` (khóa đầu vào) và `info` (nhãn ngữ cảnh bước Expand).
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

    // Bước 4: Dẫn xuất đúng `output_len` byte khóa đầu ra; nếu lỗi phải xóa sạch buffer tạm.
    std::vector<std::uint8_t> out(output_len);
    std::size_t out_len = output_len;
    if (EVP_PKEY_derive(pctx.get(), out.data(), &out_len) <= 0 || out_len != output_len) {
        secureZero(out.data(), out.size());
        throw std::runtime_error("EVP_PKEY_derive(HKDF) failed");
    }
    return out;
}

}  // namespace secnote::crypto
