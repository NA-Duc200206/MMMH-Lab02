// ============================================================================
// File: password_hasher.cpp — Phần 1: Xác thực người dùng (Bảo vệ mật khẩu)
// Vai trò: Băm và xác minh mật khẩu theo mô hình phòng thủ 2 lớp:
//          `password` --(HMAC-SHA256, pepper)--> `prehash` --(Argon2id13, salt 16B)--> hash lưu DB.
// Bảo mật cốt lõi: Pepper tách biệt khỏi DB (kẻ lấy được SQLite cũng không brute-force
//                  được mật khẩu); Argon2id chống GPU/ASIC; luôn xóa sạch bộ nhớ tạm.
// ============================================================================
#include "password_hasher.h"
#include <sodium.h>
#include <stdexcept>

// ----------------------------------------------------------------------------
// PasswordHasher (constructor)
// - Thuật toán: BLAKE2b (`crypto_generichash`) dẫn xuất khóa HMAC 32 byte từ `pepper`.
// - Đầu vào: `pepper` (>= 16 byte), mức chi phí `cost` (Interactive/Moderate/Low).
// - Bảo mật: Chuyển pepper độ dài bất kỳ thành khóa đồng đều 256-bit và lưu riêng trong RAM.
// ----------------------------------------------------------------------------
PasswordHasher::PasswordHasher(const std::string &pepper, Cost cost)
{
    if (sodium_init() < 0)
        throw std::runtime_error("Không khởi tạo được libsodium");
    // Bước 1: Bắt buộc pepper dài tối thiểu 16 byte để đảm bảo đủ entropy bí mật phía server.
    if (pepper.size() < 16)
        throw std::invalid_argument("Pepper phải dài ít nhất 16 byte");

    // Bước 2: Băm pepper bằng BLAKE2b thành khóa 32 byte cố định cho HMAC-SHA256.
    pepperKey_.resize(crypto_auth_hmacsha256_KEYBYTES);
    crypto_generichash(reinterpret_cast<unsigned char *>(&pepperKey_[0]), pepperKey_.size(),
                       reinterpret_cast<const unsigned char *>(pepper.data()), pepper.size(), nullptr, 0);

    // Bước 3: Chọn bộ tham số chi phí Argon2id (Interactive / Moderate / Low cho kiểm thử).
    switch (cost)
    {
    case Cost::Interactive:
        opsLimit_ = crypto_pwhash_OPSLIMIT_INTERACTIVE;
        memLimit_ = crypto_pwhash_MEMLIMIT_INTERACTIVE;
        break;
    case Cost::Moderate:
        opsLimit_ = crypto_pwhash_OPSLIMIT_MODERATE;
        memLimit_ = crypto_pwhash_MEMLIMIT_MODERATE;
        break;
    case Cost::Low:
        opsLimit_ = crypto_pwhash_OPSLIMIT_MIN;
        memLimit_ = crypto_pwhash_MEMLIMIT_MIN;
        break;
    }
}

// Xóa sạch khóa pepper khỏi RAM khi hủy đối tượng.
PasswordHasher::~PasswordHasher()
{
    if (!pepperKey_.empty())
        sodium_memzero(&pepperKey_[0], pepperKey_.size());
}

// ----------------------------------------------------------------------------
// prehash
// - Cơ chế: Tính `HMAC-SHA256(pepperKey_, password)` và xuất chuỗi 64 ký tự hex.
// - Bảo mật: Vừa ràng buộc mật khẩu vào bí mật `pepper` ngoài DB, vừa chuẩn hóa
//            mật khẩu độ dài bất kỳ trước khi nạp vào Argon2id; xóa `mac`/`hex` ngay.
// ----------------------------------------------------------------------------
std::string PasswordHasher::prehash(const std::string &password) const
{
    // Bước 1: Tính HMAC-SHA256(pepperKey_, password).
    unsigned char mac[crypto_auth_hmacsha256_BYTES];
    crypto_auth_hmacsha256(mac, reinterpret_cast<const unsigned char *>(password.data()), password.size(),
                           reinterpret_cast<const unsigned char *>(pepperKey_.data()));
    // Bước 2: Chuyển MAC nhị phân sang hex và xóa ngay buffer `mac` / `hex` khỏi stack.
    char hex[crypto_auth_hmacsha256_BYTES * 2 + 1];
    sodium_bin2hex(hex, sizeof hex, mac, sizeof mac);
    sodium_memzero(mac, sizeof mac);
    std::string out(hex);
    sodium_memzero(hex, sizeof hex);
    return out;
}

// ----------------------------------------------------------------------------
// hash
// - Thuật toán: Argon2id13 (`crypto_pwhash_str_alg`) trên kết quả `prehash(password)`.
// - Đầu ra: Chuỗi tự chứa gồm phiên bản, tham số `ops`/`mem`, salt 16B ngẫu nhiên và digest.
// - Bảo mật: Hai mật khẩu giống nhau luôn cho hai chuỗi hash khác nhau nhờ salt ngẫu nhiên.
// ----------------------------------------------------------------------------
std::string PasswordHasher::hash(const std::string &password) const
{
    // Bước 1: Tiền băm với pepper trước khi đưa vào Argon2id.
    std::string pre = prehash(password);
    // Bước 2: Gọi Argon2id13 (libsodium tự sinh salt ngẫu nhiên 16B và nhúng cùng tham số vào chuỗi output).
    char out[crypto_pwhash_STRBYTES];
    int rc = crypto_pwhash_str_alg(out, pre.c_str(), pre.size(), opsLimit_, memLimit_, crypto_pwhash_ALG_ARGON2ID13);
    // Bước 3: Xóa sạch chuỗi prehash tạm khỏi RAM ngay sau khi băm xong.
    sodium_memzero(&pre[0], pre.size());
    if (rc != 0)
        throw std::runtime_error("Băm mật khẩu thất bại (có thể hết bộ nhớ)");
    return std::string(out);
}

// ----------------------------------------------------------------------------
// verify
// - Cơ chế: Tiền băm mật khẩu đầu vào rồi so khớp constant-time với chuỗi Argon2id lưu DB.
// - Đầu ra: true nếu mật khẩu đúng; false nếu sai hoặc chuỗi hash bị hỏng.
// ----------------------------------------------------------------------------
bool PasswordHasher::verify(const std::string &encoded, const std::string &password) const
{
    // Bước 1: Kiểm tra độ dài hợp lệ của chuỗi hash trước khi xử lý.
    if (encoded.empty() || encoded.size() >= crypto_pwhash_STRBYTES)
        return false;
    // Bước 2: Tiền băm mật khẩu đầu vào rồi xác minh constant-time bằng crypto_pwhash_str_verify.
    std::string pre = prehash(password);
    int rc = crypto_pwhash_str_verify(encoded.c_str(), pre.c_str(), pre.size());
    // Bước 3: Xóa sạch prehash khỏi RAM ngay sau khi đối chiếu.
    sodium_memzero(&pre[0], pre.size());
    return rc == 0;
}

// Kiểm tra xem chuỗi hash lưu trong DB có yếu hơn cấu hình `opsLimit_`/`memLimit_` hiện tại không.
bool PasswordHasher::needsRehash(const std::string &encoded) const
{
    // trả về 1 nếu cần băm lại, -1 nếu chuỗi không hợp lệ: cả hai đều coi là cần băm lại
    return crypto_pwhash_str_needs_rehash(encoded.c_str(), opsLimit_, memLimit_) != 0;
}
