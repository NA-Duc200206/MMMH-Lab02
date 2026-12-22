#include "password_hasher.h"
#include <sodium.h>
#include <stdexcept>

PasswordHasher::PasswordHasher(const std::string &pepper, Cost cost)
{
    if (sodium_init() < 0)
        throw std::runtime_error("Không khởi tạo được libsodium");
    if (pepper.size() < 16)
        throw std::invalid_argument("Pepper phải dài ít nhất 16 byte");

    pepperKey_.resize(crypto_auth_hmacsha256_KEYBYTES);
    crypto_generichash(reinterpret_cast<unsigned char *>(&pepperKey_[0]), pepperKey_.size(),
                       reinterpret_cast<const unsigned char *>(pepper.data()), pepper.size(), nullptr, 0);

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

PasswordHasher::~PasswordHasher()
{
    if (!pepperKey_.empty())
        sodium_memzero(&pepperKey_[0], pepperKey_.size());
}

std::string PasswordHasher::prehash(const std::string &password) const
{
    unsigned char mac[crypto_auth_hmacsha256_BYTES];
    crypto_auth_hmacsha256(mac, reinterpret_cast<const unsigned char *>(password.data()), password.size(),
                           reinterpret_cast<const unsigned char *>(pepperKey_.data()));
    char hex[crypto_auth_hmacsha256_BYTES * 2 + 1];
    sodium_bin2hex(hex, sizeof hex, mac, sizeof mac);
    sodium_memzero(mac, sizeof mac);
    std::string out(hex);
    sodium_memzero(hex, sizeof hex);
    return out;
}

std::string PasswordHasher::hash(const std::string &password) const
{
    std::string pre = prehash(password);
    char out[crypto_pwhash_STRBYTES];
    int rc = crypto_pwhash_str_alg(out, pre.c_str(), pre.size(), opsLimit_, memLimit_, crypto_pwhash_ALG_ARGON2ID13);
    sodium_memzero(&pre[0], pre.size());
    if (rc != 0)
        throw std::runtime_error("Băm mật khẩu thất bại (có thể hết bộ nhớ)");
    return std::string(out);
}

bool PasswordHasher::verify(const std::string &encoded, const std::string &password) const
{
    if (encoded.empty() || encoded.size() >= crypto_pwhash_STRBYTES)
        return false;
    std::string pre = prehash(password);
    int rc = crypto_pwhash_str_verify(encoded.c_str(), pre.c_str(), pre.size());
    sodium_memzero(&pre[0], pre.size());
    return rc == 0;
}

bool PasswordHasher::needsRehash(const std::string &encoded) const
{
    // trả về 1 nếu cần băm lại, -1 nếu chuỗi không hợp lệ: cả hai đều coi là cần băm lại
    return crypto_pwhash_str_needs_rehash(encoded.c_str(), opsLimit_, memLimit_) != 0;
}
