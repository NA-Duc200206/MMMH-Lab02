#pragma once

#include <string>
#include <string_view>

namespace secnote::server {

// TODO: Part 1 - implement Argon2id + random salt + server pepper hashing using libsodium.
class PasswordHasher {
public:
    explicit PasswordHasher(std::string pepper);
    ~PasswordHasher();

    PasswordHasher(const PasswordHasher&) = delete;
    PasswordHasher& operator=(const PasswordHasher&) = delete;

    // Returns encoded Argon2id hash string containing random salt and parameters.
    std::string hashPassword(std::string_view password) const;

    // Verifies plaintext password (combined with pepper) against stored Argon2id hash.
    bool verifyPassword(std::string_view password, std::string_view stored_hash) const;

private:
    std::string pepper_;
};

}  // namespace secnote::server
