#include "server/auth/password_hasher.h"

#include "common/crypto_aes_gcm.h"

#include <utility>

namespace secnote::server {

PasswordHasher::PasswordHasher(std::string pepper) : pepper_(std::move(pepper)) {}

PasswordHasher::~PasswordHasher() {
    if (!pepper_.empty()) {
        common::secureZero(pepper_.data(), pepper_.size());
        pepper_.clear();
    }
}

std::string PasswordHasher::hashPassword(std::string_view /*password*/) const {
    // TODO: Part 1 - combine password with pepper_ and hash using Argon2id (libsodium).
    return {};
}

bool PasswordHasher::verifyPassword(std::string_view /*password*/,
                                    std::string_view /*stored_hash*/) const {
    // TODO: Part 1 - combine password with pepper_ and verify against stored_hash.
    return false;
}

}  // namespace secnote::server
