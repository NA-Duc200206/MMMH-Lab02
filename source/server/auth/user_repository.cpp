#include "server/auth/user_repository.h"

namespace secnote::server {

UserRepository::UserRepository(Database& db) : db_(db) {}

bool UserRepository::insertUser(const UserRecord& /*user*/) {
    // TODO: Part 1 - INSERT user row into users table.
    (void)db_;
    return false;
}

std::optional<UserRecord> UserRepository::findByUsername(const std::string& /*username*/) const {
    // TODO: Part 1 - SELECT user row by username.
    return std::nullopt;
}

std::optional<UserRecord> UserRepository::findById(const std::string& /*user_id*/) const {
    // TODO: Part 1 - SELECT user row by user_id.
    return std::nullopt;
}

bool UserRepository::usernameExists(const std::string& /*username*/) const {
    // TODO: Part 1 - check if username already exists in users table.
    return false;
}

}  // namespace secnote::server
