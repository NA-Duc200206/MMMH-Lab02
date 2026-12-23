#pragma once

#include "server/auth/auth_types.h"
#include "server/db/database.h"

#include <optional>
#include <string>

namespace secnote::server {

// TODO: Part 1 - implement SQLite CRUD for the users table.
class UserRepository {
public:
    explicit UserRepository(Database& db);

    bool insertUser(const UserRecord& user);
    std::optional<UserRecord> findByUsername(const std::string& username) const;
    std::optional<UserRecord> findById(const std::string& user_id) const;
    bool usernameExists(const std::string& username) const;

private:
    Database& db_;
};

}  // namespace secnote::server
