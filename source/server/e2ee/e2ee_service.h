#pragma once

#include "server/db/database.h"

namespace lab02::server {

// TODO: Part 3 - implement X25519 public key registration & E2EE share relay.
class E2eeService {
public:
    explicit E2eeService(Database& db);

private:
    Database& db_;
};

}  // namespace lab02::server
