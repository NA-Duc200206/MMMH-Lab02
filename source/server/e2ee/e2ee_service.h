#pragma once

#include "server/db/database.h"

namespace secnote::server {

// TODO: Part 3 - Bổ sung hàm lưu/lấy public key X25519 (bảng users) và CRUD bảng e2ee_shares.
class E2eeService {
public:
    explicit E2eeService(Database& db);

private:
    Database& db_;
};

}  // namespace secnote::server
