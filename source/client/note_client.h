#pragma once

#include "client/api_client.h"

#include <string>

namespace secnote::client {

// TODO: Part 2 - implement client-side encrypted note upload/list/download/delete.
class NoteClient {
public:
    explicit NoteClient(const ApiClient& api);

    // Đọc file cục bộ, mã hóa AES-256-GCM bằng note_key riêng, bọc khóa và tải lên server.
    bool uploadNote(const std::string& token, const std::string& file_path);

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
