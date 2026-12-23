#pragma once

#include "client/api_client.h"

#include <string>

namespace secnote::client {

// TODO: Part 2 - implement client-side encrypted note upload/list/download/delete.
class NoteClient {
public:
    explicit NoteClient(const ApiClient& api);

    bool uploadNote(const std::string& token, const std::string& file_path);

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
