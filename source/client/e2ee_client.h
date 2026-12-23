#pragma once

#include "client/api_client.h"

#include <string>

namespace secnote::client {

// TODO: Part 3 - implement X25519 Diffie-Hellman E2EE sharing workflow.
class E2eeClient {
public:
    explicit E2eeClient(const ApiClient& api);

    bool shareNoteE2ee(const std::string& token,
                       const std::string& note_id,
                       const std::string& recipient_username);

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
