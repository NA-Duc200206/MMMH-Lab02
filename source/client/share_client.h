#pragma once

#include "client/api_client.h"

#include <cstdint>
#include <optional>
#include <string>

namespace secnote::client {

struct CreateShareOptions {
    std::string note_id;
    std::int64_t ttl_seconds = 3600;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::optional<std::string> allowed_user_id;
    bool auto_delete_note = false;
};

// TODO: Part 4 - Phase 4: implement client-side Zero-Knowledge share URL workflow.
class ShareClient {
public:
    explicit ShareClient(const ApiClient& api);

    // Generates fresh share_key, encrypts copy, calls POST /api/v1/shares, appends #k=.
    std::optional<std::string> createShareLink(const std::string& token,
                                               const CreateShareOptions& options,
                                               std::string* error_out = nullptr) const;

    ApiResponse listShareLinks(const std::string& token,
                               const std::optional<std::string>& status_filter = std::nullopt,
                               const std::optional<std::string>& note_id_filter = std::nullopt) const;

    ApiResponse revokeShareLink(const std::string& token, const std::string& share_id) const;

    // Splits #k= locally, fetches ciphertext with stripped URL, decrypts to output_path.
    bool openShareUrl(const std::string& full_url,
                      const std::string& output_path,
                      const std::optional<std::string>& token = std::nullopt,
                      std::string* error_out = nullptr) const;

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
