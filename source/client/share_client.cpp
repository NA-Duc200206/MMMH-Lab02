#include "client/share_client.h"

namespace secnote::client {

ShareClient::ShareClient(const ApiClient& api) : api_(api) {}

std::optional<std::string> ShareClient::createShareLink(const std::string& /*token*/,
                                                        const CreateShareOptions& /*options*/,
                                                        std::string* error_out) const {
    // TODO: Part 4 - generate share_key, encrypt copy, POST /api/v1/shares, append #k=.
    (void)api_;
    if (error_out != nullptr) {
        *error_out = "TODO: Part 4 - createShareLink not implemented yet";
    }
    return std::nullopt;
}

ApiResponse ShareClient::listShareLinks(const std::string& /*token*/,
                                        const std::optional<std::string>& /*status_filter*/,
                                        const std::optional<std::string>& /*note_id_filter*/) const {
    // TODO: Part 4 - call GET /api/v1/shares with optional filters.
    ApiResponse resp;
    resp.error_message = "TODO: Part 4 - listShareLinks not implemented yet";
    return resp;
}

ApiResponse ShareClient::revokeShareLink(const std::string& /*token*/,
                                         const std::string& /*share_id*/) const {
    // TODO: Part 4 - call DELETE /api/v1/shares/:share_id.
    ApiResponse resp;
    resp.error_message = "TODO: Part 4 - revokeShareLink not implemented yet";
    return resp;
}

bool ShareClient::openShareUrl(const std::string& /*full_url*/,
                               const std::string& /*output_path*/,
                               const std::optional<std::string>& /*token*/,
                               std::string* error_out) const {
    // TODO: Part 4 - split #k= locally, GET stripped URL, verify GCM tag & decrypt.
    if (error_out != nullptr) {
        *error_out = "TODO: Part 4 - openShareUrl not implemented yet";
    }
    return false;
}

}  // namespace secnote::client
