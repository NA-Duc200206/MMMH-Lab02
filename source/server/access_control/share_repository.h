#pragma once

#include "server/access_control/share_policy.h"
#include "server/db/database.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

enum class ConsumeOutcome {
    Consumed,
    NotFound,
    NotActiveOrExpired,
    Error,
};

// TODO: Part 4 - Phase 3: implement SQLite CRUD & atomicTryConsume().
class ShareRepository {
public:
    explicit ShareRepository(Database& db);

    bool insert(const ShareLinkRecord& record);
    std::optional<ShareLinkRecord> findById(const std::string& share_id) const;
    std::vector<ShareListItem> listByOwner(const std::string& owner_id,
                                           std::optional<ShareStatus> status_filter = std::nullopt,
                                           std::optional<std::string> note_id_filter = std::nullopt) const;

    // Atomic conditional UPDATE to guard max_views and expires_at against TOCTOU races.
    ConsumeOutcome atomicTryConsume(const std::string& share_id,
                                    std::int64_t now_unix,
                                    ShareLinkRecord& consumed_out);

    bool markRevoked(const std::string& share_id, const std::string& owner_id, std::int64_t now_unix);
    bool markPurged(const std::string& share_id);
    std::vector<ShareLinkRecord> findCandidatesForPurge(std::int64_t now_unix) const;

private:
    Database& db_;
};

}  // namespace secnote::server
