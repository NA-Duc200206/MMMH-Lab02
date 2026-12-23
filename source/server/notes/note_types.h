#pragma once

#include <cstdint>
#include <string>

namespace secnote::server {

struct NoteSummary {
    std::string note_id;
    std::string owner_id;
    std::int64_t size_bytes = 0;
    std::int64_t created_at = 0;
};

class INoteOwnershipChecker {
public:
    virtual ~INoteOwnershipChecker() = default;
    virtual bool noteExists(const std::string& note_id) const = 0;
    virtual bool isOwner(const std::string& user_id, const std::string& note_id) const = 0;
    virtual bool deleteNoteById(const std::string& note_id) = 0;
};

}  // namespace secnote::server
