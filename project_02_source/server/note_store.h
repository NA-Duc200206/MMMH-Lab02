#pragma once

#include "server/server_db.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

struct CreateNoteInput {
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::vector<std::uint8_t> wrapped_key;
    std::vector<std::uint8_t> key_wrap_iv;
    std::vector<std::uint8_t> key_wrap_tag;
};

struct StoredNoteMeta {
    std::string note_id;
    std::string owner_username;
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> wrapped_key;
    std::vector<std::uint8_t> key_wrap_iv;
    std::vector<std::uint8_t> key_wrap_tag;
    std::int64_t size_bytes = 0;
    std::int64_t created_at = 0;
    std::int64_t updated_at = 0;
    bool has_active_share = false;
};

struct StoredNoteFull {
    std::string note_id;
    std::string owner_username;
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::vector<std::uint8_t> wrapped_key;
    std::vector<std::uint8_t> key_wrap_iv;
    std::vector<std::uint8_t> key_wrap_tag;
    std::int64_t size_bytes = 0;
    std::int64_t created_at = 0;
    std::int64_t updated_at = 0;
};

// Blob trả cho link chia sẻ Zero-Knowledge: tuyệt đối KHÔNG có wrapped_key.
struct SharedNoteBlob {
    std::string note_id;
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
};

// Lưu trữ ciphertext ghi chú trên đĩa và metadata trong bảng SQLite `notes`.
class NoteStore {
public:
    NoteStore(ServerDb& db, std::filesystem::path storage_dir);

    std::string createNote(const std::string& owner_username,
                           const CreateNoteInput& input,
                           std::int64_t now_unix = currentUnixSeconds());

    std::vector<StoredNoteMeta> listNotesByOwner(
        const std::string& owner_username,
        std::int64_t now_unix = currentUnixSeconds()) const;

    std::optional<StoredNoteFull> getNoteForOwner(const std::string& owner_username,
                                                  const std::string& note_id) const;

    std::optional<SharedNoteBlob> getNoteBlobById(const std::string& note_id) const;

    bool noteExists(const std::string& note_id) const;
    bool isOwner(const std::string& owner_username, const std::string& note_id) const;

    bool deleteNote(const std::string& owner_username, const std::string& note_id);

    static bool isValidNoteId(const std::string& note_id);

private:
    static std::int64_t currentUnixSeconds() {
        const auto now = std::chrono::system_clock::now();
        return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    }

    std::filesystem::path blobPathFor(const std::string& note_id) const;
    static std::vector<std::uint8_t> readBlobColumn(sqlite3_stmt* stmt, int col);
    static std::optional<std::vector<std::uint8_t>> readFileBytes(const std::filesystem::path& path);

    ServerDb& db_;
    std::filesystem::path storage_dir_;
};

}  // namespace secnote::server
