#pragma once

#include "server/server_db.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

// Không gian tên chứa logic phía server (lưu trữ ciphertext ghi chú và metadata SQLite).
namespace secnote::server {

// Dữ liệu đầu vào khi client tải lên ghi chú đã mã hóa (metadata mã hóa, bản mã và khóa đã bọc).
struct CreateNoteInput {
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::vector<std::uint8_t> wrapped_key;
    std::vector<std::uint8_t> key_wrap_iv;
    std::vector<std::uint8_t> key_wrap_tag;
};

// Thông tin tóm tắt của một ghi chú trả cho chủ sở hữu khi liệt kê (không gồm ciphertext trên đĩa).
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

// Toàn bộ dữ liệu ghi chú (gồm wrapped_key và ciphertext đọc từ đĩa) chỉ trả cho chủ sở hữu.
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
    // Khởi tạo kho ghi chú với kết nối DB `db` và tạo thư mục lưu file ciphertext `storage_dir`.
    NoteStore(ServerDb& db, std::filesystem::path storage_dir);

    // Sinh note_id ngẫu nhiên 12 ký tự Base64URL, ghi ciphertext ra `<note_id>.bin` và lưu metadata vào bảng `notes`.
    std::string createNote(const std::string& owner_username,
                           const CreateNoteInput& input,
                           std::int64_t now_unix = currentUnixSeconds());

    // Liệt kê metadata các ghi chú thuộc `owner_username`, kèm cờ `has_active_share` tính tại thời điểm `now_unix`.
    std::vector<StoredNoteMeta> listNotesByOwner(
        const std::string& owner_username,
        std::int64_t now_unix = currentUnixSeconds()) const;

    // Lấy đầy đủ metadata, wrapped_key và ciphertext trên đĩa nếu `note_id` thuộc `owner_username`.
    std::optional<StoredNoteFull> getNoteForOwner(const std::string& owner_username,
                                                  const std::string& note_id) const;

    // Lấy blob mã hóa (không gồm wrapped_key) theo `note_id` để phục vụ URL chia sẻ Zero-Knowledge.
    std::optional<SharedNoteBlob> getNoteBlobById(const std::string& note_id) const;

    // Kiểm tra ghi chú có `note_id` có tồn tại trong DB hay không.
    bool noteExists(const std::string& note_id) const;
    // Kiểm tra `owner_username` có phải chủ sở hữu của `note_id` hay không.
    bool isOwner(const std::string& owner_username, const std::string& note_id) const;

    // Xóa ghi chú của `owner_username` trong DB (cascade sang `share_links`) và xóa file `.bin` trên đĩa.
    bool deleteNote(const std::string& owner_username, const std::string& note_id);

    // Kiểm tra `note_id` chỉ chứa [A-Za-z0-9_-] và dài 1..64 ký tự để chặn path traversal.
    static bool isValidNoteId(const std::string& note_id);

private:
    // Trả thời điểm hiện tại theo Unix timestamp (giây).
    static std::int64_t currentUnixSeconds() {
        const auto now = std::chrono::system_clock::now();
        return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    }

    // Tạo đường dẫn tuyệt đối/tương đối tới file ciphertext `<storage_dir>/<note_id>.bin`.
    std::filesystem::path blobPathFor(const std::string& note_id) const;
    // Đọc cột BLOB thứ `col` của câu lệnh SQLite thành vector byte.
    static std::vector<std::uint8_t> readBlobColumn(sqlite3_stmt* stmt, int col);
    // Đọc toàn bộ nội dung nhị phân của file tại `path`; trả std::nullopt nếu lỗi mở hoặc đọc.
    static std::optional<std::vector<std::uint8_t>> readFileBytes(const std::filesystem::path& path);

    ServerDb& db_;
    std::filesystem::path storage_dir_;
};

}  // namespace secnote::server
