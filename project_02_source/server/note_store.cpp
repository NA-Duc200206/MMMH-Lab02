// ============================================================================
// File: note_store.cpp — Phần 2: Lưu trữ ghi chú mã hóa Zero-Knowledge
// Vai trò: Kết hợp SQLite (metadata, IV, tag, `wrapped_key`) và hệ thống tệp
//          (lưu ciphertext thô tại `storage/<note_id>.bin`) giúp tối ưu I/O cho
//          file lớn và tách biệt dữ liệu nhị phân khỏi cơ sở dữ liệu.
// ============================================================================
#include "server/note_store.h"

#include "common/crypto_utils.h"

#include <cctype>
#include <fstream>
#include <stdexcept>
#include <utility>

namespace secnote::server {
namespace {

// Guard RAII tự động gọi sqlite3_finalize cho sqlite3_stmt khi ra khỏi phạm vi.
struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt != nullptr) sqlite3_finalize(stmt);
    }
};

// Đọc cột TEXT thứ `col` của câu lệnh SQLite thành std::string.
std::string readTextColumn(sqlite3_stmt* stmt, int col) {
    const auto* ptr = sqlite3_column_text(stmt, col);
    const int len = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || len <= 0) return {};
    return std::string(reinterpret_cast<const char*>(ptr), static_cast<std::size_t>(len));
}

}  // namespace

NoteStore::NoteStore(ServerDb& db, std::filesystem::path storage_dir)
    : db_(db), storage_dir_(std::move(storage_dir)) {
    std::filesystem::create_directories(storage_dir_);
}

// ----------------------------------------------------------------------------
// isValidNoteId
// - Cơ chế: Whitelist ký tự URL-safe `[A-Za-z0-9_-]`, độ dài 1..64.
// - Bảo mật: Chặn hoàn toàn tấn công Path Traversal (`../`, `/`, `\`) khi ghép
//            `note_id` thành đường dẫn file `storage/<note_id>.bin`.
// ----------------------------------------------------------------------------
bool NoteStore::isValidNoteId(const std::string& note_id) {
    if (note_id.empty() || note_id.size() > 64) return false;
    for (unsigned char ch : note_id) {
        if (!std::isalnum(ch) && ch != '_' && ch != '-') return false;
    }
    return true;
}

std::filesystem::path NoteStore::blobPathFor(const std::string& note_id) const {
    return storage_dir_ / (note_id + ".bin");
}

std::vector<std::uint8_t> NoteStore::readBlobColumn(sqlite3_stmt* stmt, int col) {
    const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, col));
    const int len = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || len <= 0) return {};
    return std::vector<std::uint8_t>(ptr, ptr + len);
}

std::optional<std::vector<std::uint8_t>> NoteStore::readFileBytes(
    const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) return std::nullopt;
    const auto size = ifs.tellg();
    if (size < 0) return std::nullopt;
    std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
    ifs.seekg(0, std::ios::beg);
    if (!data.empty()) {
        ifs.read(reinterpret_cast<char*>(data.data()), size);
        if (!ifs) return std::nullopt;
    }
    return data;
}

// ----------------------------------------------------------------------------
// createNote
// - Cơ chế: Ghi file ciphertext ra đĩa TRƯỚC -> chèn bản ghi DB -> nếu DB lỗi
//           thì rollback xóa file mồ côi vừa tạo (tránh rác dữ liệu trên đĩa).
// - Lưu ý: Server không lưu plaintext hay Master Key; chỉ lưu ciphertext & wrapped_key.
// ----------------------------------------------------------------------------
std::string NoteStore::createNote(const std::string& owner_username,
                                  const CreateNoteInput& input,
                                  std::int64_t now_unix) {
    // Bước 1: Sinh note_id ngẫu nhiên 72-bit (12 ký tự Base64URL an toàn làm tên file).
    const std::string note_id = crypto::toBase64Url(crypto::randomBytes(9));  // 12 chars
    const std::filesystem::path blob_path = blobPathFor(note_id);
    const std::string path_str = blob_path.string();

    // Bước 2: Ghi file ciphertext vật lý ra đĩa; xóa ngay file nếu quá trình ghi lỗi.
    {
        std::ofstream ofs(blob_path, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            throw std::runtime_error("Failed to open ciphertext file for writing: " + path_str);
        }
        if (!input.ciphertext.empty()) {
            ofs.write(reinterpret_cast<const char*>(input.ciphertext.data()),
                      static_cast<std::streamsize>(input.ciphertext.size()));
        }
        ofs.flush();
        if (!ofs.good()) {
            ofs.close();
            std::error_code ec;
            std::filesystem::remove(blob_path, ec);
            throw std::runtime_error("Failed to write ciphertext file: " + path_str);
        }
    }

    // Bước 3: Chèn metadata và wrapped_key vào SQLite dưới mutex; nếu lỗi DB thì xóa file mồ côi vừa tạo.
    try {
        std::lock_guard<std::mutex> lock(db_.mutex());
        StmtGuard guard;
        const char* sql = R"SQL(
            INSERT INTO notes (
                note_id, owner_username, encrypted_meta, ciphertext_path,
                iv, auth_tag, wrapped_key, key_wrap_iv, key_wrap_tag,
                size_bytes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        )SQL";
        if (sqlite3_prepare_v2(db_.handle(), sql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error("Failed to prepare insert note: " +
                                     std::string(sqlite3_errmsg(db_.handle())));
        }

        // Dùng địa chỉ byte giả `kEmpty` khi vector rỗng để SQLite lưu BLOB rỗng thay vì NULL.
        const auto bindBlob = [&](int idx, const std::vector<std::uint8_t>& v) {
            static const std::uint8_t kEmpty = 0;
            sqlite3_bind_blob(guard.stmt,
                              idx,
                              v.empty() ? static_cast<const void*>(&kEmpty)
                                        : static_cast<const void*>(v.data()),
                              static_cast<int>(v.size()),
                              SQLITE_TRANSIENT);
        };

        sqlite3_bind_text(guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(guard.stmt, 2, owner_username.c_str(),
                          static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
        bindBlob(3, input.encrypted_meta);
        sqlite3_bind_text(guard.stmt, 4, path_str.c_str(), static_cast<int>(path_str.size()),
                          SQLITE_TRANSIENT);
        bindBlob(5, input.iv);
        bindBlob(6, input.auth_tag);
        bindBlob(7, input.wrapped_key);
        bindBlob(8, input.key_wrap_iv);
        bindBlob(9, input.key_wrap_tag);
        sqlite3_bind_int64(guard.stmt, 10, static_cast<std::int64_t>(input.ciphertext.size()));
        sqlite3_bind_int64(guard.stmt, 11, now_unix);
        sqlite3_bind_int64(guard.stmt, 12, now_unix);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            throw std::runtime_error("Failed to insert note: " +
                                     std::string(sqlite3_errmsg(db_.handle())));
        }
    } catch (...) {
        std::error_code ec;
        std::filesystem::remove(blob_path, ec);
        throw;
    }

    return note_id;
}

// ----------------------------------------------------------------------------
// listNotesByOwner
// - Cơ chế: Trả metadata các ghi chú của chủ sở hữu kèm cờ `has_active_share`
//           tính động bằng subquery `EXISTS` (so khớp cả status, expires_at và max_views).
// ----------------------------------------------------------------------------
std::vector<StoredNoteMeta> NoteStore::listNotesByOwner(const std::string& owner_username,
                                                        std::int64_t now_unix) const {
    std::lock_guard<std::mutex> lock(db_.mutex());
    std::vector<StoredNoteMeta> result;
    StmtGuard guard;
    const char* sql = R"SQL(
        SELECT n.note_id, n.owner_username, n.encrypted_meta,
               n.wrapped_key, n.key_wrap_iv, n.key_wrap_tag,
               n.size_bytes, n.created_at, n.updated_at,
               EXISTS (
                   SELECT 1 FROM share_links s
                   WHERE s.note_id = n.note_id
                     AND s.status = 'ACTIVE'
                     AND s.expires_at > ?
                     AND (s.max_views = 0 OR s.current_views < s.max_views)
               ) AS has_active_share
        FROM notes n
        WHERE n.owner_username = ?
        ORDER BY n.created_at DESC, n.note_id ASC;
    )SQL";
    if (sqlite3_prepare_v2(db_.handle(), sql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
        return result;
    }
    sqlite3_bind_int64(guard.stmt, 1, now_unix);
    sqlite3_bind_text(guard.stmt, 2, owner_username.c_str(),
                      static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);

    while (sqlite3_step(guard.stmt) == SQLITE_ROW) {
        StoredNoteMeta meta;
        meta.note_id = readTextColumn(guard.stmt, 0);
        meta.owner_username = readTextColumn(guard.stmt, 1);
        meta.encrypted_meta = readBlobColumn(guard.stmt, 2);
        meta.wrapped_key = readBlobColumn(guard.stmt, 3);
        meta.key_wrap_iv = readBlobColumn(guard.stmt, 4);
        meta.key_wrap_tag = readBlobColumn(guard.stmt, 5);
        meta.size_bytes = sqlite3_column_int64(guard.stmt, 6);
        meta.created_at = sqlite3_column_int64(guard.stmt, 7);
        meta.updated_at = sqlite3_column_int64(guard.stmt, 8);
        meta.has_active_share = (sqlite3_column_int(guard.stmt, 9) != 0);
        result.push_back(std::move(meta));
    }
    return result;
}

// ----------------------------------------------------------------------------
// getNoteForOwner
// - Đầu vào: `owner_username` (từ JWT) và `note_id`.
// - Bảo mật / Hiệu năng: Ràng buộc chủ sở hữu trong SQL WHERE; nhả `db_.mutex()`
//                        trước khi đọc file ciphertext từ đĩa để không chặn DB.
// ----------------------------------------------------------------------------
std::optional<StoredNoteFull> NoteStore::getNoteForOwner(const std::string& owner_username,
                                                         const std::string& note_id) const {
    if (!isValidNoteId(note_id)) return std::nullopt;

    // Bước 1: Truy vấn metadata và đường dẫn file trong phạm vi giữ db_.mutex().
    StoredNoteFull note;
    std::string ciphertext_path;
    {
        std::lock_guard<std::mutex> lock(db_.mutex());
        StmtGuard guard;
        const char* sql = R"SQL(
            SELECT note_id, owner_username, encrypted_meta, ciphertext_path,
                   iv, auth_tag, wrapped_key, key_wrap_iv, key_wrap_tag,
                   size_bytes, created_at, updated_at
            FROM notes
            WHERE note_id = ? AND owner_username = ?;
        )SQL";
        if (sqlite3_prepare_v2(db_.handle(), sql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
        sqlite3_bind_text(guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(guard.stmt, 2, owner_username.c_str(),
                          static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(guard.stmt) != SQLITE_ROW) {
            return std::nullopt;
        }
        note.note_id = readTextColumn(guard.stmt, 0);
        note.owner_username = readTextColumn(guard.stmt, 1);
        note.encrypted_meta = readBlobColumn(guard.stmt, 2);
        ciphertext_path = readTextColumn(guard.stmt, 3);
        note.iv = readBlobColumn(guard.stmt, 4);
        note.auth_tag = readBlobColumn(guard.stmt, 5);
        note.wrapped_key = readBlobColumn(guard.stmt, 6);
        note.key_wrap_iv = readBlobColumn(guard.stmt, 7);
        note.key_wrap_tag = readBlobColumn(guard.stmt, 8);
        note.size_bytes = sqlite3_column_int64(guard.stmt, 9);
        note.created_at = sqlite3_column_int64(guard.stmt, 10);
        note.updated_at = sqlite3_column_int64(guard.stmt, 11);
    }

    // Bước 2: Đọc file ciphertext NGOÀI db_.mutex() để không chặn các truy vấn DB khác khi file lớn.
    auto bytes = readFileBytes(ciphertext_path);
    if (!bytes.has_value()) {
        return std::nullopt;
    }
    note.ciphertext = std::move(*bytes);
    return note;
}

// ----------------------------------------------------------------------------
// getNoteBlobById (dùng cho Phần 3 & Phần 4)
// - Bảo mật: CỐ Ý không trả `wrapped_key`, `key_wrap_iv`, `key_wrap_tag` để người
//            nhận chia sẻ không thể thu thập metadata khóa riêng của chủ sở hữu.
// ----------------------------------------------------------------------------
std::optional<SharedNoteBlob> NoteStore::getNoteBlobById(const std::string& note_id) const {
    if (!isValidNoteId(note_id)) return std::nullopt;

    // Bước 1: Truy vấn blob metadata và ciphertext_path trong mutex (KHÔNG lấy wrapped_key cho luồng chia sẻ).
    SharedNoteBlob blob;
    std::string ciphertext_path;
    {
        std::lock_guard<std::mutex> lock(db_.mutex());
        StmtGuard guard;
        const char* sql = R"SQL(
            SELECT note_id, encrypted_meta, ciphertext_path, iv, auth_tag
            FROM notes
            WHERE note_id = ?;
        )SQL";
        if (sqlite3_prepare_v2(db_.handle(), sql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
        sqlite3_bind_text(guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                          SQLITE_TRANSIENT);
        if (sqlite3_step(guard.stmt) != SQLITE_ROW) {
            return std::nullopt;
        }
        blob.note_id = readTextColumn(guard.stmt, 0);
        blob.encrypted_meta = readBlobColumn(guard.stmt, 1);
        ciphertext_path = readTextColumn(guard.stmt, 2);
        blob.iv = readBlobColumn(guard.stmt, 3);
        blob.auth_tag = readBlobColumn(guard.stmt, 4);
    }

    // Bước 2: Đọc file ciphertext NGOÀI db_.mutex() để tối ưu khả năng phục vụ đồng thời.
    auto bytes = readFileBytes(ciphertext_path);
    if (!bytes.has_value()) {
        return std::nullopt;
    }
    blob.ciphertext = std::move(*bytes);
    return blob;
}

bool NoteStore::noteExists(const std::string& note_id) const {
    if (!isValidNoteId(note_id)) return false;
    std::lock_guard<std::mutex> lock(db_.mutex());
    StmtGuard guard;
    if (sqlite3_prepare_v2(db_.handle(), "SELECT 1 FROM notes WHERE note_id = ?;", -1,
                           &guard.stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                      SQLITE_TRANSIENT);
    return sqlite3_step(guard.stmt) == SQLITE_ROW;
}

bool NoteStore::isOwner(const std::string& owner_username, const std::string& note_id) const {
    if (!isValidNoteId(note_id)) return false;
    std::lock_guard<std::mutex> lock(db_.mutex());
    StmtGuard guard;
    if (sqlite3_prepare_v2(db_.handle(),
                           "SELECT 1 FROM notes WHERE note_id = ? AND owner_username = ?;",
                           -1,
                           &guard.stmt,
                           nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(guard.stmt, 2, owner_username.c_str(),
                      static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
    return sqlite3_step(guard.stmt) == SQLITE_ROW;
}

// ----------------------------------------------------------------------------
// deleteNote
// - Cơ chế: Kiểm tra chủ sở hữu -> xóa bản ghi DB (SQLite tự `ON DELETE CASCADE`
//           sang `share_links` và `e2ee_shares`) -> nhả mutex rồi mới xóa file trên đĩa.
// ----------------------------------------------------------------------------
bool NoteStore::deleteNote(const std::string& owner_username, const std::string& note_id) {
    if (!isValidNoteId(note_id)) return false;

    std::string ciphertext_path;
    bool deleted = false;
    {
        std::lock_guard<std::mutex> lock(db_.mutex());
        // Bước 1: Xác minh chủ sở hữu và lấy đường dẫn file ciphertext cần xóa.
        {
            StmtGuard sel;
            if (sqlite3_prepare_v2(
                    db_.handle(),
                    "SELECT ciphertext_path FROM notes WHERE note_id = ? AND owner_username = ?;",
                    -1,
                    &sel.stmt,
                    nullptr) != SQLITE_OK) {
                return false;
            }
            sqlite3_bind_text(sel.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                              SQLITE_TRANSIENT);
            sqlite3_bind_text(sel.stmt, 2, owner_username.c_str(),
                              static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(sel.stmt) != SQLITE_ROW) {
                return false;
            }
            ciphertext_path = readTextColumn(sel.stmt, 0);
        }

        // Bước 2: Xóa bản ghi trong bảng notes (SQLite tự ON DELETE CASCADE sang share_links và e2ee_shares).
        StmtGuard del;
        if (sqlite3_prepare_v2(db_.handle(),
                               "DELETE FROM notes WHERE note_id = ? AND owner_username = ?;",
                               -1,
                               &del.stmt,
                               nullptr) != SQLITE_OK) {
            return false;
        }
        sqlite3_bind_text(del.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(del.stmt, 2, owner_username.c_str(),
                          static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(del.stmt) == SQLITE_DONE && sqlite3_changes(db_.handle()) > 0) {
            deleted = true;
        }
    }

    // Bước 3: Nhả mutex rồi mới xóa file vật lý trên đĩa.
    if (deleted && !ciphertext_path.empty()) {
        std::error_code ec;
        std::filesystem::remove(ciphertext_path, ec);
    }
    return deleted;
}

}  // namespace secnote::server
