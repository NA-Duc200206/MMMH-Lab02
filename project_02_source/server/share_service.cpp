// ============================================================================
// File: share_service.cpp — Phần 4: Kiểm soát thời gian truy cập (Zero-Knowledge)
// Vai trò: Quản lý vòng đời URL chia sẻ tạm thời gồm tạo link (ID 128-bit),
//          kiểm tra hạn TTL ở server, giới hạn lượt xem `max_views` nguyên tử,
//          cờ yêu cầu đăng nhập `require_auth`, thu hồi chủ động và dọn dẹp lười.
// Bảo mật cốt lõi: Khóa giải mã nằm ở URL fragment `#k=` (chỉ client biết);
//                  thời điểm hết hạn `expires_at` lưu ở server làm nguồn chân lý.
// ============================================================================
#include "server/share_service.h"

#include "common/crypto_utils.h"

#include <algorithm>
#include <cctype>
#include <limits>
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

// Chuyển chuỗi trạng thái lưu trong DB sang enum ShareStatus.
ShareStatus parseStatus(const std::string& s) {
    if (s == "EXPIRED") return ShareStatus::Expired;
    if (s == "EXHAUSTED") return ShareStatus::Exhausted;
    if (s == "REVOKED") return ShareStatus::Revoked;
    return ShareStatus::Active;
}

// Kiểm tra share_id/note_id chỉ gồm ký tự URL-safe [A-Za-z0-9_-] và dài 1..64.
bool isValidShareIdChars(std::string_view id) {
    if (id.empty() || id.size() > 64) return false;
    for (unsigned char ch : id) {
        if (!std::isalnum(ch) && ch != '_' && ch != '-') return false;
    }
    return true;
}

// Parse chuỗi số nguyên dương dạng int64 (chặn ký tự lạ và tràn số).
std::optional<std::int64_t> parsePositiveInt64(std::string_view text) {
    if (text.empty()) return std::nullopt;
    std::int64_t val = 0;
    for (unsigned char ch : text) {
        if (!std::isdigit(ch)) return std::nullopt;
        const int digit = ch - '0';
        if (val > (std::numeric_limits<std::int64_t>::max() - digit) / 10) {
            return std::nullopt;
        }
        val = val * 10 + digit;
    }
    return val > 0 ? std::optional<std::int64_t>(val) : std::nullopt;
}

// Parse và kiểm tra cổng mạng TCP hợp lệ trong khoảng 1..65535.
std::optional<std::uint16_t> parsePort(std::string_view text) {
    const auto val = parsePositiveInt64(text);
    if (!val.has_value() || *val > 65535) return std::nullopt;
    return static_cast<std::uint16_t>(*val);
}

// Tìm và parse tham số truy vấn `exp=<unix_seconds>` từ chuỗi query của URL.
std::optional<std::int64_t> extractExpQuery(std::string_view query) {
    std::size_t pos = 0;
    while (pos < query.size()) {
        const std::size_t amp = query.find('&', pos);
        const std::string_view pair =
            (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        const std::size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == "exp") {
            return parsePositiveInt64(pair.substr(eq + 1));
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return std::nullopt;
}

// Cập nhật trạng thái một dòng `share_links` (tùy chọn ghi thêm `revoked_at` khi thu hồi).
void markShareStatus(sqlite3* db,
                     const std::string& share_id,
                     const char* status,
                     std::optional<std::int64_t> revoked_at = std::nullopt) {
    StmtGuard guard;
    const char* sql = revoked_at.has_value()
                          ? "UPDATE share_links SET status = ?, revoked_at = ? WHERE share_id = ?;"
                          : "UPDATE share_links SET status = ? WHERE share_id = ? AND status = 'ACTIVE';";
    if (sqlite3_prepare_v2(db, sql, -1, &guard.stmt, nullptr) != SQLITE_OK) return;
    sqlite3_bind_text(guard.stmt, 1, status, -1, SQLITE_STATIC);
    if (revoked_at.has_value()) {
        sqlite3_bind_int64(guard.stmt, 2, *revoked_at);
        sqlite3_bind_text(guard.stmt, 3, share_id.c_str(), static_cast<int>(share_id.size()),
                          SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_text(guard.stmt, 2, share_id.c_str(), static_cast<int>(share_id.size()),
                          SQLITE_TRANSIENT);
    }
    sqlite3_step(guard.stmt);
}

}  // namespace

// Ghép URL chia sẻ gốc phía server (KHÔNG chứa khóa `#k=`).
std::string buildShareUrlBase(std::string_view base_url,
                              std::string_view share_id,
                              std::int64_t expires_at) {
    while (!base_url.empty() && base_url.back() == '/') {
        base_url.remove_suffix(1);
    }
    std::string out(base_url);
    out += "/api/v1/shares/";
    out += share_id;
    out += "?exp=";
    out += std::to_string(expires_at);
    return out;
}

// Ghép fragment khóa `#k=<key_b64url>` vào URL (chỉ được gọi phía client).
std::string appendKeyFragment(std::string_view share_url_base, std::string_view key_b64url) {
    std::string out = stripFragment(share_url_base);
    out += "#k=";
    out += key_b64url;
    return out;
}

// Cắt bỏ toàn bộ phần `#fragment` khỏi URL trước khi gửi HTTP request lên server.
std::string stripFragment(std::string_view full_url) {
    const std::size_t hash_pos = full_url.find('#');
    if (hash_pos == std::string_view::npos) return std::string(full_url);
    return std::string(full_url.substr(0, hash_pos));
}

// ----------------------------------------------------------------------------
// parseShareUrl
// - Cơ chế: Phân tích và kiểm tra chặt 4 thành phần URL chia sẻ:
//           (1) fragment `#k=<Base64URL>` (tùy chọn), (2) scheme `http`/`https`,
//           (3) host[:port] hợp lệ, (4) path `/api/v1/shares/<id>` và `?exp=<dương>`.
// - Bảo mật: Từ chối khoảng trắng, ký tự điều khiển và `share_id` sai whitelist.
// ----------------------------------------------------------------------------
std::optional<ShareUrlParts> parseShareUrl(std::string_view full_url) {
    if (full_url.empty()) return std::nullopt;
    for (unsigned char ch : full_url) {
        if (std::isspace(ch)) return std::nullopt;
    }

    ShareUrlParts parts;

    // 1. Optional #k=<key_b64url> fragment
    const std::size_t hash_pos = full_url.find('#');
    std::string_view without_frag = full_url;
    if (hash_pos != std::string_view::npos) {
        const std::string_view frag = full_url.substr(hash_pos + 1);
        without_frag = full_url.substr(0, hash_pos);
        if (frag.rfind("k=", 0) != 0) return std::nullopt;
        const std::string_view key_tok = frag.substr(2);
        if (key_tok.empty() || !crypto::fromBase64Url(key_tok).has_value()) {
            return std::nullopt;
        }
        parts.key_b64url = std::string(key_tok);
    }

    // 2. Scheme (http / https)
    const std::size_t scheme_end = without_frag.find("://");
    if (scheme_end == std::string_view::npos) return std::nullopt;
    const std::string_view scheme = without_frag.substr(0, scheme_end);
    if (scheme != "http" && scheme != "https") return std::nullopt;
    parts.scheme = std::string(scheme);

    const std::string_view rest = without_frag.substr(scheme_end + 3);
    const std::size_t path_start = rest.find('/');
    if (path_start == std::string_view::npos || path_start == 0) return std::nullopt;

    // 3. Authority (host[:port])
    const std::string_view authority = rest.substr(0, path_start);
    const std::size_t colon_pos = authority.rfind(':');
    if (colon_pos != std::string_view::npos) {
        const std::string_view host = authority.substr(0, colon_pos);
        const std::string_view port_str = authority.substr(colon_pos + 1);
        if (host.empty()) return std::nullopt;
        const auto port = parsePort(port_str);
        if (!port.has_value()) return std::nullopt;
        parts.host = std::string(host);
        parts.port = *port;
    } else {
        parts.host = std::string(authority);
        parts.port = 0;
    }

    // 4. Path (/api/v1/shares/<share_id>) and query (?exp=<positive>)
    const std::string_view path_and_query = rest.substr(path_start);
    const std::size_t q_pos = path_and_query.find('?');
    if (q_pos == std::string_view::npos) return std::nullopt;

    const std::string_view path = path_and_query.substr(0, q_pos);
    const std::string_view query = path_and_query.substr(q_pos + 1);

    constexpr std::string_view kPrefix = "/api/v1/shares/";
    if (path.rfind(kPrefix, 0) != 0) return std::nullopt;
    const std::string_view share_id = path.substr(kPrefix.size());
    if (!isValidShareIdChars(share_id)) return std::nullopt;
    parts.share_id = std::string(share_id);

    const auto exp = extractExpQuery(query);
    if (!exp.has_value()) return std::nullopt;
    parts.expires_at = *exp;

    return parts;
}

ShareService::ShareService(ServerDb& db, NoteStore& note_store, std::string base_url)
    : db_(db), note_store_(note_store), base_url_(std::move(base_url)) {}

// ----------------------------------------------------------------------------
// createShare
// - Cơ chế: Sinh `share_id` ngẫu nhiên 128-bit (không đoán được) và lưu
//           `expires_at = now + ttl_seconds` tại server làm nguồn chân lý duy nhất.
// - Lưu ý đồng thời: Phải kiểm tra `noteExists`/`isOwner` TRƯỚC khi khóa `db_.mutex()`
//                    để tránh deadlock vì `std::mutex` không hỗ trợ khóa đệ quy.
// ----------------------------------------------------------------------------
ShareResult<CreateShareOutput> ShareService::createShare(
    const std::string& owner_username,
    const CreateShareInput& input,
    std::int64_t now_unix) {
    // Bước 1: Kiểm tra đầu vào hợp lệ (note_id, ttl_seconds 1s..30 ngày, max_views >= 0).
    if (!NoteStore::isValidNoteId(input.note_id)) {
        return ShareResult<CreateShareOutput>::fail(ShareError::InvalidInput,
                                                    "note_id không hợp lệ.");
    }
    if (input.ttl_seconds < 1 || input.ttl_seconds > kMaxTtlSeconds) {
        return ShareResult<CreateShareOutput>::fail(
            ShareError::InvalidInput, "Thời gian hết hạn (TTL) phải từ 1 giây đến 30 ngày.");
    }
    if (input.max_views < 0) {
        return ShareResult<CreateShareOutput>::fail(ShareError::InvalidInput,
                                                    "max_views không được âm.");
    }

    // Bước 2: Kiểm tra tồn tại & quyền sở hữu TRƯỚC khi khóa db_.mutex() (tránh deadlock vì mutex không đệ quy).
    if (!note_store_.noteExists(input.note_id)) {
        return ShareResult<CreateShareOutput>::fail(ShareError::NotFound,
                                                    "Không tìm thấy ghi chú.");
    }
    if (!note_store_.isOwner(owner_username, input.note_id)) {
        return ShareResult<CreateShareOutput>::fail(
            ShareError::Forbidden, "Bạn không có quyền chia sẻ ghi chú này.");
    }

    // Bước 3: Sinh share_id ngẫu nhiên 128-bit và tính expires_at theo đồng hồ server.
    const std::string share_id = crypto::toBase64Url(crypto::randomBytes(16));  // 128-bit -> 22 chars
    const std::int64_t expires_at = now_unix + input.ttl_seconds;

    // Bước 4: Lưu bản ghi ACTIVE vào bảng share_links và trả share_url_base (chưa kèm khóa #k=).
    try {
        std::lock_guard<std::mutex> lock(db_.mutex());
        StmtGuard guard;
        const char* sql = R"SQL(
            INSERT INTO share_links (
                share_id, note_id, owner_username, expires_at,
                max_views, current_views, require_auth, status, created_at
            ) VALUES (?, ?, ?, ?, ?, 0, ?, 'ACTIVE', ?);
        )SQL";
        if (sqlite3_prepare_v2(db_.handle(), sql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return ShareResult<CreateShareOutput>::fail(ShareError::InternalError,
                                                        sqlite3_errmsg(db_.handle()));
        }
        sqlite3_bind_text(guard.stmt, 1, share_id.c_str(), static_cast<int>(share_id.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(guard.stmt, 2, input.note_id.c_str(),
                          static_cast<int>(input.note_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(guard.stmt, 3, owner_username.c_str(),
                          static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(guard.stmt, 4, expires_at);
        sqlite3_bind_int64(guard.stmt, 5, input.max_views);
        sqlite3_bind_int(guard.stmt, 6, input.require_auth ? 1 : 0);
        sqlite3_bind_int64(guard.stmt, 7, now_unix);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return ShareResult<CreateShareOutput>::fail(ShareError::InternalError,
                                                        sqlite3_errmsg(db_.handle()));
        }
    } catch (const std::exception& e) {
        return ShareResult<CreateShareOutput>::fail(ShareError::InternalError, e.what());
    }

    CreateShareOutput out;
    out.share_id = share_id;
    out.expires_at = expires_at;
    out.max_views = input.max_views;
    out.require_auth = input.require_auth;
    out.share_url_base = buildShareUrlBase(base_url_, share_id, expires_at);
    return ShareResult<CreateShareOutput>::success(std::move(out));
}

ShareResult<std::vector<ShareListItem>> ShareService::listShares(
    const std::string& owner_username) const {
    std::lock_guard<std::mutex> lock(db_.mutex());
    std::vector<ShareListItem> items;
    StmtGuard guard;
    const char* sql = R"SQL(
        SELECT share_id, note_id, status, expires_at, max_views,
               current_views, require_auth, created_at
        FROM share_links
        WHERE owner_username = ?
        ORDER BY created_at DESC, share_id ASC;
    )SQL";
    if (sqlite3_prepare_v2(db_.handle(), sql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
        return ShareResult<std::vector<ShareListItem>>::fail(ShareError::InternalError,
                                                             sqlite3_errmsg(db_.handle()));
    }
    sqlite3_bind_text(guard.stmt, 1, owner_username.c_str(),
                      static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);

    while (sqlite3_step(guard.stmt) == SQLITE_ROW) {
        ShareListItem item;
        item.share_id = readTextColumn(guard.stmt, 0);
        item.note_id = readTextColumn(guard.stmt, 1);
        item.status = parseStatus(readTextColumn(guard.stmt, 2));
        item.expires_at = sqlite3_column_int64(guard.stmt, 3);
        item.max_views = sqlite3_column_int64(guard.stmt, 4);
        item.current_views = sqlite3_column_int64(guard.stmt, 5);
        item.require_auth = (sqlite3_column_int(guard.stmt, 6) != 0);
        item.created_at = sqlite3_column_int64(guard.stmt, 7);
        items.push_back(std::move(item));
    }
    return ShareResult<std::vector<ShareListItem>>::success(std::move(items));
}

// ----------------------------------------------------------------------------
// accessShare
// - Thứ tự kiểm tra bảo mật:
//   (1) Whitelist `share_id` và nạp bản ghi trong mutex.
//   (2) Kiểm tra `require_auth` TRƯỚC khi trừ lượt xem (chống khách làm cạn `max_views`).
//   (3) Từ chối ngay nếu trạng thái đã là `REVOKED` / `EXPIRED` / `EXHAUSTED` (HTTP 410).
//   (4) Lazy-expire nếu quá hạn `expires_at` hoặc chạm `max_views`.
//   (5) Thực thi `UPDATE` có điều kiện nguyên tử chống race condition khi nhiều luồng
//       cùng mở link `max_views = 1` (chỉ đúng 1 request thấy `sqlite3_changes == 1`).
//   (6) Nhả mutex rồi mới đọc ciphertext blob (không kèm `wrapped_key`) từ `NoteStore`.
// ----------------------------------------------------------------------------
ShareResult<AccessShareOutput> ShareService::accessShare(
    const std::string& share_id,
    const std::optional<Session>& session,
    std::int64_t now_unix) {
    // Bước 1: Kiểm tra định dạng share_id (whitelist ký tự URL-safe).
    if (!isValidShareIdChars(share_id)) {
        return ShareResult<AccessShareOutput>::fail(ShareError::NotFound,
                                                    "Liên kết chia sẻ không tồn tại.");
    }

    std::string note_id;
    std::optional<std::int64_t> remaining_views;

    {
        std::lock_guard<std::mutex> lock(db_.mutex());

        std::string status;
        std::int64_t expires_at = 0;
        std::int64_t max_views = 0;
        std::int64_t current_views = 0;
        bool require_auth = false;

        // Truy vấn trạng thái hiện tại của bản ghi share_links trong mutex.
        {
            StmtGuard sel;
            const char* sql = R"SQL(
                SELECT note_id, status, expires_at, max_views, current_views, require_auth
                FROM share_links
                WHERE share_id = ?;
            )SQL";
            if (sqlite3_prepare_v2(db_.handle(), sql, -1, &sel.stmt, nullptr) != SQLITE_OK) {
                return ShareResult<AccessShareOutput>::fail(ShareError::InternalError,
                                                            sqlite3_errmsg(db_.handle()));
            }
            sqlite3_bind_text(sel.stmt, 1, share_id.c_str(), static_cast<int>(share_id.size()),
                              SQLITE_TRANSIENT);
            if (sqlite3_step(sel.stmt) != SQLITE_ROW) {
                return ShareResult<AccessShareOutput>::fail(ShareError::NotFound,
                                                            "Liên kết chia sẻ không tồn tại.");
            }
            note_id = readTextColumn(sel.stmt, 0);
            status = readTextColumn(sel.stmt, 1);
            expires_at = sqlite3_column_int64(sel.stmt, 2);
            max_views = sqlite3_column_int64(sel.stmt, 3);
            current_views = sqlite3_column_int64(sel.stmt, 4);
            require_auth = (sqlite3_column_int(sel.stmt, 5) != 0);
        }

        // Bước 2: Kiểm tra require_auth TRƯỚC khi trừ lượt xem (tránh khách chưa đăng nhập làm hao hụt max_views).
        if (require_auth && !session.has_value()) {
            return ShareResult<AccessShareOutput>::fail(
                ShareError::Unauthorized, "Liên kết này yêu cầu đăng nhập trước khi mở.");
        }

        // Bước 3: Từ chối ngay nếu trạng thái đã là REVOKED / EXPIRED / EXHAUSTED.
        if (status == "REVOKED") {
            return ShareResult<AccessShareOutput>::fail(ShareError::GoneRevoked,
                                                        "Liên kết chia sẻ đã bị thu hồi.");
        }
        if (status == "EXPIRED") {
            return ShareResult<AccessShareOutput>::fail(ShareError::GoneExpired,
                                                        "Liên kết chia sẻ đã hết hạn.");
        }
        if (status == "EXHAUSTED") {
            return ShareResult<AccessShareOutput>::fail(
                ShareError::GoneExhausted, "Liên kết chia sẻ đã hết lượt truy cập.");
        }

        // Bước 4: Lazy-expire nếu đã quá expires_at hoặc đã chạm max_views, đồng bộ trạng thái xuống DB.
        if (now_unix >= expires_at) {
            markShareStatus(db_.handle(), share_id, "EXPIRED");
            return ShareResult<AccessShareOutput>::fail(ShareError::GoneExpired,
                                                        "Liên kết chia sẻ đã hết hạn.");
        }
        if (max_views > 0 && current_views >= max_views) {
            markShareStatus(db_.handle(), share_id, "EXHAUSTED");
            return ShareResult<AccessShareOutput>::fail(
                ShareError::GoneExhausted, "Liên kết chia sẻ đã hết lượt truy cập.");
        }

        // Bước 5: UPDATE có điều kiện nguyên tử tăng current_views và chuyển EXHAUSTED ngay ở lượt cuối;
        // kiểm tra sqlite3_changes == 1 để chống race condition khi nhiều request truy cập đồng thời.
        {
            StmtGuard upd;
            const char* sql = R"SQL(
                UPDATE share_links
                SET current_views = current_views + 1,
                    last_accessed_at = ?,
                    status = CASE
                        WHEN max_views > 0 AND current_views + 1 >= max_views THEN 'EXHAUSTED'
                        ELSE 'ACTIVE'
                    END
                WHERE share_id = ?
                  AND status = 'ACTIVE'
                  AND expires_at > ?
                  AND (max_views = 0 OR current_views < max_views);
            )SQL";
            if (sqlite3_prepare_v2(db_.handle(), sql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
                return ShareResult<AccessShareOutput>::fail(ShareError::InternalError,
                                                            sqlite3_errmsg(db_.handle()));
            }
            sqlite3_bind_int64(upd.stmt, 1, now_unix);
            sqlite3_bind_text(upd.stmt, 2, share_id.c_str(), static_cast<int>(share_id.size()),
                              SQLITE_TRANSIENT);
            sqlite3_bind_int64(upd.stmt, 3, now_unix);
            if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
                return ShareResult<AccessShareOutput>::fail(ShareError::InternalError,
                                                            sqlite3_errmsg(db_.handle()));
            }
            if (sqlite3_changes(db_.handle()) != 1) {
                return ShareResult<AccessShareOutput>::fail(
                    ShareError::GoneExhausted, "Liên kết chia sẻ không còn hiệu lực.");
            }
        }

        if (max_views > 0) {
            remaining_views = std::max<std::int64_t>(0, max_views - (current_views + 1));
        }
    }

    // Bước 6: Nhả db_.mutex() rồi mới đọc file ciphertext blob (không kèm wrapped_key) từ NoteStore.
    auto blob = note_store_.getNoteBlobById(note_id);
    if (!blob.has_value()) {
        return ShareResult<AccessShareOutput>::fail(ShareError::NotFound,
                                                    "Ghi chú gốc không còn tồn tại.");
    }

    AccessShareOutput out;
    out.share_id = share_id;
    out.note_id = std::move(blob->note_id);
    out.encrypted_meta = std::move(blob->encrypted_meta);
    out.ciphertext = std::move(blob->ciphertext);
    out.iv = std::move(blob->iv);
    out.auth_tag = std::move(blob->auth_tag);
    out.remaining_views = remaining_views;
    return ShareResult<AccessShareOutput>::success(std::move(out));
}

// ----------------------------------------------------------------------------
// revokeShare
// - Cơ chế: Ưu tiên thu hồi theo `share_id`; nếu không khớp thì thử theo `note_id`
//           để đóng toàn bộ liên kết `ACTIVE` của ghi chú đó (luôn kiểm tra chủ sở hữu).
// ----------------------------------------------------------------------------
ShareResult<bool> ShareService::revokeShare(const std::string& owner_username,
                                            const std::string& share_id_or_note_id,
                                            std::int64_t now_unix) {
    if (!isValidShareIdChars(share_id_or_note_id)) {
        return ShareResult<bool>::fail(ShareError::NotFound, "ID không hợp lệ hoặc không tồn tại.");
    }

    std::lock_guard<std::mutex> lock(db_.mutex());

    // Bước 1: Ưu tiên khớp theo share_id (xác minh đúng chủ sở hữu rồi đánh dấu REVOKED).
    {
        StmtGuard sel;
        if (sqlite3_prepare_v2(db_.handle(),
                               "SELECT owner_username FROM share_links WHERE share_id = ?;",
                               -1,
                               &sel.stmt,
                               nullptr) == SQLITE_OK) {
            sqlite3_bind_text(sel.stmt, 1, share_id_or_note_id.c_str(),
                              static_cast<int>(share_id_or_note_id.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(sel.stmt) == SQLITE_ROW) {
                const std::string row_owner = readTextColumn(sel.stmt, 0);
                if (row_owner != owner_username) {
                    return ShareResult<bool>::fail(
                        ShareError::Forbidden, "Bạn không có quyền thu hồi liên kết này.");
                }
                markShareStatus(db_.handle(), share_id_or_note_id, "REVOKED", now_unix);
                return ShareResult<bool>::success(true);
            }
        }
    }

    // Bước 2: Nếu không khớp share_id, thử theo note_id để thu hồi toàn bộ link ACTIVE của ghi chú đó.
    {
        StmtGuard sel_note;
        if (sqlite3_prepare_v2(db_.handle(),
                               "SELECT owner_username FROM notes WHERE note_id = ?;",
                               -1,
                               &sel_note.stmt,
                               nullptr) == SQLITE_OK) {
            sqlite3_bind_text(sel_note.stmt, 1, share_id_or_note_id.c_str(),
                              static_cast<int>(share_id_or_note_id.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(sel_note.stmt) == SQLITE_ROW) {
                const std::string note_owner = readTextColumn(sel_note.stmt, 0);
                if (note_owner != owner_username) {
                    return ShareResult<bool>::fail(
                        ShareError::Forbidden, "Bạn không có quyền thu hồi chia sẻ của ghi chú này.");
                }
                StmtGuard upd;
                if (sqlite3_prepare_v2(db_.handle(),
                                       "UPDATE share_links SET status = 'REVOKED', revoked_at = ? "
                                       "WHERE note_id = ? AND status = 'ACTIVE';",
                                       -1,
                                       &upd.stmt,
                                       nullptr) != SQLITE_OK) {
                    return ShareResult<bool>::fail(ShareError::InternalError,
                                                   sqlite3_errmsg(db_.handle()));
                }
                sqlite3_bind_int64(upd.stmt, 1, now_unix);
                sqlite3_bind_text(upd.stmt, 2, share_id_or_note_id.c_str(),
                                  static_cast<int>(share_id_or_note_id.size()), SQLITE_TRANSIENT);
                if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
                    return ShareResult<bool>::fail(ShareError::InternalError,
                                                   sqlite3_errmsg(db_.handle()));
                }
                if (sqlite3_changes(db_.handle()) > 0) {
                    return ShareResult<bool>::success(true);
                }
                return ShareResult<bool>::fail(
                    ShareError::NotFound, "Ghi chú này không còn liên kết chia sẻ nào đang mở.");
            }
        }
    }

    return ShareResult<bool>::fail(ShareError::NotFound, "Không tìm thấy liên kết hoặc ghi chú.");
}

// Xóa hẳn các bản ghi share_links đã hết hạn, hết lượt hoặc bị thu hồi khỏi DB.
std::size_t ShareService::cleanupExpired(std::int64_t now_unix) {
    std::lock_guard<std::mutex> lock(db_.mutex());
    StmtGuard del;
    const char* sql = R"SQL(
        DELETE FROM share_links
        WHERE expires_at <= ?
           OR status IN ('EXPIRED', 'EXHAUSTED', 'REVOKED');
    )SQL";
    if (sqlite3_prepare_v2(db_.handle(), sql, -1, &del.stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int64(del.stmt, 1, now_unix);
    if (sqlite3_step(del.stmt) != SQLITE_DONE) {
        return 0;
    }
    const int changed = sqlite3_changes(db_.handle());
    return changed > 0 ? static_cast<std::size_t>(changed) : 0u;
}

}  // namespace secnote::server
