// ============================================================================
// File: routes.cpp — Khai báo toàn bộ 18 REST API endpoints của SecNote Server
// Tổng quan API:
//   * Hệ thống: GET  /api/v1/health
//   * Phần 1  : POST /api/v1/auth/{register,login,logout}
//   * Phần 2  : POST/GET /api/v1/notes, GET/DELETE /api/v1/notes/:note_id
//   * Phần 3  : PUT /api/v1/e2ee/public-key, GET /api/v1/e2ee/public-key/:username,
//               POST/GET /api/v1/e2ee/shares, GET/DELETE /api/v1/e2ee/shares/:id
//   * Phần 4  : POST/GET /api/v1/shares, GET/DELETE /api/v1/shares/:share_id
// ============================================================================
#include "server/routes.h"

#include "common/crypto_utils.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {
namespace {

// Trích xuất và giải mã trường chuỗi Base64 từ JSON; kiểm tra rỗng và độ dài mong đợi nếu `expected_size > 0`.
std::optional<std::vector<std::uint8_t>> parseB64Field(const nlohmann::json& body,
                                                       const char* field,
                                                       std::size_t expected_size = 0,
                                                       bool allow_empty = false) {
    if (!body.contains(field) || !body.at(field).is_string()) {
        return std::nullopt;
    }
    const std::string encoded = body.at(field).get<std::string>();
    if (!allow_empty && encoded.empty()) {
        return std::nullopt;
    }
    auto decoded = crypto::fromBase64(encoded);
    if (!decoded.has_value()) {
        return std::nullopt;
    }
    if (expected_size > 0 && decoded->size() != expected_size) {
        return std::nullopt;
    }
    return decoded;
}

// Chuyển enum ShareStatus sang chuỗi hoa lưu/trả qua JSON API.
std::string shareStatusToString(ShareStatus st) {
    switch (st) {
        case ShareStatus::Active: return "ACTIVE";
        case ShareStatus::Expired: return "EXPIRED";
        case ShareStatus::Exhausted: return "EXHAUSTED";
        case ShareStatus::Revoked: return "REVOKED";
    }
    return "ACTIVE";
}

// Ánh xạ lỗi nghiệp vụ ShareError sang mã trạng thái HTTP (400/401/403/404/410/500) tương ứng.
http::HttpResponse mapShareError(ShareError err, const std::string& message) {
    switch (err) {
        case ShareError::InvalidInput: return http::HttpResponse::error(400, "INVALID_INPUT", message);
        case ShareError::Unauthorized: return http::HttpResponse::error(401, "UNAUTHORIZED", message);
        case ShareError::Forbidden: return http::HttpResponse::error(403, "FORBIDDEN", message);
        case ShareError::NotFound: return http::HttpResponse::error(404, "NOT_FOUND", message);
        case ShareError::GoneExpired: return http::HttpResponse::error(410, "EXPIRED", message);
        case ShareError::GoneExhausted: return http::HttpResponse::error(410, "EXHAUSTED", message);
        case ShareError::GoneRevoked: return http::HttpResponse::error(410, "REVOKED", message);
        case ShareError::None:
        case ShareError::InternalError:
            return http::HttpResponse::error(500, "INTERNAL_ERROR", message);
    }
    return http::HttpResponse::error(500, "INTERNAL_ERROR", message);
}

}  // namespace

// Xác thực Bearer JWT; khóa auth_mu vì AuthService dùng kết nối SQLite không có mutex nội bộ.
std::optional<Session> verifyBearer(const http::HttpRequest& req,
                                    AuthService& auth,
                                    std::mutex& auth_mu) {
    const auto token = req.getBearerToken();
    if (!token.has_value()) return std::nullopt;
    std::lock_guard<std::mutex> lock(auth_mu);
    return auth.verifyToken(*token);
}

void registerRoutes(http::HttpRouter& router,
                    AuthService& auth,
                    std::mutex& auth_mu,
                    ServerDb& db,
                    NoteStore& note_store,
                    ShareService& share_service) {

    // Health check
    router.get("/api/v1/health", [](const http::HttpRequest&) {
        return http::HttpResponse::json(200, nlohmann::json{{"status", "ok"}});
    });

    // ========================================================================
    // PHẦN 1: XÁC THỰC NGƯỜI DÙNG (Auth — nối trực tiếp tới AuthService)
    // ========================================================================
    // POST /api/v1/auth/register — Đăng ký tài khoản mới (201, 409 trùng tên, 400 đầu vào sai).
    router.post("/api/v1/auth/register", [&auth, &auth_mu](const http::HttpRequest& req) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "JSON không hợp lệ.");
        }
        if (!body.contains("username") || !body.at("username").is_string() ||
            !body.contains("password") || !body.at("password").is_string()) {
            return http::HttpResponse::error(400, "INVALID_INPUT", "Thiếu username hoặc password.");
        }

        AuthResult res;
        {
            std::lock_guard<std::mutex> lock(auth_mu);
            res = auth.registerUser(body.at("username").get<std::string>(),
                                    body.at("password").get<std::string>());
        }
        if (!res.ok) {
            const int status = (res.message.find("tồn tại") != std::string::npos) ? 409 : 400;
            return http::HttpResponse::error(status, "REGISTER_FAILED", res.message);
        }
        return http::HttpResponse::json(201, nlohmann::json{{"ok", true}, {"message", res.message}});
    });

    // POST /api/v1/auth/login — Xác thực mật khẩu, cấp JWT token và `kdf_salt_b64` (16B) cho client.
    router.post("/api/v1/auth/login", [&auth, &auth_mu, &db](const http::HttpRequest& req) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "JSON không hợp lệ.");
        }
        if (!body.contains("username") || !body.at("username").is_string() ||
            !body.contains("password") || !body.at("password").is_string()) {
            return http::HttpResponse::error(400, "INVALID_INPUT", "Thiếu username hoặc password.");
        }

        const std::string username = body.at("username").get<std::string>();
        AuthResult res;
        {
            std::lock_guard<std::mutex> lock(auth_mu);
            res = auth.login(username, body.at("password").get<std::string>());
        }
        if (!res.ok) {
            return http::HttpResponse::error(401, "LOGIN_FAILED", res.message);
        }
        // Sau khi xác thực thành công, cấp kèm kdf_salt_b64 (16B cố định/user) để client dẫn xuất Master Key.
        const auto salt = db.getOrCreateKdfSalt(username);
        return http::HttpResponse::json(200,
                                        nlohmann::json{{"ok", true},
                                                       {"token", res.token},
                                                       {"kdf_salt_b64", crypto::toBase64(salt)},
                                                       {"message", res.message}});
    });

    // Đăng xuất và thu hồi JWT token hiện tại thông qua Bearer header.
    router.post("/api/v1/auth/logout", [&auth, &auth_mu](const http::HttpRequest& req) {
        const auto token = req.getBearerToken();
        if (!token.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu Bearer token.");
        }
        AuthResult res;
        {
            std::lock_guard<std::mutex> lock(auth_mu);
            res = auth.logout(*token);
        }
        if (!res.ok) {
            return http::HttpResponse::error(401, "LOGOUT_FAILED", res.message);
        }
        return http::HttpResponse::json(200, nlohmann::json{{"ok", true}, {"message", res.message}});
    });

    // ========================================================================
    // PHẦN 2: GHI CHÚ MÃ HÓA ZERO-KNOWLEDGE (Encrypted Notes)
    // ========================================================================
    // POST /api/v1/notes — Lưu ciphertext, metadata mã hóa và wrapped_key (yêu cầu Bearer JWT).
    router.post("/api/v1/notes", [&auth, &auth_mu, &note_store](const http::HttpRequest& req) {
        const auto session = verifyBearer(req, auth, auth_mu);
        if (!session.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
        }

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "JSON không hợp lệ.");
        }

        // Kiểm tra chặt định dạng Base64 và kích thước từng trường mật mã (IV 12B, tag 16B, wrapped_key 32B).
        const auto encrypted_meta = parseB64Field(body, "encrypted_meta_b64");
        const auto ciphertext = parseB64Field(body, "ciphertext_b64", 0, true);
        const auto iv = parseB64Field(body, "iv_b64", crypto::kGcmIvBytes);
        const auto auth_tag = parseB64Field(body, "auth_tag_b64", crypto::kGcmTagBytes);
        const auto wrapped_key = parseB64Field(body, "wrapped_key_b64", crypto::kAes256KeyBytes);
        const auto key_wrap_iv = parseB64Field(body, "key_wrap_iv_b64", crypto::kGcmIvBytes);
        const auto key_wrap_tag = parseB64Field(body, "key_wrap_tag_b64", crypto::kGcmTagBytes);

        if (!encrypted_meta || !ciphertext || !iv || !auth_tag || !wrapped_key || !key_wrap_iv ||
            !key_wrap_tag) {
            return http::HttpResponse::error(
                400, "INVALID_INPUT", "Thiếu hoặc sai định dạng/độ dài trường dữ liệu mã hóa.");
        }

        CreateNoteInput input;
        input.encrypted_meta = *encrypted_meta;
        input.ciphertext = *ciphertext;
        input.iv = *iv;
        input.auth_tag = *auth_tag;
        input.wrapped_key = *wrapped_key;
        input.key_wrap_iv = *key_wrap_iv;
        input.key_wrap_tag = *key_wrap_tag;

        // Server chỉ lưu ciphertext, IV, tag và wrapped_key (không bao giờ nhận plaintext hay Master Key).
        try {
            const std::string note_id = note_store.createNote(session->username, input);
            return http::HttpResponse::json(
                201,
                nlohmann::json{{"ok", true}, {"note_id", note_id}, {"message", "Đã lưu ghi chú."}});
        } catch (const std::exception& e) {
            return http::HttpResponse::error(500, "STORAGE_ERROR", e.what());
        }
    });

    // Liệt kê metadata các ghi chú thuộc người dùng đang đăng nhập (kèm trạng thái đang chia sẻ).
    router.get("/api/v1/notes", [&auth, &auth_mu, &note_store](const http::HttpRequest& req) {
        const auto session = verifyBearer(req, auth, auth_mu);
        if (!session.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
        }

        const auto notes = note_store.listNotesByOwner(session->username);
        nlohmann::json items = nlohmann::json::array();
        for (const auto& n : notes) {
            items.push_back(nlohmann::json{
                {"note_id", n.note_id},
                {"encrypted_meta_b64", crypto::toBase64(n.encrypted_meta)},
                {"wrapped_key_b64", crypto::toBase64(n.wrapped_key)},
                {"key_wrap_iv_b64", crypto::toBase64(n.key_wrap_iv)},
                {"key_wrap_tag_b64", crypto::toBase64(n.key_wrap_tag)},
                {"size_bytes", n.size_bytes},
                {"created_at", n.created_at},
                {"updated_at", n.updated_at},
                {"has_active_share", n.has_active_share},
            });
        }
        return http::HttpResponse::json(200, nlohmann::json{{"ok", true}, {"notes", items}});
    });

    // Lấy toàn bộ dữ liệu mã hóa và wrapped_key của một ghi chú theo `note_id` (chỉ chủ sở hữu).
    router.get("/api/v1/notes/:note_id",
               [&auth, &auth_mu, &note_store](const http::HttpRequest& req) {
                   const auto session = verifyBearer(req, auth, auth_mu);
                   if (!session.has_value()) {
                       return http::HttpResponse::error(
                           401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
                   }
                   const auto it = req.path_params.find("note_id");
                   if (it == req.path_params.end() || !NoteStore::isValidNoteId(it->second)) {
                       return http::HttpResponse::error(404, "NOT_FOUND", "Không tìm thấy ghi chú.");
                   }
                   // Chỉ chủ sở hữu mới truy xuất được đầy đủ ciphertext kèm wrapped_key để giải mã.
                   const auto note = note_store.getNoteForOwner(session->username, it->second);
                   if (!note.has_value()) {
                       return http::HttpResponse::error(404, "NOT_FOUND", "Không tìm thấy ghi chú.");
                   }
                   return http::HttpResponse::json(
                       200,
                       nlohmann::json{
                           {"ok", true},
                           {"note_id", note->note_id},
                           {"encrypted_meta_b64", crypto::toBase64(note->encrypted_meta)},
                           {"ciphertext_b64", crypto::toBase64(note->ciphertext)},
                           {"iv_b64", crypto::toBase64(note->iv)},
                           {"auth_tag_b64", crypto::toBase64(note->auth_tag)},
                           {"wrapped_key_b64", crypto::toBase64(note->wrapped_key)},
                           {"key_wrap_iv_b64", crypto::toBase64(note->key_wrap_iv)},
                           {"key_wrap_tag_b64", crypto::toBase64(note->key_wrap_tag)},
                           {"size_bytes", note->size_bytes},
                           {"created_at", note->created_at},
                           {"updated_at", note->updated_at},
                       });
               });

    // Xóa ghi chú của chủ sở hữu khỏi DB (cascade sang share_links) và file ciphertext trên đĩa.
    router.del("/api/v1/notes/:note_id",
               [&auth, &auth_mu, &note_store](const http::HttpRequest& req) {
                   const auto session = verifyBearer(req, auth, auth_mu);
                   if (!session.has_value()) {
                       return http::HttpResponse::error(
                           401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
                   }
                   const auto it = req.path_params.find("note_id");
                   if (it == req.path_params.end() || !NoteStore::isValidNoteId(it->second)) {
                       return http::HttpResponse::error(404, "NOT_FOUND", "Không tìm thấy ghi chú.");
                   }
                   if (!note_store.deleteNote(session->username, it->second)) {
                       return http::HttpResponse::error(404, "NOT_FOUND", "Không tìm thấy ghi chú.");
                   }
                   return http::HttpResponse::json(
                       200, nlohmann::json{{"ok", true}, {"message", "Đã xóa ghi chú."}});
               });

    // ========================================================================
    // PHẦN 3: CHIA SẺ ĐẦU-CUỐI E2EE (X25519 Diffie-Hellman + AES-256-GCM)
    // ========================================================================
    // PUT /api/v1/e2ee/public-key — Đăng ký/cập nhật khóa công khai X25519 (32B) của người dùng.
    router.put("/api/v1/e2ee/public-key", [&auth, &auth_mu, &db](const http::HttpRequest& req) {
        const auto session = verifyBearer(req, auth, auth_mu);
        if (!session.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
        }
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "Body JSON không hợp lệ.");
        }
        const auto pub = parseB64Field(body, "public_key_b64", crypto::kX25519KeyBytes);
        if (!pub.has_value()) {
            return http::HttpResponse::error(
                400, "INVALID_INPUT", "Thiếu hoặc sai định dạng public_key_b64 (32 byte).");
        }
        const auto now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
        db.upsertE2eePublicKey(session->username, *pub, now_unix);
        return http::HttpResponse::json(
            200,
            nlohmann::json{
                {"ok", true},
                {"username", session->username},
                {"public_key_b64", crypto::toBase64(*pub)},
            });
    });

    // Lấy khóa công khai X25519 của một người dùng để chuẩn bị trao đổi khóa Diffie-Hellman.
    router.get(
        "/api/v1/e2ee/public-key/:username",
        [&auth, &auth_mu, &db](const http::HttpRequest& req) {
            const auto session = verifyBearer(req, auth, auth_mu);
            if (!session.has_value()) {
                return http::HttpResponse::error(
                    401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
            }
            const auto it = req.path_params.find("username");
            if (it == req.path_params.end() || it->second.empty()) {
                return http::HttpResponse::error(400, "INVALID_INPUT", "Thiếu username.");
            }
            const auto pub = db.getE2eePublicKey(it->second);
            if (!pub.has_value()) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Người dùng chưa đăng ký khóa công khai E2EE.");
            }
            return http::HttpResponse::json(
                200,
                nlohmann::json{
                    {"ok", true},
                    {"username", it->second},
                    {"public_key_b64", crypto::toBase64(*pub)},
                });
        });

    // Tạo bản ghi chia sẻ E2EE: chủ ghi chú gửi ephemeral public key và note_key đã bọc bằng session key.
    router.post(
        "/api/v1/e2ee/shares",
        [&auth, &auth_mu, &db, &note_store](const http::HttpRequest& req) {
            const auto session = verifyBearer(req, auth, auth_mu);
            if (!session.has_value()) {
                return http::HttpResponse::error(
                    401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
            }
            nlohmann::json body;
            try {
                body = nlohmann::json::parse(req.body);
            } catch (const nlohmann::json::exception&) {
                return http::HttpResponse::error(400, "INVALID_JSON", "Body JSON không hợp lệ.");
            }
            if (!body.contains("note_id") || !body.at("note_id").is_string() ||
                !body.contains("recipient_username") ||
                !body.at("recipient_username").is_string()) {
                return http::HttpResponse::error(
                    400, "INVALID_INPUT", "Thiếu note_id hoặc recipient_username.");
            }
            const std::string note_id = body.at("note_id").get<std::string>();
            const std::string recipient = body.at("recipient_username").get<std::string>();
            if (recipient.empty()) {
                return http::HttpResponse::error(
                    400, "INVALID_INPUT", "recipient_username không được rỗng.");
            }
            if (recipient == session->username) {
                return http::HttpResponse::error(
                    400, "INVALID_INPUT", "Không thể tự chia sẻ E2EE cho chính mình.");
            }

            const auto ephemeral_pub =
                parseB64Field(body, "ephemeral_pub_b64", crypto::kX25519KeyBytes);
            const auto wrapped_key = parseB64Field(body, "wrapped_key_b64");
            const auto wrap_iv = parseB64Field(body, "wrap_iv_b64", crypto::kGcmIvBytes);
            const auto wrap_tag = parseB64Field(body, "wrap_tag_b64", crypto::kGcmTagBytes);
            if (!ephemeral_pub || !wrapped_key || !wrap_iv || !wrap_tag) {
                return http::HttpResponse::error(
                    400, "INVALID_INPUT", "Thiếu hoặc sai định dạng gói khóa E2EE.");
            }

            // Xác minh người gửi là chủ ghi chú và người nhận đã đăng ký khóa công khai X25519 (chặn tự chia sẻ).
            if (!NoteStore::isValidNoteId(note_id) ||
                !note_store.isOwner(session->username, note_id)) {
                return http::HttpResponse::error(404, "NOT_FOUND", "Không tìm thấy ghi chú.");
            }
            if (!db.getE2eePublicKey(recipient).has_value()) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Người nhận chưa thiết lập khóa công khai E2EE.");
            }

            const auto now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                                      std::chrono::system_clock::now().time_since_epoch())
                                      .count();
            const std::string share_id =
                db.createE2eeShare(note_id, session->username, recipient, *ephemeral_pub,
                                   *wrapped_key, *wrap_iv, *wrap_tag, now_unix);
            return http::HttpResponse::json(
                201,
                nlohmann::json{
                    {"ok", true},
                    {"e2ee_share_id", share_id},
                    {"note_id", note_id},
                    {"recipient_username", recipient},
                });
        });

    // Liệt kê các chia sẻ E2EE đang hoạt động (mặc định: nhận được; ?role=sent để xem đã gửi).
    router.get("/api/v1/e2ee/shares", [&auth, &auth_mu, &db](const http::HttpRequest& req) {
        const auto session = verifyBearer(req, auth, auth_mu);
        if (!session.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
        }
        bool as_sender = false;
        const auto role_it = req.query_params.find("role");
        if (role_it != req.query_params.end() && role_it->second == "sent") {
            as_sender = true;
        }
        const auto shares_list = db.listE2eeSharesForUser(session->username, as_sender);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& s : shares_list) {
            arr.push_back(nlohmann::json{
                {"e2ee_share_id", s.e2ee_share_id},
                {"note_id", s.note_id},
                {"sender_username", s.sender_username},
                {"recipient_username", s.recipient_username},
                {"ephemeral_pub_b64", crypto::toBase64(s.ephemeral_pub)},
                {"wrapped_key_b64", crypto::toBase64(s.wrapped_key)},
                {"wrap_iv_b64", crypto::toBase64(s.wrap_iv)},
                {"wrap_tag_b64", crypto::toBase64(s.wrap_tag)},
                {"status", s.status},
                {"created_at", s.created_at},
            });
        }
        return http::HttpResponse::json(200, nlohmann::json{{"ok", true}, {"shares", arr}});
    });

    // Lấy chi tiết gói khóa E2EE và ciphertext ghi chú (chỉ trả cho người nhận hoặc người gửi).
    router.get(
        "/api/v1/e2ee/shares/:e2ee_share_id",
        [&auth, &auth_mu, &db, &note_store](const http::HttpRequest& req) {
            const auto session = verifyBearer(req, auth, auth_mu);
            if (!session.has_value()) {
                return http::HttpResponse::error(
                    401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
            }
            const auto it = req.path_params.find("e2ee_share_id");
            if (it == req.path_params.end() || !NoteStore::isValidNoteId(it->second)) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Không tìm thấy chia sẻ E2EE.");
            }
            // Trả 404 thống nhất nếu không tồn tại hoặc người gọi không phải sender/recipient (chống dò share_id).
            const auto share = db.getE2eeShareById(it->second);
            if (!share.has_value() ||
                (share->recipient_username != session->username &&
                 share->sender_username != session->username)) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Không tìm thấy chia sẻ E2EE.");
            }
            if (share->status != "ACTIVE") {
                return http::HttpResponse::error(
                    410, "REVOKED", "Chia sẻ E2EE đã bị thu hồi.");
            }
            const auto blob = note_store.getNoteBlobById(share->note_id);
            if (!blob.has_value()) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Ghi chú gốc không còn tồn tại.");
            }
            return http::HttpResponse::json(
                200,
                nlohmann::json{
                    {"ok", true},
                    {"e2ee_share_id", share->e2ee_share_id},
                    {"note_id", share->note_id},
                    {"sender_username", share->sender_username},
                    {"recipient_username", share->recipient_username},
                    {"ephemeral_pub_b64", crypto::toBase64(share->ephemeral_pub)},
                    {"wrapped_key_b64", crypto::toBase64(share->wrapped_key)},
                    {"wrap_iv_b64", crypto::toBase64(share->wrap_iv)},
                    {"wrap_tag_b64", crypto::toBase64(share->wrap_tag)},
                    {"encrypted_meta_b64", crypto::toBase64(blob->encrypted_meta)},
                    {"ciphertext_b64", crypto::toBase64(blob->ciphertext)},
                    {"iv_b64", crypto::toBase64(blob->iv)},
                    {"auth_tag_b64", crypto::toBase64(blob->auth_tag)},
                    {"created_at", share->created_at},
                });
        });

    // Thu hồi một chia sẻ E2EE do người gửi tạo.
    router.del(
        "/api/v1/e2ee/shares/:e2ee_share_id",
        [&auth, &auth_mu, &db](const http::HttpRequest& req) {
            const auto session = verifyBearer(req, auth, auth_mu);
            if (!session.has_value()) {
                return http::HttpResponse::error(
                    401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
            }
            const auto it = req.path_params.find("e2ee_share_id");
            if (it == req.path_params.end() || !NoteStore::isValidNoteId(it->second)) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Không tìm thấy chia sẻ E2EE.");
            }
            if (!db.revokeE2eeShare(session->username, it->second)) {
                return http::HttpResponse::error(
                    404, "NOT_FOUND", "Không tìm thấy chia sẻ E2EE.");
            }
            return http::HttpResponse::json(
                200, nlohmann::json{{"ok", true}, {"message", "Đã thu hồi chia sẻ E2EE."}});
        });

    // ========================================================================
    // PHẦN 4: URL CHIA SẺ TẠM THỜI ZERO-KNOWLEDGE (Time-Sensitive Share URLs)
    // ========================================================================
    // POST /api/v1/shares — Tạo liên kết chia sẻ (TTL, max_views, require_auth); trả URL chưa gồm `#k=`.
    router.post("/api/v1/shares", [&auth, &auth_mu, &share_service](const http::HttpRequest& req) {
        const auto session = verifyBearer(req, auth, auth_mu);
        if (!session.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
        }

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "JSON không hợp lệ.");
        }
        if (!body.contains("note_id") || !body.at("note_id").is_string() ||
            !body.contains("ttl_seconds") || !body.at("ttl_seconds").is_number_integer()) {
            return http::HttpResponse::error(400, "INVALID_INPUT",
                                             "Thiếu note_id hoặc ttl_seconds.");
        }

        CreateShareInput input;
        input.note_id = body.at("note_id").get<std::string>();
        input.ttl_seconds = body.at("ttl_seconds").get<std::int64_t>();
        if (body.contains("max_views")) {
            if (!body.at("max_views").is_number_integer()) {
                return http::HttpResponse::error(400, "INVALID_INPUT",
                                                 "max_views phải là số nguyên.");
            }
            input.max_views = body.at("max_views").get<std::int64_t>();
        }
        if (body.contains("require_auth")) {
            if (!body.at("require_auth").is_boolean()) {
                return http::HttpResponse::error(400, "INVALID_INPUT",
                                                 "require_auth phải là boolean.");
            }
            input.require_auth = body.at("require_auth").get<bool>();
        }

        // Chuyển kiểm tra quyền sở hữu, TTL, max_views và sinh share_id 128-bit cho ShareService.
        const auto res = share_service.createShare(session->username, input);
        if (!res.ok()) {
            return mapShareError(res.error, res.message);
        }
        return http::HttpResponse::json(
            201,
            nlohmann::json{
                {"ok", true},
                {"share_id", res.value->share_id},
                {"expires_at", res.value->expires_at},
                {"max_views", res.value->max_views},
                {"require_auth", res.value->require_auth},
                {"share_url_base", res.value->share_url_base},
            });
    });

    // Liệt kê toàn bộ liên kết chia sẻ do người dùng đang đăng nhập tạo.
    router.get("/api/v1/shares", [&auth, &auth_mu, &share_service](const http::HttpRequest& req) {
        const auto session = verifyBearer(req, auth, auth_mu);
        if (!session.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
        }
        const auto res = share_service.listShares(session->username);
        if (!res.ok()) {
            return mapShareError(res.error, res.message);
        }
        nlohmann::json items = nlohmann::json::array();
        for (const auto& s : *res.value) {
            items.push_back(nlohmann::json{
                {"share_id", s.share_id},
                {"note_id", s.note_id},
                {"status", shareStatusToString(s.status)},
                {"expires_at", s.expires_at},
                {"max_views", s.max_views},
                {"current_views", s.current_views},
                {"require_auth", s.require_auth},
                {"created_at", s.created_at},
            });
        }
        return http::HttpResponse::json(200, nlohmann::json{{"ok", true}, {"shares", items}});
    });

    // Truy cập liên kết chia sẻ: kiểm tra quyền/hạn/lượt xem nguyên tử và trả blob ciphertext (không có wrapped_key).
    router.get("/api/v1/shares/:share_id",
               [&auth, &auth_mu, &share_service](const http::HttpRequest& req) {
                   const auto it = req.path_params.find("share_id");
                   if (it == req.path_params.end()) {
                       return http::HttpResponse::error(404, "NOT_FOUND",
                                                        "Không tìm thấy liên kết chia sẻ.");
                   }
                   // Cho phép cả khách chưa đăng nhập lẫn người dùng có JWT; ShareService tự kiểm tra require_auth.
                   const auto session = verifyBearer(req, auth, auth_mu);
                   const auto res = share_service.accessShare(it->second, session);
                   if (!res.ok()) {
                       return mapShareError(res.error, res.message);
                   }
                   nlohmann::json payload{
                       {"ok", true},
                       {"share_id", res.value->share_id},
                       {"note_id", res.value->note_id},
                       {"encrypted_meta_b64", crypto::toBase64(res.value->encrypted_meta)},
                       {"ciphertext_b64", crypto::toBase64(res.value->ciphertext)},
                       {"iv_b64", crypto::toBase64(res.value->iv)},
                       {"auth_tag_b64", crypto::toBase64(res.value->auth_tag)},
                   };
                   if (res.value->remaining_views.has_value()) {
                       payload["remaining_views"] = *res.value->remaining_views;
                   } else {
                       payload["remaining_views"] = nullptr;
                   }
                   return http::HttpResponse::json(200, payload);
               });

    // Thu hồi liên kết chia sẻ theo `share_id` hoặc tất cả liên kết ACTIVE theo `note_id` của chủ sở hữu.
    router.del("/api/v1/shares/:share_id",
               [&auth, &auth_mu, &share_service](const http::HttpRequest& req) {
                   const auto session = verifyBearer(req, auth, auth_mu);
                   if (!session.has_value()) {
                       return http::HttpResponse::error(
                           401, "UNAUTHORIZED", "Thiếu hoặc sai Bearer token.");
                   }
                   const auto it = req.path_params.find("share_id");
                   if (it == req.path_params.end()) {
                       return http::HttpResponse::error(404, "NOT_FOUND",
                                                        "Không tìm thấy liên kết chia sẻ.");
                   }
                   const auto res = share_service.revokeShare(session->username, it->second);
                   if (!res.ok()) {
                       return mapShareError(res.error, res.message);
                   }
                   return http::HttpResponse::json(
                       200, nlohmann::json{{"ok", true}, {"message", "Đã thu hồi liên kết chia sẻ."}});
               });
}

// Chuyển enum ShareStatus sang chuỗi hoa lưu/trả qua JSON API.
std::string shareStatusToString(ShareStatus st) {
    switch (st) {
        case ShareStatus::Active: return "ACTIVE";
        case ShareStatus::Expired: return "EXPIRED";
        case ShareStatus::Exhausted: return "EXHAUSTED";
        case ShareStatus::Revoked: return "REVOKED";
    }
    return "ACTIVE";
}

// Ánh xạ lỗi nghiệp vụ ShareError sang mã trạng thái HTTP (400/401/403/404/410/500) tương ứng.
http::HttpResponse mapShareError(ShareError err, const std::string& message) {
    switch (err) {
        case ShareError::InvalidInput: return http::HttpResponse::error(400, "INVALID_INPUT", message);
        case ShareError::Unauthorized: return http::HttpResponse::error(401, "UNAUTHORIZED", message);
        case ShareError::Forbidden: return http::HttpResponse::error(403, "FORBIDDEN", message);
        case ShareError::NotFound: return http::HttpResponse::error(404, "NOT_FOUND", message);
        case ShareError::GoneExpired: return http::HttpResponse::error(410, "EXPIRED", message);
        case ShareError::GoneExhausted: return http::HttpResponse::error(410, "EXHAUSTED", message);
        case ShareError::GoneRevoked: return http::HttpResponse::error(410, "REVOKED", message);
        case ShareError::None:
        case ShareError::InternalError:
            return http::HttpResponse::error(500, "INTERNAL_ERROR", message);
    }
    return http::HttpResponse::error(500, "INTERNAL_ERROR", message);
}

}  // namespace secnote::server
