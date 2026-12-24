#include "client/remote_note_service.h"

#include "common/crypto_utils.h"
#include "server/share_service.h"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace secnote::client {
namespace {

// Guard RAII tự động xóa sạch khóa nhạy cảm khỏi bộ nhớ khi ra khỏi phạm vi.
struct KeyWiper {
    std::vector<std::uint8_t>& key;
    ~KeyWiper() {
        if (!key.empty()) {
            crypto::secureZero(key.data(), key.size());
            key.clear();
        }
    }
};

// Trích thông điệp lỗi dễ đọc từ ApiResponse (lỗi mạng hoặc JSON `error.message`/`message`).
std::string extractErrorMessage(const http::ApiResponse& resp) {
    if (!resp.transportOk()) {
        return "Không kết nối được tới server: " + resp.error_message;
    }
    try {
        const auto j = nlohmann::json::parse(resp.body);
        if (j.contains("error") && j.at("error").contains("message") &&
            j.at("error").at("message").is_string()) {
            return j.at("error").at("message").get<std::string>();
        }
        if (j.contains("message") && j.at("message").is_string()) {
            return j.at("message").get<std::string>();
        }
    } catch (const nlohmann::json::exception&) {
    }
    return "Lỗi HTTP " + std::to_string(resp.status_code);
}

// Đọc trường `message` từ JSON response; trả `fallback` nếu không có hoặc parse lỗi.
std::string extractMessage(const http::ApiResponse& resp, const std::string& fallback) {
    try {
        const auto j = nlohmann::json::parse(resp.body);
        if (j.contains("message") && j.at("message").is_string()) {
            return j.at("message").get<std::string>();
        }
    } catch (const nlohmann::json::exception&) {
    }
    return fallback;
}

// Đọc toàn bộ file nhị phân tại `path` thành mảng byte; trả std::nullopt nếu lỗi mở/đọc.
std::optional<std::vector<std::uint8_t>> readBinaryFile(const std::string& path) {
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

// Ghi mảng byte ra file nhị phân `out_path` (tự tạo thư mục cha nếu chưa tồn tại).
bool writeBinaryFile(const std::string& out_path, const std::vector<std::uint8_t>& data) {
    const std::filesystem::path p(out_path);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        if (ec) return false;
    }
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    ofs.flush();
    return ofs.good();
}

// Đọc và giải mã một trường chuỗi Base64 bắt buộc trong JSON; trả std::nullopt nếu thiếu hoặc sai.
std::optional<std::vector<std::uint8_t>> decodeRequiredB64(const nlohmann::json& j,
                                                           const char* field) {
    if (!j.contains(field) || !j.at(field).is_string()) return std::nullopt;
    return crypto::fromBase64(j.at(field).get<std::string>());
}

// Giải mã khóa riêng của ghi chú (`wrapped_key_b64`) bằng `master_key` qua AES-256-GCM.
std::optional<std::vector<std::uint8_t>> unwrapNoteKey(
    const nlohmann::json& j,
    const std::vector<std::uint8_t>& master_key) {
    const auto wrapped_key = decodeRequiredB64(j, "wrapped_key_b64");
    const auto wrap_iv = decodeRequiredB64(j, "key_wrap_iv_b64");
    const auto wrap_tag = decodeRequiredB64(j, "key_wrap_tag_b64");
    if (!wrapped_key || !wrap_iv || !wrap_tag) return std::nullopt;
    crypto::AesGcmPayload wrap_payload{*wrapped_key, *wrap_iv, *wrap_tag};
    return crypto::aes256GcmDecrypt(wrap_payload, master_key);
}

// Tạo context info cho HKDF-SHA256 gắn chặt sender, recipient và note_id.
std::vector<std::uint8_t> buildE2eeHkdfInfo(const std::string& sender,
                                            const std::string& recipient,
                                            const std::string& note_id) {
    const std::string info =
        "secnote-e2ee-session-v1|" + sender + "|" + recipient + "|" + note_id;
    return std::vector<std::uint8_t>(info.begin(), info.end());
}

}  // namespace

RemoteNoteService::RemoteNoteService(std::string server_url, bool low_cost_kdf)
    : api_(std::move(server_url)), low_cost_kdf_(low_cost_kdf) {}

RemoteNoteService::~RemoteNoteService() {
    if (!master_key_.empty()) {
        crypto::secureZero(master_key_.data(), master_key_.size());
        master_key_.clear();
    }
    if (!e2ee_private_key_.empty()) {
        crypto::secureZero(e2ee_private_key_.data(), e2ee_private_key_.size());
        e2ee_private_key_.clear();
    }
    e2ee_public_key_.clear();
}

Result RemoteNoteService::registerUser(const std::string& user, const std::string& pass) {
    const nlohmann::json payload{{"username", user}, {"password", pass}};
    const auto resp = api_.post("/api/v1/auth/register", payload.dump());
    if (!resp.transportOk() || resp.status_code != 201) {
        return {false, extractErrorMessage(resp)};
    }
    return {true, extractMessage(resp, "Đăng ký thành công.")};
}

Result RemoteNoteService::login(const std::string& user, const std::string& pass) {
    const nlohmann::json payload{{"username", user}, {"password", pass}};
    const auto resp = api_.post("/api/v1/auth/login", payload.dump());
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }
    try {
        const auto j = nlohmann::json::parse(resp.body);
        if (!j.contains("token") || !j.at("token").is_string()) {
            return {false, "Phản hồi server thiếu token."};
        }
        const auto salt = decodeRequiredB64(j, "kdf_salt_b64");
        if (!salt.has_value() || salt->size() != crypto::kKdfSaltBytes) {
            return {false, "Phản hồi server thiếu hoặc sai kdf_salt_b64."};
        }

        auto derived = crypto::deriveMasterKey(pass, *salt, low_cost_kdf_);
        if (!master_key_.empty()) {
            crypto::secureZero(master_key_.data(), master_key_.size());
        }
        master_key_ = std::move(derived);
        token_ = j.at("token").get<std::string>();
        user_ = user;

        const std::string e2ee_label = "secnote-e2ee-x25519-v1";
        auto e2ee_seed = crypto::hkdfSha256(
            master_key_, {}, std::vector<std::uint8_t>(e2ee_label.begin(), e2ee_label.end()),
            crypto::kX25519KeyBytes);
        KeyWiper wipe_seed{e2ee_seed};
        auto kp = crypto::x25519KeyPairFromSeed(e2ee_seed);
        if (!e2ee_private_key_.empty()) {
            crypto::secureZero(e2ee_private_key_.data(), e2ee_private_key_.size());
        }
        e2ee_private_key_ = std::move(kp.private_key);
        e2ee_public_key_ = std::move(kp.public_key);

        const nlohmann::json pub_body{{"public_key_b64", crypto::toBase64(e2ee_public_key_)}};
        api_.put("/api/v1/e2ee/public-key", pub_body.dump(), token_);

        return {true, extractMessage(resp, "Đăng nhập thành công.")};
    } catch (const std::exception& e) {
        return {false, std::string("Lỗi xử lý đăng nhập: ") + e.what()};
    }
}

void RemoteNoteService::logout() {
    if (!token_.empty()) {
        api_.post("/api/v1/auth/logout", "", token_);
    }
    if (!master_key_.empty()) {
        crypto::secureZero(master_key_.data(), master_key_.size());
        master_key_.clear();
    }
    if (!e2ee_private_key_.empty()) {
        crypto::secureZero(e2ee_private_key_.data(), e2ee_private_key_.size());
        e2ee_private_key_.clear();
    }
    e2ee_public_key_.clear();
    token_.clear();
    user_.clear();
}

std::string RemoteNoteService::currentUser() const {
    return user_;
}

Result RemoteNoteService::upload(const std::string& path) {
    if (token_.empty() || master_key_.size() != crypto::kAes256KeyBytes) {
        return {false, "Vui lòng đăng nhập trước khi tải lên ghi chú."};
    }

    const auto content = readBinaryFile(path);
    if (!content.has_value()) {
        return {false, "Không đọc được file: " + path};
    }

    const std::string filename = std::filesystem::path(path).filename().string();
    const std::vector<std::uint8_t> name_bytes(filename.begin(), filename.end());

    auto note_key = crypto::randomBytes(crypto::kAes256KeyBytes);
    KeyWiper wipe_note_key{note_key};

    const auto content_enc = crypto::aes256GcmEncrypt(*content, note_key);
    const auto meta_enc = crypto::packAesGcm(crypto::aes256GcmEncrypt(name_bytes, note_key));
    const auto key_wrap = crypto::aes256GcmEncrypt(note_key, master_key_);

    const nlohmann::json body{
        {"encrypted_meta_b64", crypto::toBase64(meta_enc)},
        {"ciphertext_b64", crypto::toBase64(content_enc.ciphertext)},
        {"iv_b64", crypto::toBase64(content_enc.iv)},
        {"auth_tag_b64", crypto::toBase64(content_enc.auth_tag)},
        {"wrapped_key_b64", crypto::toBase64(key_wrap.ciphertext)},
        {"key_wrap_iv_b64", crypto::toBase64(key_wrap.iv)},
        {"key_wrap_tag_b64", crypto::toBase64(key_wrap.auth_tag)},
    };

    const auto resp = api_.post("/api/v1/notes", body.dump(), token_);
    if (!resp.transportOk() || resp.status_code != 201) {
        return {false, extractErrorMessage(resp)};
    }
    try {
        const auto j = nlohmann::json::parse(resp.body);
        const std::string note_id = j.at("note_id").get<std::string>();
        return {true, "Đã tải lên thành công. ID: " + note_id};
    } catch (const nlohmann::json::exception&) {
        return {false, "Phản hồi server thiếu note_id."};
    }
}

std::vector<Note> RemoteNoteService::listNotes() const {
    if (token_.empty() || master_key_.size() != crypto::kAes256KeyBytes) {
        return {};
    }

    const auto resp = api_.get("/api/v1/notes", token_);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {};
    }

    std::vector<Note> result;
    try {
        const auto j = nlohmann::json::parse(resp.body);
        if (!j.contains("notes") || !j.at("notes").is_array()) return {};

        for (const auto& item : j.at("notes")) {
            Note note;
            note.id = item.at("note_id").get<std::string>();
            note.shared = item.value("has_active_share", false);
            note.name = "(không giải mã được tên)";

            auto note_key_opt = unwrapNoteKey(item, master_key_);
            if (note_key_opt.has_value()) {
                KeyWiper wipe_key{*note_key_opt};
                const auto meta_blob = decodeRequiredB64(item, "encrypted_meta_b64");
                if (meta_blob.has_value()) {
                    const auto unpacked = crypto::unpackAesGcm(*meta_blob);
                    if (unpacked.has_value()) {
                        const auto name_bytes = crypto::aes256GcmDecrypt(*unpacked, *note_key_opt);
                        if (name_bytes.has_value()) {
                            note.name.assign(name_bytes->begin(), name_bytes->end());
                        }
                    }
                }
            }
            result.push_back(std::move(note));
        }
    } catch (const nlohmann::json::exception&) {
        return {};
    }
    return result;
}

Result RemoteNoteService::download(const std::string& id, const std::string& outPath) {
    if (token_.empty() || master_key_.size() != crypto::kAes256KeyBytes) {
        return {false, "Vui lòng đăng nhập trước khi tải ghi chú."};
    }

    const auto resp = api_.get("/api/v1/notes/" + id, token_);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }

    try {
        const auto j = nlohmann::json::parse(resp.body);
        auto note_key_opt = unwrapNoteKey(j, master_key_);
        if (!note_key_opt.has_value()) {
            return {false, "Không giải mã được khóa ghi chú (sai Master Key hoặc dữ liệu hỏng)."};
        }
        KeyWiper wipe_key{*note_key_opt};

        const auto ciphertext = decodeRequiredB64(j, "ciphertext_b64");
        const auto iv = decodeRequiredB64(j, "iv_b64");
        const auto auth_tag = decodeRequiredB64(j, "auth_tag_b64");
        if (!ciphertext || !iv || !auth_tag) {
            return {false, "Phản hồi server thiếu dữ liệu mã hóa."};
        }

        const auto plaintext =
            crypto::aes256GcmDecrypt({*ciphertext, *iv, *auth_tag}, *note_key_opt);
        if (!plaintext.has_value()) {
            return {false, "Xác thực GCM thất bại: dữ liệu có thể đã bị chỉnh sửa."};
        }

        if (!writeBinaryFile(outPath, *plaintext)) {
            return {false, "Không ghi được file đầu ra: " + outPath};
        }
        return {true, "Đã tải xuống và giải mã thành công: " + outPath};
    } catch (const nlohmann::json::exception&) {
        return {false, "Phản hồi JSON từ server không hợp lệ."};
    }
}

Result RemoteNoteService::remove(const std::string& id) {
    if (token_.empty()) {
        return {false, "Vui lòng đăng nhập trước khi xóa ghi chú."};
    }
    const auto resp = api_.del("/api/v1/notes/" + id, token_);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }
    return {true, extractMessage(resp, "Đã xóa ghi chú.")};
}

Result RemoteNoteService::share(const std::string& id, int minutes, int maxViews) {
    if (minutes <= 0) {
        return {false, "Số phút hết hạn phải lớn hơn 0."};
    }
    return shareWithTtlSeconds(id, static_cast<std::int64_t>(minutes) * 60, maxViews, false);
}

Result RemoteNoteService::shareWithTtlSeconds(const std::string& id,
                                              std::int64_t ttl_seconds,
                                              int max_views,
                                              bool require_auth) {
    if (token_.empty() || master_key_.size() != crypto::kAes256KeyBytes) {
        return {false, "Vui lòng đăng nhập trước khi chia sẻ ghi chú."};
    }
    if (ttl_seconds <= 0) {
        return {false, "Thời gian hết hạn phải lớn hơn 0 giây."};
    }
    if (max_views < 0) {
        return {false, "Số lượt xem tối đa không được âm."};
    }

    // Lấy wrapped_key của ghi chú để giải mã note_key cục bộ (không bao giờ gửi note_key lên server).
    const auto note_resp = api_.get("/api/v1/notes/" + id, token_);
    if (!note_resp.transportOk() || note_resp.status_code != 200) {
        return {false, extractErrorMessage(note_resp)};
    }

    std::string key_b64url;
    try {
        const auto note_json = nlohmann::json::parse(note_resp.body);
        auto note_key_opt = unwrapNoteKey(note_json, master_key_);
        if (!note_key_opt.has_value()) {
            return {false, "Không giải mã được khóa ghi chú để tạo URL chia sẻ."};
        }
        KeyWiper wipe_key{*note_key_opt};
        key_b64url = crypto::toBase64Url(*note_key_opt);
    } catch (const nlohmann::json::exception&) {
        return {false, "Phản hồi ghi chú từ server không hợp lệ."};
    }

    const nlohmann::json req_body{
        {"note_id", id},
        {"ttl_seconds", ttl_seconds},
        {"max_views", max_views},
        {"require_auth", require_auth},
    };
    const auto share_resp = api_.post("/api/v1/shares", req_body.dump(), token_);
    if (!share_resp.transportOk() || share_resp.status_code != 201) {
        if (!key_b64url.empty()) crypto::secureZero(key_b64url.data(), key_b64url.size());
        return {false, extractErrorMessage(share_resp)};
    }

    try {
        const auto j = nlohmann::json::parse(share_resp.body);
        const std::string base_url = j.at("share_url_base").get<std::string>();
        const std::string full_url = server::appendKeyFragment(base_url, key_b64url);
        crypto::secureZero(key_b64url.data(), key_b64url.size());
        return {true, "URL chia sẻ: " + full_url};
    } catch (const nlohmann::json::exception&) {
        if (!key_b64url.empty()) crypto::secureZero(key_b64url.data(), key_b64url.size());
        return {false, "Phản hồi tạo liên kết chia sẻ không hợp lệ."};
    }
}

Result RemoteNoteService::openUrl(const std::string& url, const std::string& outPath) {
    const auto parts = server::parseShareUrl(url);
    if (!parts.has_value() || !parts->key_b64url.has_value()) {
        return {false, "URL chia sẻ không hợp lệ hoặc thiếu khóa #k=."};
    }

    auto key_opt = crypto::fromBase64Url(*parts->key_b64url);
    if (!key_opt.has_value() || key_opt->size() != crypto::kAes256KeyBytes) {
        return {false, "Khóa #k= trong URL không hợp lệ (cần đúng 32 byte Base64URL)."};
    }
    KeyWiper wipe_key{*key_opt};

    // ApiClient cũng tự cắt #fragment; cắt trước ở đây để tường minh nguyên tắc Zero-Knowledge.
    const std::string clean_url = server::stripFragment(url);
    const std::optional<std::string> opt_token =
        token_.empty() ? std::nullopt : std::optional<std::string>(token_);
    const auto resp = api_.get(clean_url, opt_token);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }

    try {
        const auto j = nlohmann::json::parse(resp.body);
        const auto ciphertext = decodeRequiredB64(j, "ciphertext_b64");
        const auto iv = decodeRequiredB64(j, "iv_b64");
        const auto auth_tag = decodeRequiredB64(j, "auth_tag_b64");
        if (!ciphertext || !iv || !auth_tag) {
            return {false, "Phản hồi server thiếu dữ liệu mã hóa."};
        }

        const auto plaintext =
            crypto::aes256GcmDecrypt({*ciphertext, *iv, *auth_tag}, *key_opt);
        if (!plaintext.has_value()) {
            return {false, "Giải mã thất bại: sai khóa #k= hoặc dữ liệu đã bị chỉnh sửa."};
        }
        if (!writeBinaryFile(outPath, *plaintext)) {
            return {false, "Không ghi được file đầu ra: " + outPath};
        }
        return {true, "Đã mở và giải mã ghi chú: " + outPath};
    } catch (const nlohmann::json::exception&) {
        return {false, "Phản hồi JSON từ server không hợp lệ."};
    }
}

Result RemoteNoteService::revoke(const std::string& id) {
    if (token_.empty()) {
        return {false, "Vui lòng đăng nhập trước khi thu hồi liên kết chia sẻ."};
    }
    const auto resp = api_.del("/api/v1/shares/" + id, token_);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }
    return {true, extractMessage(resp, "Đã thu hồi liên kết chia sẻ.")};
}

Result RemoteNoteService::shareToUser(const std::string& id, const std::string& recipient) {
    if (token_.empty() || master_key_.size() != crypto::kAes256KeyBytes) {
        return {false, "Vui lòng đăng nhập trước khi chia sẻ E2EE."};
    }
    if (id.empty() || recipient.empty()) {
        return {false, "Thiếu ID ghi chú hoặc tên người nhận."};
    }
    if (recipient == user_) {
        return {false, "Không thể tự chia sẻ E2EE cho chính mình."};
    }

    const auto note_resp = api_.get("/api/v1/notes/" + id, token_);
    if (!note_resp.transportOk() || note_resp.status_code != 200) {
        return {false, extractErrorMessage(note_resp)};
    }
    const auto pub_resp = api_.get("/api/v1/e2ee/public-key/" + recipient, token_);
    if (!pub_resp.transportOk() || pub_resp.status_code != 200) {
        return {false, extractErrorMessage(pub_resp)};
    }

    try {
        const auto note_json = nlohmann::json::parse(note_resp.body);
        auto note_key_opt = unwrapNoteKey(note_json, master_key_);
        if (!note_key_opt.has_value()) {
            return {false, "Không mở được khóa ghi chú bằng Master Key."};
        }
        KeyWiper wipe_note_key{*note_key_opt};

        const auto pub_json = nlohmann::json::parse(pub_resp.body);
        const auto recipient_pub = decodeRequiredB64(pub_json, "public_key_b64");
        if (!recipient_pub.has_value() || recipient_pub->size() != crypto::kX25519KeyBytes) {
            return {false, "Khóa công khai E2EE của người nhận không hợp lệ."};
        }

        auto eph = crypto::generateX25519KeyPair();
        KeyWiper wipe_eph{eph.private_key};

        auto shared_opt = crypto::x25519SharedSecret(eph.private_key, *recipient_pub);
        if (!shared_opt.has_value()) {
            return {false, "Không thể tính bí mật chung X25519 với người nhận."};
        }
        KeyWiper wipe_shared{*shared_opt};

        auto session_key = crypto::hkdfSha256(
            *shared_opt, {}, buildE2eeHkdfInfo(user_, recipient, id), crypto::kAes256KeyBytes);
        KeyWiper wipe_session{session_key};

        const auto wrapped = crypto::aes256GcmEncrypt(*note_key_opt, session_key);

        const nlohmann::json body{
            {"note_id", id},
            {"recipient_username", recipient},
            {"ephemeral_pub_b64", crypto::toBase64(eph.public_key)},
            {"wrapped_key_b64", crypto::toBase64(wrapped.ciphertext)},
            {"wrap_iv_b64", crypto::toBase64(wrapped.iv)},
            {"wrap_tag_b64", crypto::toBase64(wrapped.auth_tag)},
        };

        const auto share_resp = api_.post("/api/v1/e2ee/shares", body.dump(), token_);
        if (!share_resp.transportOk() || share_resp.status_code != 201) {
            return {false, extractErrorMessage(share_resp)};
        }
        const auto share_json = nlohmann::json::parse(share_resp.body);
        const std::string share_id = share_json.at("e2ee_share_id").get<std::string>();
        return {true, "Đã chia sẻ E2EE thành công. Share ID: " + share_id};
    } catch (const std::exception& e) {
        return {false, std::string("Lỗi chia sẻ E2EE: ") + e.what()};
    }
}

Result RemoteNoteService::receive(const std::string& shareId, const std::string& outPath) {
    if (token_.empty() || e2ee_private_key_.size() != crypto::kX25519KeyBytes) {
        return {false, "Vui lòng đăng nhập trước khi nhận ghi chú E2EE."};
    }
    if (shareId.empty() || outPath.empty()) {
        return {false, "Thiếu Share ID hoặc đường dẫn lưu file."};
    }

    const auto resp = api_.get("/api/v1/e2ee/shares/" + shareId, token_);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }

    try {
        const auto j = nlohmann::json::parse(resp.body);
        const std::string note_id = j.at("note_id").get<std::string>();
        const std::string sender = j.at("sender_username").get<std::string>();
        const std::string recipient = j.at("recipient_username").get<std::string>();

        const auto eph_pub = decodeRequiredB64(j, "ephemeral_pub_b64");
        const auto wrapped_key = decodeRequiredB64(j, "wrapped_key_b64");
        const auto wrap_iv = decodeRequiredB64(j, "wrap_iv_b64");
        const auto wrap_tag = decodeRequiredB64(j, "wrap_tag_b64");
        const auto ciphertext = decodeRequiredB64(j, "ciphertext_b64");
        const auto iv = decodeRequiredB64(j, "iv_b64");
        const auto auth_tag = decodeRequiredB64(j, "auth_tag_b64");
        if (!eph_pub || !wrapped_key || !wrap_iv || !wrap_tag || !ciphertext || !iv || !auth_tag) {
            return {false, "Phản hồi chia sẻ E2EE thiếu trường dữ liệu."};
        }

        auto shared_opt = crypto::x25519SharedSecret(e2ee_private_key_, *eph_pub);
        if (!shared_opt.has_value()) {
            return {false, "Không thể tính bí mật chung X25519."};
        }
        KeyWiper wipe_shared{*shared_opt};

        auto session_key = crypto::hkdfSha256(
            *shared_opt, {}, buildE2eeHkdfInfo(sender, recipient, note_id),
            crypto::kAes256KeyBytes);
        KeyWiper wipe_session{session_key};

        crypto::AesGcmPayload wrap_payload{*wrapped_key, *wrap_iv, *wrap_tag};
        auto note_key_opt = crypto::aes256GcmDecrypt(wrap_payload, session_key);
        if (!note_key_opt.has_value()) {
            return {false, "Giải mã khóa phiên E2EE thất bại (sai khóa hoặc dữ liệu bị sửa)."};
        }
        KeyWiper wipe_note_key{*note_key_opt};

        crypto::AesGcmPayload content_payload{*ciphertext, *iv, *auth_tag};
        const auto plaintext = crypto::aes256GcmDecrypt(content_payload, *note_key_opt);
        if (!plaintext.has_value()) {
            return {false, "Giải mã nội dung ghi chú E2EE thất bại."};
        }
        if (!writeBinaryFile(outPath, *plaintext)) {
            return {false, "Không ghi được file đầu ra: " + outPath};
        }
        return {true, "Đã nhận và giải mã ghi chú E2EE tới: " + outPath};
    } catch (const std::exception& e) {
        return {false, std::string("Lỗi nhận ghi chú E2EE: ") + e.what()};
    }
}

Result RemoteNoteService::revokeE2eeShare(const std::string& e2ee_share_id) {
    if (token_.empty()) {
        return {false, "Vui lòng đăng nhập trước khi thu hồi chia sẻ E2EE."};
    }
    const auto resp = api_.del("/api/v1/e2ee/shares/" + e2ee_share_id, token_);
    if (!resp.transportOk() || resp.status_code != 200) {
        return {false, extractErrorMessage(resp)};
    }
    return {true, extractMessage(resp, "Đã thu hồi chia sẻ E2EE.")};
}

}  // namespace secnote::client
