#include "client/remote_note_service.h"

#include "common/crypto_utils.h"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace secnote::client {
namespace {

struct KeyWiper {
    std::vector<std::uint8_t>& key;
    ~KeyWiper() {
        if (!key.empty()) {
            crypto::secureZero(key.data(), key.size());
            key.clear();
        }
    }
};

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

std::optional<std::vector<std::uint8_t>> decodeRequiredB64(const nlohmann::json& j,
                                                           const char* field) {
    if (!j.contains(field) || !j.at(field).is_string()) return std::nullopt;
    return crypto::fromBase64(j.at(field).get<std::string>());
}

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

}  // namespace

RemoteNoteService::RemoteNoteService(std::string server_url, bool low_cost_kdf)
    : api_(std::move(server_url)), low_cost_kdf_(low_cost_kdf) {}

RemoteNoteService::~RemoteNoteService() {
    if (!master_key_.empty()) {
        crypto::secureZero(master_key_.data(), master_key_.size());
        master_key_.clear();
    }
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

Result RemoteNoteService::share(const std::string& /*id*/, int /*minutes*/, int /*maxViews*/) {
    return {false, "TODO: Part 4 - chưa cài đặt tạo URL chia sẻ tạm thời."};
}

Result RemoteNoteService::openUrl(const std::string& /*url*/, const std::string& /*outPath*/) {
    return {false, "TODO: Part 4 - chưa cài đặt mở URL chia sẻ tạm thời."};
}

Result RemoteNoteService::revoke(const std::string& /*id*/) {
    return {false, "TODO: Part 4 - chưa cài đặt thu hồi URL chia sẻ."};
}

Result RemoteNoteService::shareToUser(const std::string& /*id*/,
                                      const std::string& /*recipient*/) {
    return {false, "TODO: Part 3 - chưa cài đặt chia sẻ E2EE."};
}

Result RemoteNoteService::receive(const std::string& /*shareId*/,
                                  const std::string& /*outPath*/) {
    return {false, "TODO: Part 3 - chưa cài đặt nhận ghi chú E2EE."};
}

}  // namespace secnote::client
