#include "client/remote_note_service.h"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <utility>

namespace secnote::client {
namespace {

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

}  // namespace

RemoteNoteService::RemoteNoteService(std::string server_url)
    : api_(std::move(server_url)) {}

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
        token_ = j.at("token").get<std::string>();
        user_ = user;
        return {true, extractMessage(resp, "Đăng nhập thành công.")};
    } catch (const nlohmann::json::exception&) {
        return {false, "Phản hồi JSON từ server không hợp lệ."};
    }
}

void RemoteNoteService::logout() {
    if (!token_.empty()) {
        api_.post("/api/v1/auth/logout", "", token_);
    }
    token_.clear();
    user_.clear();
}

std::string RemoteNoteService::currentUser() const {
    return user_;
}

Result RemoteNoteService::upload(const std::string& /*path*/) {
    return {false, "TODO: Part 2 - chưa cài đặt upload ghi chú qua server."};
}

std::vector<Note> RemoteNoteService::listNotes() const {
    return {};
}

Result RemoteNoteService::download(const std::string& /*id*/, const std::string& /*outPath*/) {
    return {false, "TODO: Part 2 - chưa cài đặt download ghi chú qua server."};
}

Result RemoteNoteService::remove(const std::string& /*id*/) {
    return {false, "TODO: Part 2 - chưa cài đặt xóa ghi chú qua server."};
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
