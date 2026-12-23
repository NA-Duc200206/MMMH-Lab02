#include "auth_service.h"
#include "secret_file.h"
#include "server/http_server.h"
#include "server/note_store.h"
#include "server/routes.h"
#include "server/server_db.h"
#include "server/share_service.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_shutdown_requested{false};

// Đặt cờ yêu cầu tắt server an toàn khi nhận tín hiệu SIGINT hoặc SIGTERM.
void handleSignal(int /*signum*/) { g_shutdown_requested.store(true); }

// Đọc biến môi trường `name`; trả `fallback` nếu biến chưa đặt hoặc rỗng.
std::string getEnvOrDefault(const char* name, const std::string& fallback) {
    const char* val = std::getenv(name);
    return (val != nullptr && *val != '\0') ? std::string(val) : fallback;
}

}  // namespace

// Điểm khởi chạy SecNote server: nạp khóa/DB, khởi tạo Auth/NoteStore/ShareService, đăng ký routes và chạy HTTP server.
int main() {
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    try {
        const std::string host = getEnvOrDefault("SECNOTE_HOST", "127.0.0.1");
        const std::uint16_t port = static_cast<std::uint16_t>(
            std::stoi(getEnvOrDefault("SECNOTE_PORT", "8080")));
        const std::string db_path = getEnvOrDefault("SECNOTE_DB_PATH", "data/notes.db");
        const std::string storage_dir = getEnvOrDefault("SECNOTE_STORAGE_DIR", "storage");

        std::filesystem::create_directories("secrets");
        const std::filesystem::path db_file(db_path);
        if (db_file.has_parent_path()) std::filesystem::create_directories(db_file.parent_path());
        std::filesystem::create_directories(storage_dir);

        PasswordHasher hasher(loadOrCreateSecretFile("secrets/pepper.key"));
        TokenService tokens(loadOrCreateSecretFile("secrets/jwt.key"), 3600);
        UserStore user_store(db_path);
        AuthService auth_service(user_store, hasher, tokens);
        std::mutex auth_mu;

        secnote::server::ServerDb server_db(db_path);
        server_db.initializeSchema();
        secnote::server::NoteStore note_store(server_db, storage_dir);
        const std::string base_url = "http://" + host + ":" + std::to_string(port);
        secnote::server::ShareService share_service(server_db, note_store, base_url);

        secnote::http::HttpRouter router;
        secnote::server::registerRoutes(
            router, auth_service, auth_mu, server_db, note_store, share_service);

        secnote::http::HttpServer server(host, port, router);
        if (!server.start()) {
            std::cerr << "[ERROR] Không khởi động được server tại " << host << ":" << port << "\n";
            return 1;
        }

        std::cout << "[INFO] SecNote server listening on " << base_url << "\n";
        while (!g_shutdown_requested.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }

        std::cout << "[INFO] Đang tắt server...\n";
        server.stop();
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] Lỗi khởi tạo server: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
