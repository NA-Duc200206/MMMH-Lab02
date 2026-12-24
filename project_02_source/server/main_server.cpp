// ============================================================================
// File: main_server.cpp — Điểm khởi chạy máy chủ SecNote (`secnote_server`)
// Vai trò: Lắp ráp và khởi động cả 4 phân hệ trên cùng một tiến trình HTTP:
//          - Phần 1: Xác thực (`PasswordHasher`, `TokenService`, `UserStore`, `AuthService`).
//          - Phần 2: Lưu trữ ghi chú mã hóa Zero-Knowledge (`NoteStore`).
//          - Phần 3: Chia sẻ đầu-cuối E2EE X25519 (lưu trên `ServerDb`).
//          - Phần 4: URL chia sẻ tạm thời có TTL / `max_views` (`ShareService`).
// ============================================================================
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

// ----------------------------------------------------------------------------
// main
// - Giai đoạn 1: Đăng ký signal handler (SIGINT/SIGTERM) để dừng server an toàn.
// - Giai đoạn 2: Đọc biến môi trường cấu hình và tạo thư mục secrets/data/storage.
// - Giai đoạn 3: Khởi tạo Phần 1 (Auth) và mutex `auth_mu` đồng bộ đa luồng.
// - Giai đoạn 4: Khởi tạo Phần 2, 3, 4 (ServerDb WAL, NoteStore, ShareService).
// - Giai đoạn 5: Đăng ký 18 REST API endpoint vào HttpRouter và bật HttpServer.
// - Giai đoạn 6: Chờ tín hiệu tắt rồi đóng daemon libmicrohttpd gọn gàng.
// ----------------------------------------------------------------------------
int main() {
    // Bước 1: Đăng ký handler cho SIGINT (Ctrl+C) và SIGTERM để dừng an toàn thay vì ngắt đột ngột.
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    try {
        // Bước 2: Đọc cấu hình từ biến môi trường (nếu không đặt thì dùng giá trị mặc định cục bộ).
        const std::string host = getEnvOrDefault("SECNOTE_HOST", "127.0.0.1");
        const std::uint16_t port = static_cast<std::uint16_t>(
            std::stoi(getEnvOrDefault("SECNOTE_PORT", "8080")));
        const std::string db_path = getEnvOrDefault("SECNOTE_DB_PATH", "data/notes.db");
        const std::string storage_dir = getEnvOrDefault("SECNOTE_STORAGE_DIR", "storage");

        // Đảm bảo các thư mục chứa khóa bí mật, file SQLite và file ciphertext đã tồn tại.
        std::filesystem::create_directories("secrets");
        const std::filesystem::path db_file(db_path);
        if (db_file.has_parent_path()) std::filesystem::create_directories(db_file.parent_path());
        std::filesystem::create_directories(storage_dir);

        // Bước 3: Khởi tạo Phần 1 (Auth): nạp/tạo khóa bí mật quyền 0600 (pepper.key, jwt.key; JWT sống 3600s).
        PasswordHasher hasher(loadOrCreateSecretFile("secrets/pepper.key"));
        TokenService tokens(loadOrCreateSecretFile("secrets/jwt.key"), 3600);
        UserStore user_store(db_path);
        AuthService auth_service(user_store, hasher, tokens);
        // Mutex bảo vệ AuthService/UserStore vì libmicrohttpd chạy mỗi kết nối trên 1 thread riêng.
        std::mutex auth_mu;

        // Bước 4: Khởi tạo Phần 2, 3, 4 trên cùng file SQLite (chế độ WAL hỗ trợ đọc/ghi đồng thời).
        secnote::server::ServerDb server_db(db_path);
        server_db.initializeSchema();
        secnote::server::NoteStore note_store(server_db, storage_dir);
        const std::string base_url = "http://" + host + ":" + std::to_string(port);
        secnote::server::ShareService share_service(server_db, note_store, base_url);

        // Bước 5: Đăng ký toàn bộ 18 REST API endpoint và khởi chạy HTTP server (libmicrohttpd).
        secnote::http::HttpRouter router;
        secnote::server::registerRoutes(
            router, auth_service, auth_mu, server_db, note_store, share_service);

        secnote::http::HttpServer server(host, port, router);
        if (!server.start()) {
            std::cerr << "[ERROR] Không khởi động được server tại " << host << ":" << port << "\n";
            return 1;
        }

        // Bước 6: Giữ tiến trình hoạt động cho tới khi nhận tín hiệu tắt rồi đóng HTTP server gọn gàng.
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
