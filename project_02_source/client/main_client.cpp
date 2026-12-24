// ============================================================================
// File: main_client.cpp — Điểm khởi chạy chương trình khách (`secnote_client`)
// Vai trò: Đọc địa chỉ server từ biến môi trường `SECNOTE_SERVER_URL`, khởi tạo
//          `RemoteNoteService` (Zero-Knowledge client) và chạy vòng lặp CLI.
// ============================================================================
#include "cli.h"
#include "client/remote_note_service.h"

#include <cstdlib>
#include <string>

// Điểm khởi chạy SecNote client: đọc SECNOTE_SERVER_URL, tạo RemoteNoteService và mở giao diện CLI.
int main() {
    // Ưu tiên URL từ biến môi trường SECNOTE_SERVER_URL; mặc định trỏ tới localhost:8080.
    const char* env_url = std::getenv("SECNOTE_SERVER_URL");
    const std::string server_url =
        (env_url != nullptr && *env_url != '\0') ? env_url : "http://127.0.0.1:8080";

    // Khởi tạo tầng xử lý từ xa (tự mã hóa/giải mã ở client) rồi giao cho giao diện CLI.
    secnote::client::RemoteNoteService service(server_url);
    runCli(service);
    return 0;
}
