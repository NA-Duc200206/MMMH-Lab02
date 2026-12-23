#include "cli.h"
#include "client/remote_note_service.h"

#include <cstdlib>
#include <string>

// Điểm khởi chạy SecNote client: đọc SECNOTE_SERVER_URL, tạo RemoteNoteService và mở giao diện CLI.
int main() {
    const char* env_url = std::getenv("SECNOTE_SERVER_URL");
    const std::string server_url =
        (env_url != nullptr && *env_url != '\0') ? env_url : "http://127.0.0.1:8080";

    secnote::client::RemoteNoteService service(server_url);
    runCli(service);
    return 0;
}
