#include "common/clock.h"
#include "common/config.h"
#include "common/crypto_aes_gcm.h"
#include "server/access_control/expiration_sweeper.h"
#include "server/access_control/share_crypto.h"
#include "server/access_control/share_repository.h"
#include "server/access_control/share_service.h"
#include "server/auth/auth_service.h"
#include "server/db/database.h"
#include "server/e2ee/e2ee_service.h"
#include "server/http/http_server.h"
#include "server/http/router.h"
#include "server/notes/note_service.h"
#include "server/routes/auth_routes.h"
#include "server/routes/e2ee_routes.h"
#include "server/routes/note_routes.h"
#include "server/routes/share_routes.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<bool> g_shutdown_requested{false};

void handleSignal(int /*signum*/) {
    g_shutdown_requested.store(true);
}

std::string getEnvOrDefault(const char* name, const std::string& fallback) {
    const char* val = std::getenv(name);
    if (val == nullptr || *val == '\0') {
        return fallback;
    }
    return std::string(val);
}

std::vector<std::uint8_t> loadLinkSecret() {
    const char* env_secret = std::getenv("LAB02_LINK_SECRET");
    if (env_secret != nullptr && *env_secret != '\0') {
        const std::string s(env_secret);
        if (s.size() >= lab02::common::kLinkSecretMinBytes) {
            return std::vector<std::uint8_t>(s.begin(), s.end());
        }
        std::cerr << "[WARN] LAB02_LINK_SECRET is shorter than "
                  << lab02::common::kLinkSecretMinBytes
                  << " bytes; generating ephemeral CSPRNG secret instead.\n";
    } else {
        std::cerr << "[WARN] LAB02_LINK_SECRET not set; using ephemeral CSPRNG secret.\n";
    }
    return lab02::common::generateRandomBytes(lab02::common::kLinkSecretMinBytes);
}

}  // namespace

int main() {
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    const std::string host = getEnvOrDefault("LAB02_HOST", std::string(lab02::common::kDefaultHost));
    const std::string port_str =
        getEnvOrDefault("LAB02_PORT", std::to_string(lab02::common::kDefaultPort));
    const std::uint16_t port = static_cast<std::uint16_t>(std::stoi(port_str));
    const std::string db_path = getEnvOrDefault("LAB02_DB_PATH", "data/lab02.db");
    const std::string storage_dir_str = getEnvOrDefault("LAB02_STORAGE_DIR", "storage");

    const std::filesystem::path db_file(db_path);
    if (db_file.has_parent_path()) {
        std::filesystem::create_directories(db_file.parent_path());
    }
    const std::filesystem::path storage_dir(storage_dir_str);
    std::filesystem::create_directories(storage_dir);

    lab02::server::Database db(db_path);
    db.initializeSchema();

    lab02::common::SystemClock clock;
    lab02::server::AuthService auth_service(db);
    lab02::server::NoteService note_service(db);
    lab02::server::E2eeService e2ee_service(db);

    lab02::server::ShareCrypto share_crypto(loadLinkSecret());
    lab02::server::ShareRepository share_repo(db);
    const std::string base_url = "http://" + host + ":" + std::to_string(port);
    lab02::server::ShareService share_service(
        share_repo, share_crypto, note_service, clock, storage_dir, base_url);

    lab02::server::ExpirationSweeper sweeper(
        share_service, std::chrono::seconds(lab02::common::kDefaultSweepIntervalSeconds));

    lab02::server::HttpRouter router;
    router.get("/api/v1/health", [](const lab02::server::HttpRequest&) {
        return lab02::server::HttpResponse::json(200, nlohmann::json{{"status", "ok"}});
    });
    lab02::server::registerAuthRoutes(router, auth_service);
    lab02::server::registerNoteRoutes(router, note_service, auth_service);
    lab02::server::registerE2eeRoutes(router, e2ee_service, auth_service);
    lab02::server::registerShareRoutes(router, share_service, auth_service);

    lab02::server::HttpServer server(host, port, router);
    if (!server.start()) {
        std::cerr << "[ERROR] Failed to start server on " << host << ":" << port << "\n";
        return 1;
    }

    sweeper.start();
    std::cout << "[INFO] Lab02 server listening on " << base_url << "\n";

    while (!g_shutdown_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    std::cout << "[INFO] Shutting down server...\n";
    sweeper.stop();
    server.stop();
    return 0;
}
