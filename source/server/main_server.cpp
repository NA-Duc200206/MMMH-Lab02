#include "common/config.h"
#include "common/crypto_aes_gcm.h"
#include "server/access_control/share_service.h"
#include "server/auth/auth_service.h"
#include "server/auth/jwt_manager.h"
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

std::vector<std::uint8_t> loadJwtSecret() {
    const char* env_secret = std::getenv("SECNOTE_JWT_SECRET");
    if (env_secret != nullptr && *env_secret != '\0') {
        const std::string s(env_secret);
        if (s.size() >= secnote::common::kJwtSecretMinBytes) {
            return std::vector<std::uint8_t>(s.begin(), s.end());
        }
        std::cerr << "[WARN] SECNOTE_JWT_SECRET is shorter than "
                  << secnote::common::kJwtSecretMinBytes
                  << " bytes; generating ephemeral CSPRNG secret instead.\n";
    } else {
        std::cerr << "[WARN] SECNOTE_JWT_SECRET not set; using ephemeral CSPRNG secret.\n";
    }
    return secnote::common::generateRandomBytes(secnote::common::kJwtSecretMinBytes);
}

std::string loadAuthPepper() {
    const char* env_pepper = std::getenv("SECNOTE_AUTH_PEPPER");
    if (env_pepper != nullptr && *env_pepper != '\0') {
        return std::string(env_pepper);
    }
    std::cerr << "[WARN] SECNOTE_AUTH_PEPPER not set; using empty pepper for dev.\n";
    return {};
}

}  // namespace

int main() {
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    const std::string host = getEnvOrDefault("SECNOTE_HOST", std::string(secnote::common::kDefaultHost));
    const std::string port_str =
        getEnvOrDefault("SECNOTE_PORT", std::to_string(secnote::common::kDefaultPort));
    const std::uint16_t port = static_cast<std::uint16_t>(std::stoi(port_str));
    const std::string db_path = getEnvOrDefault("SECNOTE_DB_PATH", "data/secnote.db");
    const std::string storage_dir_str = getEnvOrDefault("SECNOTE_STORAGE_DIR", "storage");

    const std::filesystem::path db_file(db_path);
    if (db_file.has_parent_path()) {
        std::filesystem::create_directories(db_file.parent_path());
    }
    std::filesystem::create_directories(storage_dir_str);

    secnote::server::Database db(db_path);
    db.initializeSchema();

    secnote::server::JwtManager jwt_manager(loadJwtSecret());
    secnote::server::AuthService auth_service(db, jwt_manager, loadAuthPepper());
    secnote::server::NoteService note_service(db);
    secnote::server::E2eeService e2ee_service(db);
    const std::string base_url = "http://" + host + ":" + std::to_string(port);
    secnote::server::ShareService share_service(db, note_service, base_url);

    secnote::server::HttpRouter router;
    router.get("/api/v1/health", [](const secnote::server::HttpRequest&) {
        return secnote::server::HttpResponse::json(200, nlohmann::json{{"status", "ok"}});
    });
    secnote::server::registerAuthRoutes(router, auth_service);
    secnote::server::registerNoteRoutes(router, note_service, auth_service);
    secnote::server::registerE2eeRoutes(router, e2ee_service, auth_service);
    secnote::server::registerShareRoutes(router, share_service, auth_service);

    secnote::server::HttpServer server(host, port, router);
    if (!server.start()) {
        std::cerr << "[ERROR] Failed to start server on " << host << ":" << port << "\n";
        return 1;
    }

    std::cout << "[INFO] SecNote server listening on " << base_url << "\n";

    while (!g_shutdown_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    std::cout << "[INFO] Shutting down server...\n";
    server.stop();
    return 0;
}
