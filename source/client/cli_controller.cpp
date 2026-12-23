#include "client/cli_controller.h"

#include "client/api_client.h"

#include <iostream>
#include <string>
#include <utility>

namespace secnote::client {

CliController::CliController(std::string server_url) : server_url_(std::move(server_url)) {}

void CliController::printUsage() const {
    std::cout
        << "SecNote — Secure Note Sharing CLI\n"
        << "Server URL: " << server_url_ << " (override via SECNOTE_SERVER_URL)\n\n"
        << "Commands:\n"
        << "  --help | -h                                        Show this help message\n"
        << "  health                                             Check server health\n\n"
        << "  [Part 1 - Auth]\n"
        << "  register <username>                                Register a new account\n"
        << "  login <username>                                   Login and store JWT\n"
        << "  logout                                             Logout and clear session\n\n"
        << "  [Part 2 - Notes]\n"
        << "  upload <file_path>                                 Encrypt & upload a note\n"
        << "  list                                               List your notes\n"
        << "  download <note_id> --out <path>                    Download & decrypt a note\n"
        << "  delete <note_id>                                   Delete a note\n\n"
        << "  [Part 3 - E2EE]\n"
        << "  e2ee-share <note_id> --to <username>               Share via Diffie-Hellman E2EE\n\n"
        << "  [Part 4 - Time-sensitive Access Control]\n"
        << "  share <note_id> --ttl <sec> [--max-views N]\n"
        << "        [--require-auth] [--allow-user <id>]\n"
        << "        [--auto-delete-note]                         Create temporary share URL\n"
        << "  shares                                             List your share links\n"
        << "  revoke <share_id>                                  Revoke & purge a share link\n"
        << "  open-url \"<url>\" --out <path>                      Open & decrypt a share URL\n";
}

int CliController::run(const std::vector<std::string>& args) const {
    if (args.empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
        printUsage();
        return 0;
    }

    const std::string& cmd = args[0];
    if (cmd == "health") {
        ApiClient api(server_url_);
        const auto resp = api.get("/api/v1/health");
        if (!resp.transportOk()) {
            std::cerr << "[ERROR] " << resp.error_message << "\n";
            return 1;
        }
        std::cout << "HTTP " << resp.status_code << ": " << resp.body << "\n";
        return (resp.status_code >= 200 && resp.status_code < 300) ? 0 : 1;
    }

    if (cmd == "register" || cmd == "login" || cmd == "logout" || cmd == "upload" ||
        cmd == "list" || cmd == "download" || cmd == "delete" || cmd == "e2ee-share" ||
        cmd == "share" || cmd == "shares" || cmd == "revoke" || cmd == "open-url") {
        std::cerr << "[INFO] Command '" << cmd << "' is scaffolded and not implemented yet.\n";
        return 2;
    }

    std::cerr << "[ERROR] Unknown command: " << cmd << "\n";
    printUsage();
    return 1;
}

}  // namespace secnote::client
