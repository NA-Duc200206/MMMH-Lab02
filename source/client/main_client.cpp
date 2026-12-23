#include "client/cli_controller.h"

#include <cstdlib>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    const char* env_url = std::getenv("SECNOTE_SERVER_URL");
    const std::string server_url =
        (env_url != nullptr && *env_url != '\0') ? env_url : "http://127.0.0.1:8080";

    std::vector<std::string> args;
    args.reserve(static_cast<std::size_t>(argc > 1 ? argc - 1 : 0));
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }

    secnote::client::CliController cli(server_url);
    return cli.run(args);
}
