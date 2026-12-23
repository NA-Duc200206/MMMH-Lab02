#pragma once

#include <string>
#include <vector>

namespace secnote::client {

class CliController {
public:
    explicit CliController(std::string server_url = "http://127.0.0.1:8080");

    int run(const std::vector<std::string>& args) const;
    void printUsage() const;

private:
    std::string server_url_;
};

}  // namespace secnote::client
