#pragma once

#include <string>
#include <vector>

namespace secnote::client {

class CliController {
public:
    explicit CliController(std::string server_url = "http://127.0.0.1:8080");

    // Phân tích lệnh dòng lệnh và điều phối sang module tương ứng; trả exit code (0 = OK).
    int run(const std::vector<std::string>& args) const;
    // In hướng dẫn sử dụng đầy đủ các lệnh CLI của cả 4 phần.
    void printUsage() const;

private:
    std::string server_url_;
};

}  // namespace secnote::client
