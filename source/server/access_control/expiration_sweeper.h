#pragma once

#include "server/access_control/share_service.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <thread>

namespace secnote::server {

class ExpirationSweeper {
public:
    ExpirationSweeper(ShareService& service, std::chrono::seconds interval);
    ~ExpirationSweeper();

    ExpirationSweeper(const ExpirationSweeper&) = delete;
    ExpirationSweeper& operator=(const ExpirationSweeper&) = delete;

    // Khởi chạy luồng nền định kỳ gọi service_.purgeExpired() theo chu kỳ interval.
    void start();
    // Báo hiệu dừng qua condition_variable và join() luồng nền sạch sẽ khi tắt server.
    void stop();
    // Trả true nếu luồng nền dọn dẹp đang hoạt động.
    bool isRunning() const { return running_.load(); }

    // Chạy đồng bộ đúng 1 lượt dọn dẹp (dùng trong unit test để không phải sleep chờ).
    std::size_t sweepOnce();

private:
    void runLoop();

    ShareService& service_;
    std::chrono::seconds interval_;
    std::atomic<bool> running_{false};
    bool stop_requested_ = false;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::thread worker_;
};

}  // namespace secnote::server
