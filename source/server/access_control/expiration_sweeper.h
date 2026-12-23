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

    void start();
    void stop();
    bool isRunning() const { return running_.load(); }

    // Runs a single cleanup pass synchronously (useful for deterministic tests).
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
