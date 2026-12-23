#include "server/access_control/expiration_sweeper.h"

namespace secnote::server {

ExpirationSweeper::ExpirationSweeper(ShareService& service, std::chrono::seconds interval)
    : service_(service), interval_(interval.count() > 0 ? interval : std::chrono::seconds(1)) {}

ExpirationSweeper::~ExpirationSweeper() {
    stop();
}

void ExpirationSweeper::start() {
    // TODO: Part 4 - start background thread running runLoop() every interval_.
    (void)service_;
    (void)interval_;
    (void)stop_requested_;
    (void)mutex_;
    (void)cv_;
    (void)worker_;
}

void ExpirationSweeper::stop() {
    // TODO: Part 4 - signal condition_variable and join background thread cleanly.
    running_.store(false);
}

std::size_t ExpirationSweeper::sweepOnce() {
    // TODO: Part 4 - run a single synchronous purge pass via service_.purgeExpired().
    return 0;
}

void ExpirationSweeper::runLoop() {
    // TODO: Part 4 - loop calling service_.purgeExpired() until stop_requested_.
}

}  // namespace secnote::server
