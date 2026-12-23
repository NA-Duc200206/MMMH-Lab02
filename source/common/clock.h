#pragma once

#include <chrono>
#include <cstdint>

namespace secnote::common {

// Interface nguồn thời gian UTC để inject đồng hồ giả (FakeClock) khi test TTL.
class IClock {
public:
    virtual ~IClock() = default;
    // Trả về thời gian hiện tại theo chuẩn Unix epoch seconds (UTC).
    virtual std::int64_t nowUnixSeconds() const = 0;
};

class SystemClock final : public IClock {
public:
    std::int64_t nowUnixSeconds() const override {
        const auto now = std::chrono::system_clock::now();
        return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    }
};

}  // namespace secnote::common
