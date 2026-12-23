#pragma once

#include <chrono>
#include <cstdint>

namespace lab02::common {

class IClock {
public:
    virtual ~IClock() = default;
    virtual std::int64_t nowUnixSeconds() const = 0;
};

class SystemClock final : public IClock {
public:
    std::int64_t nowUnixSeconds() const override {
        const auto now = std::chrono::system_clock::now();
        return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    }
};

}  // namespace lab02::common
