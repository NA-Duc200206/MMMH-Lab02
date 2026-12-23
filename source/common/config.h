#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace secnote::common {

inline constexpr std::string_view kApiPrefix = "/api/v1";
inline constexpr std::string_view kDefaultHost = "127.0.0.1";
inline constexpr std::uint16_t kDefaultPort = 8080;

inline constexpr std::int64_t kMinTtlSeconds = 10;
inline constexpr std::int64_t kMaxTtlSeconds = 30LL * 24LL * 3600LL;
inline constexpr std::int64_t kDefaultSweepIntervalSeconds = 30;

inline constexpr std::size_t kAesKeyBytes = 32;
inline constexpr std::size_t kAesGcmIvBytes = 12;
inline constexpr std::size_t kAesGcmTagBytes = 16;
inline constexpr std::size_t kShareIdBytes = 16;
inline constexpr std::size_t kLinkSecretMinBytes = 32;

}  // namespace secnote::common
