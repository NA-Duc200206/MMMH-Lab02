#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::common {

std::string base64UrlEncode(std::span<const std::uint8_t> data);
std::optional<std::vector<std::uint8_t>> base64UrlDecode(std::string_view input);

std::string base64Encode(std::span<const std::uint8_t> data);
std::optional<std::vector<std::uint8_t>> base64Decode(std::string_view input);

}  // namespace secnote::common
