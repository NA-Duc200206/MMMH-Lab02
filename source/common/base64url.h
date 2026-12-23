#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::common {

// Mã hóa mảng byte sang Base64URL (dùng '-' '_', không padding '=') để đặt an toàn trong URL/JWT.
std::string base64UrlEncode(std::span<const std::uint8_t> data);
// Giải mã chuỗi Base64URL về mảng byte; trả nullopt nếu sai ký tự hoặc sai padding.
std::optional<std::vector<std::uint8_t>> base64UrlDecode(std::string_view input);

// Mã hóa mảng byte sang Base64 chuẩn (có padding '=') để truyền dữ liệu nhị phân qua JSON.
std::string base64Encode(std::span<const std::uint8_t> data);
// Giải mã chuỗi Base64 chuẩn về mảng byte; trả nullopt nếu chuỗi không hợp lệ.
std::optional<std::vector<std::uint8_t>> base64Decode(std::string_view input);

}  // namespace secnote::common
