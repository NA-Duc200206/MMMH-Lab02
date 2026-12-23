#include "common/base64url.h"

#include <array>

namespace secnote::common {
namespace {

constexpr std::string_view kStdAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::string_view kUrlAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string encodeImpl(std::span<const std::uint8_t> data, std::string_view alphabet, bool pad) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);

    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(data[i]) << 16) |
                                     (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                     static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(alphabet[(triple >> 18) & 0x3F]);
        out.push_back(alphabet[(triple >> 12) & 0x3F]);
        out.push_back(alphabet[(triple >> 6) & 0x3F]);
        out.push_back(alphabet[triple & 0x3F]);
        i += 3;
    }

    const std::size_t remaining = data.size() - i;
    if (remaining == 1) {
        const std::uint32_t triple = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(alphabet[(triple >> 18) & 0x3F]);
        out.push_back(alphabet[(triple >> 12) & 0x3F]);
        if (pad) {
            out.push_back('=');
            out.push_back('=');
        }
    } else if (remaining == 2) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(data[i]) << 16) |
                                     (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(alphabet[(triple >> 18) & 0x3F]);
        out.push_back(alphabet[(triple >> 12) & 0x3F]);
        out.push_back(alphabet[(triple >> 6) & 0x3F]);
        if (pad) {
            out.push_back('=');
        }
    }

    return out;
}

int decodeChar(unsigned char c, bool url_safe) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return 26 + (c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return 52 + (c - '0');
    }
    if (url_safe) {
        if (c == '-') return 62;
        if (c == '_') return 63;
    } else {
        if (c == '+') return 62;
        if (c == '/') return 63;
    }
    return -1;
}

std::optional<std::vector<std::uint8_t>> decodeImpl(std::string_view input,
                                                    bool url_safe,
                                                    bool allow_padding) {
    if (input.empty()) {
        return std::vector<std::uint8_t>{};
    }

    std::size_t padding = 0;
    if (allow_padding) {
        if (input.size() % 4 != 0) {
            return std::nullopt;
        }
        if (input.back() == '=') {
            padding = 1;
            if (input.size() >= 2 && input[input.size() - 2] == '=') {
                padding = 2;
            }
        }
    } else {
        if (input.size() % 4 == 1) {
            return std::nullopt;
        }
    }

    const std::size_t effective_len = input.size() - padding;
    std::vector<std::uint8_t> out;
    out.reserve((effective_len * 3) / 4);

    std::uint32_t buffer = 0;
    int bits_collected = 0;

    for (std::size_t i = 0; i < effective_len; ++i) {
        const int val = decodeChar(static_cast<unsigned char>(input[i]), url_safe);
        if (val < 0) {
            return std::nullopt;
        }
        buffer = (buffer << 6) | static_cast<std::uint32_t>(val);
        bits_collected += 6;
        if (bits_collected >= 8) {
            bits_collected -= 8;
            out.push_back(static_cast<std::uint8_t>((buffer >> bits_collected) & 0xFF));
        }
    }

    // Reject non-zero trailing padding bits for canonical decoding.
    if (bits_collected > 0) {
        const std::uint32_t mask = (1u << bits_collected) - 1u;
        if ((buffer & mask) != 0) {
            return std::nullopt;
        }
    }

    return out;
}

}  // namespace

std::string base64UrlEncode(std::span<const std::uint8_t> data) {
    return encodeImpl(data, kUrlAlphabet, false);
}

std::optional<std::vector<std::uint8_t>> base64UrlDecode(std::string_view input) {
    return decodeImpl(input, true, false);
}

std::string base64Encode(std::span<const std::uint8_t> data) {
    return encodeImpl(data, kStdAlphabet, true);
}

std::optional<std::vector<std::uint8_t>> base64Decode(std::string_view input) {
    return decodeImpl(input, false, true);
}

}  // namespace secnote::common
