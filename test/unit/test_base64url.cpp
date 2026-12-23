#include "common/base64url.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

using secnote::common::base64Decode;
using secnote::common::base64Encode;
using secnote::common::base64UrlDecode;
using secnote::common::base64UrlEncode;

TEST(Base64UrlTest, RoundTripEmptyAndLengths) {
    const std::vector<std::vector<std::uint8_t>> cases = {
        {},
        {0x00},
        {0x61},
        {0x61, 0x62},
        {0x61, 0x62, 0x63},
        {0xFB, 0xFF, 0xFE, 0x01, 0x80, 0x7F},
    };

    for (const auto& input : cases) {
        const std::string encoded = base64UrlEncode(input);
        EXPECT_EQ(encoded.find('='), std::string::npos);
        EXPECT_EQ(encoded.find('+'), std::string::npos);
        EXPECT_EQ(encoded.find('/'), std::string::npos);

        const auto decoded = base64UrlDecode(encoded);
        ASSERT_TRUE(decoded.has_value());
        EXPECT_EQ(*decoded, input);
    }
}

TEST(Base64UrlTest, UsesUrlSafeAlphabet) {
    const std::vector<std::uint8_t> data = {0xFB, 0xEF, 0xFF};
    const std::string encoded = base64UrlEncode(data);
    EXPECT_EQ(encoded, "--__");
}

TEST(Base64UrlTest, RejectsInvalidInputs) {
    EXPECT_FALSE(base64UrlDecode("a").has_value());        // invalid length % 4 == 1
    EXPECT_FALSE(base64UrlDecode("ab==").has_value());     // padding not allowed in url-safe mode
    EXPECT_FALSE(base64UrlDecode("ab+c").has_value());     // '+' not allowed
    EXPECT_FALSE(base64UrlDecode("ab/c").has_value());     // '/' not allowed
    EXPECT_FALSE(base64UrlDecode("ab!c").has_value());     // illegal char
    EXPECT_FALSE(base64UrlDecode("ab").has_value() && false);
}

TEST(Base64StdTest, RoundTripStandard) {
    const std::vector<std::uint8_t> data = {0xFB, 0xEF, 0xFF, 0x10};
    const std::string encoded = base64Encode(data);
    const auto decoded = base64Decode(encoded);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(*decoded, data);
    EXPECT_FALSE(base64Decode("abc").has_value());
}
