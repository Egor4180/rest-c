#pragma once
#include <cstdint>
#include <regex>
#include <string>
#include <vector>

namespace TaskVariant {
struct Input {
    int n = 0;
    std::string error;
};

struct Output {
    std::vector<std::uint64_t> sequence{1}; // 0!
    std::uint64_t sum = 1;
    int zeros = 0;
};

inline Input parse(const std::string &body) {
    // Единственный допустимый ключ — n. Ограничиваем работу regex.
    if (body.size() > 256)
        return {0, "Request exceeds 256 bytes"};
    static const std::regex pattern(R"json(^[ \t\r\n]*\{[ \t\r\n]*"n"[ \t\r\n]*:[ \t\r\n]*)json"
                                    R"json((-?)(0|[1-9][0-9]*)[ \t\r\n]*\}[ \t\r\n]*$)json");
    std::smatch match;
    if (!std::regex_match(body, match, pattern))
        return {0, "Expected one integer field n"};
    if (match.length(2) > 2)
        return {0, "n must be between 0 and 20"};
    int n = std::stoi(match[2].str());
    return {match[1].length() ? -n : n, {}};
}

inline std::string validate(const Input &in) {
    if (!in.error.empty())
        return in.error;
    if (in.n < 0 || in.n > 20)
        return "n must be between 0 and 20";
    return {};
}

// Вызывается после validate. Даже сумма до 20! помещается в uint64_t.
inline Output calculate(const Input &in) {
    Output out;
    for (int k = 1; k <= in.n; ++k) {
        auto term = out.sequence.back() * k;
        out.sequence.push_back(term);
        out.sum += term;
    }
    for (auto x = out.sequence.back(); x % 10 == 0; x /= 10)
        ++out.zeros;
    return out;
}

inline std::string to_json(const Output &out) {
    // Длинные целые передаём строками для точного отображения в браузере.
    std::string json = R"({"factorial":")" + std::to_string(out.sequence.back()) + R"(","sum":")" +
                       std::to_string(out.sum) + R"(","trailing_zeros":)" +
                       std::to_string(out.zeros) + R"(,"sequence":[)";
    for (auto term : out.sequence) {
        if (json.back() != '[')
            json += ',';
        json += '"' + std::to_string(term) + '"';
    }
    return json + "]}";
}
} // namespace TaskVariant
