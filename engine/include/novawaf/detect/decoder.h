// NovaWAF - 递归解码器（对抗编码绕过）
// 对 payload 做 URL decode -> HTML entity -> Unicode -> Base64 递归解码，
// 自动识别编码嵌套，是语义分析的前置归一化步骤。
#pragma once

#include <cctype>
#include <string>
#include <vector>

namespace novawaf {

class Decoder {
public:
    // 最大递归层数，防止解码器自身被 DoS
    static constexpr int kMaxDepth = 5;

    // 归一化解码：返回解码后的字符串（尽量还原攻击原始形态）
    // urlLayers（可空）：输出实际发生的 URL 解码层数，>1 表示多重编码（作为明确规避行为拦截）
    static std::string normalize(const std::string& input, int* urlLayers = nullptr) {
        if (urlLayers) *urlLayers = urlDecodeLayers(input);

        std::string current = input;
        for (int i = 0; i < kMaxDepth; ++i) {
            std::string next;
            next.reserve(current.size());
            bool changed = false;

            // 1. URL decode（`+`→空格 仅首轮，避免把 %2B 还原出的字面加号误吞）
            std::string urlDecoded = urlDecodeOnce(current, i == 0);
            if (urlDecoded != current) { changed = true; }
            // 1.5 Unicode 兼容归一化（NFKC 实用子集）：全角 ASCII → 半角、各类 Unicode 空白 → 空格
            //      （对抗 ｕｎｉｏｎ ｓｅｌｅｃｔ 全角绕过、NBSP/U+3000 等非常规空白分隔）
            std::string uniNorm = unicodeNormalize(urlDecoded);
            if (uniNorm != urlDecoded) { changed = true; }
            // 2. HTML entity decode
            std::string htmlDecoded = htmlEntityDecode(uniNorm);
            if (htmlDecoded != uniNorm) { changed = true; }
            // 2.5 SQL 语义归一化：注释块/十六进制串/反引号 → 可被词法识别的形态
            //      （对抗 0x3127... 十六进制编码、/**/ 注释替换空格、`ident` 反引号包裹等绕过）
            std::string sqlNorm = sqlNormalize(htmlDecoded);
            if (sqlNorm != htmlDecoded) { changed = true; }
            // 2.6 空白归一化：换行/制表/回车/垂直制表/换页与连续空格 → 单个空格
            //      （对抗 union%0aselect、union%09select 这类用控制空白拆散关键字的绕过）
            std::string wsNorm = collapseWhitespace(sqlNorm);
            if (wsNorm != sqlNorm) { changed = true; }
            // 3. Base64 检测解码（尝试）
            std::string b64 = tryBase64Decode(wsNorm);
            if (!b64.empty() && b64 != wsNorm) {
                next = b64;
                changed = true;
            } else {
                next = wsNorm;
            }
            // 4. 转小写归一（大小写绕过）
            toLowerInPlace(next);

            if (!changed || next == current) break;
            current = next;
        }
        toLowerInPlace(current);  // 终态统一小写，防止大小写绕过
        return current;
    }

    // 轻量 URL 编码层数：只统计"真正的 %xx 还原"次数（最多 kMaxDepth 轮），
    // 供检测流水线入口统一判定多重编码规避。
    // 关键：`+`→空格 属于 application/x-www-form-urlencoded 的空格语义，不是编码层。
    // 若把它计入层数，`%2B`（字面加号，常见于 base64 与 `+08:00` 时区偏移）会被
    // 误判为双重编码直接 403——这是必须守住的误报边界。
    static int urlDecodeLayers(const std::string& input) {
        std::string current = input;
        int layers = 0;
        for (int i = 0; i < kMaxDepth; ++i) {
            if (!hasPercentEscape(current)) break;
            std::string decoded = urlDecodeOnce(current, i == 0);
            if (decoded == current) break;
            ++layers;
            current = decoded;
        }
        return layers;
    }

    // 是否含真正的 %xx 转义（区分"编码层"与 `+`→空格 的表单语义）
    static bool hasPercentEscape(const std::string& s) {
        for (size_t i = 0; i + 2 < s.size(); ++i) {
            if (s[i] == '%' && isHex(s[i + 1]) && isHex(s[i + 2])) return true;
        }
        return false;
    }

    // SQL 分隔符词法等价：在完整 normalize 之后，把括号/引号/反引号等可充当关键字边界的
    // 非空白分隔符折叠为空格，供 SQL 词法检测使用；不修改各检测器共享的原始归一化文本，
    // 避免 exec(、sleep( 这类依赖括号的函数调用特征被破坏。
    static std::string sqlSeparatorNormalize(const std::string& input) {
        std::string normalized = normalize(input);
        std::string out;
        out.reserve(normalized.size());
        for (char c : normalized) {
            if (c == '`' || c == '\'' || c == '"' || c == '(' || c == ')' ||
                c == '[' || c == ']' || c == '{' || c == '}' || c == ';') {
                out.push_back(' ');
            } else {
                out.push_back(c);
            }
        }
        std::string collapsed = collapseWhitespace(out);
        size_t begin = collapsed.find_first_not_of(' ');
        if (begin == std::string::npos) return "";
        size_t end = collapsed.find_last_not_of(' ');
        return collapsed.substr(begin, end - begin + 1);
    }

    // SQL 词法切分：生成小写字母数字 token 与符号运算符 token（||、&&），
    // 其余非字母数字字符（括号/注释/反引号/空白/引号等）全部作为分隔符丢弃。
    // token 为完整匹配，避免子串误命中（order 不会命中 or、command 不会命中 and）。
    static void tokenizeLex(const std::string& s, std::vector<std::string>& tokens) {
        std::string cur;
        for (size_t i = 0; i < s.size();) {
            unsigned char c = (unsigned char)s[i];
            if (isalnum(c)) {
                cur.push_back(static_cast<char>(tolower(c)));
                ++i;
            } else {
                if (!cur.empty()) { tokens.push_back(cur); cur.clear(); }
                if (c == '|' && i + 1 < s.size() && s[i + 1] == '|') { tokens.push_back("||"); i += 2; }
                else if (c == '&' && i + 1 < s.size() && s[i + 1] == '&') { tokens.push_back("&&"); i += 2; }
                else { ++i; }
            }
        }
        if (!cur.empty()) tokens.push_back(cur);
    }

    // 规避判定专用归一化：仅 URL 解码 + Unicode NFKC + 小写，保留注释/反引号/括号/引号
    // 等原始分隔符（不做 comments→space、backtick→quote），用于识别"关键字紧邻分隔符"。
    static std::string evasionNormalize(const std::string& input) {
        std::string cur = input;
        for (int i = 0; i < kMaxDepth; ++i) {
            std::string next = unicodeNormalize(urlDecodeOnce(cur, i == 0));
            toLowerInPlace(next);
            if (next == cur) break;
            cur = next;
        }
        return cur;
    }

    // 逻辑运算符 + 函数调用：结构判定（关键字后紧跟 <identifier> + '('），
    // 不依赖 sleep()/benchmark()/exists() 等函数名黑名单，换名同样命中。
    // 结构命中后再做两档收敛，避免把自然语言当注入：
    //   ① 运算符左侧紧邻"值闭合"上下文（数字/引号/右括号/分号）——
    //      "1 or f(1)"、") or f(1)"、"x' or f(1)" 这类真实注入的典型形态；
    //   ② 参数区含 SQL 特征（引号串、比较运算符、SQL 关键字、注释）——
    //      "admin or f(select 1)" 即使左邻是单词也能判定。
    // 两档皆不满足时（如 "black or white(1)"）按自然语言放行，收敛误报面。
    static bool hasLogicFunctionCall(const std::string& normalized) {
        size_t n = normalized.size();
        size_t i = 0;
        while (i < n) {
            if (!isalnum(static_cast<unsigned char>(normalized[i]))) { ++i; continue; }
            size_t start = i;
            while (i < n && isalnum(static_cast<unsigned char>(normalized[i]))) ++i;
            std::string tok = normalized.substr(start, i - start);
            if (tok != "or" && tok != "and" && tok != "xor" && tok != "not") continue;
            // 跳过运算符后的分隔符，读取一个函数名（必须字母开头）
            size_t p = i;
            while (p < n && !isalnum(static_cast<unsigned char>(normalized[p]))) ++p;
            if (p >= n || !isalpha(static_cast<unsigned char>(normalized[p]))) continue;
            while (p < n && (isalnum(static_cast<unsigned char>(normalized[p])) ||
                             normalized[p] == '_' || normalized[p] == '$')) ++p;
            // 函数名后必须是 '('（中间只允许分隔符；遇到新标识符说明不是直接调用）
            size_t q = p;
            while (q < n && !isalnum(static_cast<unsigned char>(normalized[q]))) {
                if (normalized[q] == '(') break;
                ++q;
            }
            if (q >= n || normalized[q] != '(') continue;
            if (isValueClosureLeft(normalized, start) ||
                hasSqlArgFeature(normalized, q))
                return true;
        }
        return false;
    }

    // 运算符左侧（跳过空白）是否为值闭合字符：数字/引号/右括号/右方括号/右花括号/分号
    static bool isValueClosureLeft(const std::string& s, size_t opStart) {
        size_t b = opStart;
        while (b > 0 && isspace(static_cast<unsigned char>(s[b - 1]))) --b;
        if (b == 0) return false;
        char c = s[b - 1];
        return isdigit(static_cast<unsigned char>(c)) || c == '\'' || c == '"' ||
               c == ')' || c == ']' || c == '}' || c == ';';
    }

    // 参数区 SQL 特征：引号字符串、比较运算符、SQL 关键字 token、SQL 注释
    static bool hasSqlArgFeature(const std::string& s, size_t openParen) {
        size_t n = s.size();
        size_t depth = 0, argEnd = n;
        for (size_t k = openParen; k < n; ++k) {
            if (s[k] == '(') ++depth;
            else if (s[k] == ')') {
                if (depth == 1) { argEnd = k; break; }
                --depth;
            }
        }
        std::string arg = s.substr(openParen + 1, argEnd > openParen + 1 ? argEnd - openParen - 1 : 0);
        if (arg.find('\'') != std::string::npos || arg.find('"') != std::string::npos) return true;
        if (arg.find('=') != std::string::npos || arg.find('<') != std::string::npos ||
            arg.find('>') != std::string::npos) return true;
        if (arg.find("--") != std::string::npos || arg.find("/*") != std::string::npos) return true;
        std::vector<std::string> toks;
        tokenizeLex(arg, toks);
        for (auto& t : toks) {
            if (t == "select" || t == "from" || t == "where" || t == "union" ||
                t == "and" || t == "or" || t == "xor" || t == "not" ||
                t == "information_schema" || t == "sleep" || t == "benchmark")
                return true;
        }
        return false;
    }

    // "关键字紧邻分隔符"规避集合：括号/方括号/花括号/反引号/引号/分号。
    static bool isEvasionDelimiter(char c) {
        return c == '(' || c == ')' || c == '[' || c == ']' ||
               c == '{' || c == '}' || c == '`' || c == '\'' ||
               c == '"' || c == ';';
    }

    // 通用规避判定：归一化文本中若某个 SQL 逻辑关键字 token 的紧邻字符（前或后，不跳过空白）
    // 为括号/注释块/反引号/引号等非空白分隔符，则视为规避。不依赖具体表达式形态。
    static bool hasKeywordDelimiterEvasion(const std::string& payload) {
        static const char* kKeywords[] = {
            "union", "or", "and", "not", "xor", "where", "select"};
        std::string s = evasionNormalize(payload);
        for (size_t i = 0; i < s.size();) {
            unsigned char c = (unsigned char)s[i];
            if (!isalnum(c)) { ++i; continue; }
            size_t start = i;
            while (i < s.size() && isalnum((unsigned char)s[i])) ++i;
            std::string tok = s.substr(start, i - start);
            bool kw = false;
            for (auto k : kKeywords) if (tok == k) { kw = true; break; }
            if (!kw) continue;
            char prev = start > 0 ? s[start - 1] : ' ';
            char next = i < s.size() ? s[i] : ' ';
            if (isEvasionDelimiter(prev) || isEvasionDelimiter(next)) return true;
            // 紧邻注释块：关键字前是 */ 或 后是 /*
            if (prev == '*' && start >= 2 && s[start - 2] == '/') return true;
            if (next == '/' && i + 1 < s.size() && s[i + 1] == '*') return true;
        }
        return false;
    }

    // 空白折叠：\t \n \r \v \f 与连续空格统一为单个空格。
    // 只影响检测口径，不改动转发内容；O(n) 单次扫描，热路径无额外分配压力。
    static std::string collapseWhitespace(const std::string& s) {
        std::string out;
        out.reserve(s.size());
        bool prevSpace = false;
        for (char c : s) {
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') {
                if (!prevSpace) { out.push_back(' '); prevSpace = true; }
            } else {
                out.push_back(c);
                prevSpace = false;
            }
        }
        return out;
    }

    // Unicode 兼容归一化（NFKC 实用子集，无 ICU 依赖）：
    //   - 全角 ASCII（U+FF01..U+FF5E）→ 半角：ｕｎｉｏｎ → union
    //   - 各类 Unicode 空白（NBSP U+00A0、U+2000..U+200A、U+2028/2029、U+202F、U+205F、U+3000）→ 空格
    //   - BOM（U+FEFF）直接丢弃
    // 只影响检测口径，不改动转发内容；按 UTF-8 字节序列识别，单次线性扫描。
    static std::string unicodeNormalize(const std::string& s) {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size();) {
            unsigned char c = (unsigned char)s[i];
            // 两字节：C2 A0 = NBSP
            if (c == 0xC2 && i + 1 < s.size() && (unsigned char)s[i + 1] == 0xA0) {
                out.push_back(' ');
                i += 2;
                continue;
            }
            if (c == 0xE3 && i + 2 < s.size()) {
                unsigned char b2 = (unsigned char)s[i + 1], b3 = (unsigned char)s[i + 2];
                // U+3000 表意空格 E3 80 80
                if (b2 == 0x80 && b3 == 0x80) { out.push_back(' '); i += 3; continue; }
            }
            if (c == 0xEF && i + 2 < s.size()) {
                unsigned char b2 = (unsigned char)s[i + 1], b3 = (unsigned char)s[i + 2];
                // U+FEFF BOM
                if (b2 == 0xBB && b3 == 0xBF) { i += 3; continue; }
                // U+FF01..U+FF3F：EF BC 81..BF
                if (b2 == 0xBC && b3 >= 0x81 && b3 <= 0xBF) {
                    out.push_back((char)(b3 - 0x81 + 0x21));
                    i += 3;
                    continue;
                }
                // U+FF40..U+FF5E：EF BD 80..9E
                if (b2 == 0xBD && b3 >= 0x80 && b3 <= 0x9E) {
                    out.push_back((char)(b3 - 0x80 + 0x40));
                    i += 3;
                    continue;
                }
            }
            if (c == 0xE2 && i + 2 < s.size()) {
                unsigned char b2 = (unsigned char)s[i + 1], b3 = (unsigned char)s[i + 2];
                // U+2000..U+200A / U+2028 / U+2029 / U+202F：E2 80 80..8A、A8、A9、AF
                if (b2 == 0x80 && ((b3 >= 0x80 && b3 <= 0x8A) || b3 == 0xA8 || b3 == 0xA9 || b3 == 0xAF)) {
                    out.push_back(' ');
                    i += 3;
                    continue;
                }
                // U+205F：E2 81 9F
                if (b2 == 0x81 && b3 == 0x9F) { out.push_back(' '); i += 3; continue; }
            }
            out.push_back((char)c);
            ++i;
        }
        return out;
    }

    static std::string urlDecode(const std::string& s) { return urlDecodeOnce(s, true); }

    // 单轮 URL 解码。plusAsSpace 仅首轮为 true：`+`→空格 只对原始输入生效，
    // 避免 `%2B` 还原出的字面加号在下一轮被当成空格吞掉（`a%2Bb` 必须保持 `a+b`）。
    static std::string urlDecodeOnce(const std::string& s, bool plusAsSpace) {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '%' && i + 2 < s.size() && isHex(s[i + 1]) && isHex(s[i + 2])) {
                out.push_back(static_cast<char>(hexVal(s[i + 1]) * 16 + hexVal(s[i + 2])));
                i += 2;
            } else if (plusAsSpace && s[i] == '+') {
                out.push_back(' ');
            } else {
                out.push_back(s[i]);
            }
        }
        return out;
    }

    static std::string htmlEntityDecode(const std::string& s) {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size();) {
            if (s[i] == '&' && i + 1 < s.size()) {
                size_t semi = s.find(';', i);
                if (semi != std::string::npos && semi - i <= 10) {
                    std::string ent = s.substr(i + 1, semi - i - 1);
                    if (ent == "lt") out.push_back('<');
                    else if (ent == "gt") out.push_back('>');
                    else if (ent == "amp") out.push_back('&');
                    else if (ent == "quot") out.push_back('"');
                    else if (ent == "apos") out.push_back('\'');
                    else if (!ent.empty() && ent[0] == '#') {
                        int code = 0;
                        if (ent.size() > 1 && (ent[1] == 'x' || ent[1] == 'X'))
                            code = (int)strtol(ent.c_str() + 2, nullptr, 16);
                        else
                            code = atoi(ent.c_str() + 1);
                        if (code > 0 && code < 256) out.push_back((char)code);
                        else out.append(s, i, semi - i + 1);
                    } else {
                        out.append(s, i, semi - i + 1);
                    }
                    i = semi + 1;
                    continue;
                }
            }
            out.push_back(s[i++]);
        }
        return out;
    }

    // SQL 语义归一化：把 SQL 语法糖还原为词法可识别的形态，配合后续特征/词法检测。
    //   - /* ... */ 块注释 → 单个空格（对抗 /**/ 替换空格分隔关键字）
    //   - 0x[0-9a-fA-F]+ 十六进制字符串 → ASCII（仅当解码结果可打印，对抗 0x312720... 编码）
    //   - `反引号` → 单引号（MySQL 标识符引号，绕过单引号过滤）
    // 幂等且对非 SQL 载荷无副作用（XSS/RCE 等不会以这些形态出现）。
    static std::string sqlNormalize(const std::string& s) {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size();) {
            // 块注释 /* ... */ → 空格
            if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '*') {
                size_t end = s.find("*/", i + 2);
                out.push_back(' ');
                if (end == std::string::npos) break;  // 未闭合注释：截断后续，保守处理
                i = end + 2;
                continue;
            }
            // 0x 十六进制串 → ASCII
            if (s[i] == '0' && i + 1 < s.size() &&
                (s[i + 1] == 'x' || s[i + 1] == 'X')) {
                size_t j = i + 2;
                while (j < s.size() && isHex(s[j])) ++j;
                std::string hex = s.substr(i + 2, j - i - 2);
                if (!hex.empty() && (hex.size() % 2) == 0) {
                    std::string decoded;
                    decoded.reserve(hex.size() / 2);
                    bool printable = true;
                    for (size_t k = 0; k < hex.size(); k += 2) {
                        unsigned char c = (unsigned char)(hexVal(hex[k]) * 16 + hexVal(hex[k + 1]));
                        if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') { printable = false; break; }
                        decoded.push_back((char)c);
                    }
                    if (printable && !decoded.empty()) {
                        out.append(decoded);
                        i = j;
                        continue;
                    }
                }
            }
            // 反引号 → 单引号
            if (s[i] == '`') { out.push_back('\''); ++i; continue; }
            out.push_back(s[i++]);
        }
        return out;
    }

    // 尝试 base64 解码：仅当整个串像 base64 且解码结果是"纯文本"时才返回，否则空串。
    //
    // 误报边界（实测回归确认）：短参数值天然会撞上 base64 语法。
    //   `abc+def=`（8 字符、4 的倍数、全是 base64 字符）会被解成
    //   0x69 'i' / 0xB7 / 0x3E '>' / 0x75 'u' / 0xE9 —— 旧实现只拒绝 <0x20 的控制字符，
    //   于是高位乱码里的 '>' 被命令注入检测器当作真实载荷，导致正常样本被判 RCE-001。
    // 因此解码产物必须落在可打印 ASCII 区间（0x20..0x7E 与 \t\r\n）：
    //   含任何高位字节即说明原文不是 base64 文本，直接放弃解码，绝不把乱码当载荷参与匹配。
    static std::string tryBase64Decode(const std::string& s) {
        if (s.size() < 8 || s.size() % 4 != 0) return {};
        for (char c : s) {
            if (!isalnum((unsigned char)c) && c != '+' && c != '/' && c != '=')
                return {};
        }
        std::string out;
        int val = 0, bits = 0;
        for (char c : s) {
            if (c == '=') break;
            int d = b64Index(c);
            if (d < 0) return {};
            val = (val << 6) | d;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back((char)((val >> bits) & 0xFF));
            }
        }
        // 校验解码结果是否为纯文本：可打印 ASCII 或常见空白；高位字节一律拒绝
        // （高位字节说明这是二进制/乱码，不是被编码的文本载荷，参见函数头注释）。
        for (char c : out) {
            unsigned char b = (unsigned char)c;
            if (b >= 0x80) return {};
            if (b < 0x20 && c != '\t' && c != '\n' && c != '\r') return {};
        }
        return out;
    }

    static void toLowerInPlace(std::string& s) {
        for (char& c : s) c = (char)tolower((unsigned char)c);
    }

private:
    static bool isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
    static int hexVal(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return c - 'A' + 10;
    }
    static int b64Index(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    }
};

}  // namespace novawaf
