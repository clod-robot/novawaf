// NovaWAF - 检测器策略接口 + 具体检测器（SQLi/XSS/RCE/路径遍历等）
// 采用策略模式，每个检测器可独立插拔。检测基于：归一化 + AC 预筛 + 语义特征打分。
#pragma once

#include "novawaf/detect/ac_automaton.h"
#include "novawaf/detect/decoder.h"
#include "novawaf/detect/http_model.h"
#include "novawaf/detect/threat_intel.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <memory>
#include <regex>
#include <string>
#include <vector>

namespace novawaf {

class IDetector {
public:
    virtual ~IDetector() = default;
    virtual const char* name() const = 0;
    virtual DetectionResult detect(const HttpRequest& req) = 0;
    // 用于 copy-on-write 热更新：克隆一个独立检测器（含独立 AC 自动机）
    virtual std::unique_ptr<IDetector> clone() const = 0;
};

// ---- SQL 注入检测器 ----
class SqlInjectionDetector : public IDetector {
public:
    SqlInjectionDetector() {
        // SQL 关键词特征（AC 预筛）
        // 注：归一化阶段会把 /**/→空格、0x 十六进制串→ASCII、反引号→单引号，
        // 因此通用永真片段（' or / ' and 等）必须进入预筛，否则十六进制/注释
        // 编码还原后的永真注入会在预筛阶段漏过（复测确认 0x3127... 绕过即此因）。
        for (auto& p : {"union select", "select ", "insert ", "update ", "delete ",
                         "drop table", "--", "/*", "*/", "or 1=1", "and 1=1",
                         "' or ", "' and ", "\" or ", "\" and ", " or 1=", " and 1=",
                         "or '1'='1", "and '1'='1", " or true", " or false",
                         "information_schema", "sleep(", "benchmark(", "xp_cmdshell",
                         "exec(", "execute(", "char(", "concat(", "0x"})
            ac_.addPattern(p);
        ac_.build();
    }

    const char* name() const override { return "SQLi"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<SqlInjectionDetector>(); }

    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            // 所有载荷走同一套规范化：URL 解码(多层) → Unicode NFKC → HTML → SQL 语义 → 空白折叠 → 小写。
            // 多重 URL 编码规避判定已提升到 DetectionPipeline 入口，SQL 检测器只负责攻击语义。
            std::string norm = Decoder::normalize(payload);
            // 额外生成"分隔符词法等价"副本，仅用于关键字相邻判定；原始 norm 仍保留括号，
            // 保证 exec(、sleep( 等函数调用特征不被全局折叠破坏。
            std::string lex = Decoder::sqlSeparatorNormalize(payload);
            const char* rule = isSqlInjection(norm, lex);
            if (rule) {
                return {Action::BLOCK, rule, "SQLi", "SQL injection detected", norm};
            }
        }
        return {};
    }

private:
    // 统一判定：高置信 SQL 结构（正则）优先，其余走 预筛 + 语义二次确认。
    // 返回命中的子规则号（nullptr 表示放行），便于日志/报告区分 SQLI-003 新规则；
    // 既有分支保持 SQLI-001，避免线上既有拦截的规则号发生回归。
    // 正则使用原始归一化文本 s，保留 exec(、sleep( 等函数括号；AC 预筛、token 级关键字
    // 预筛与关键字相邻判定使用 lex，把括号/注释/反引号等分隔符折叠后命中 canonical 特征。
    const char* isSqlInjection(const std::string& s, const std::string& lex) {
        // 超长载荷跳过正则（防回溯放大），仅靠 预筛 + 语义判定
        if (s.size() <= 8192 && std::regex_search(s, sqlStrongRe())) return "SQLI-001";
        // 堆叠查询是结构判定，必须早于词典预筛：预筛不含 shutdown/declare 等语句关键字，
        // 否则 1;shutdown、1;declare 这类会被预筛挡在语义判定之前。
        if (hasStackedQuery(s)) return "SQLI-001";
        // SQLI-003：order by <数字列> 探测是 UNION 注入前的标准侦察步骤，结构上独立于
        // 其它 SQL 关键字，必须在预筛之前判定（预筛不含 order，否则会被挡在语义判定前）。
        if (hasOrderByProbe(s)) return "SQLI-003";
        bool prefilter = ac_.containsAny(s) || ac_.containsAny(lex) || hasSqlKeywordToken(lex);
        return (prefilter && looksLikeSql(s, lex)) ? "SQLI-001" : nullptr;
    }

    // 高置信 SQL 结构：关键字之间允许任意空白（\s+），编译一次全局复用。
    // 覆盖 exec/execute/concat/char 等此前 AC 命中但语义二次确认不认（不在 hasKw）而漏检的形态。
    static const std::regex& sqlStrongRe() {
        static const std::regex re(
            R"(union\s+select|information_schema|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|xp_cmdshell)"
            R"(|exec\s*\(|execute\s*\(|concat\s*\(|char\s*\(|drop\s+table|delete\s+from|insert\s+into)"
            R"(|update\s+\w+\s+set)"
            // 引号字符串恒真比较：'a'='a / '1'='1' —— 拼接型 SQL 的布尔永真对，
            // 不依赖 or/and 前缀。右侧闭合引号可选，兼容注入片段中未闭合的情形；
            // 长度有界避免回溯放大；仅单引号（JSON/双引号不受影响）。
            R"(|'[^']{0,64}'\s*=\s*'[^']{0,64}'?)"
            // select <标识符列表> from <表>：列名只允许单词字符/点/反引号/逗号，不允许空格分隔的英文短语，
            // 因此 "select your favorite color from list" 不误报，而 "(select password from users)" 命中。
            R"(|select\s+(?:\*|[\w`.]+)(?:\s*,\s*[\w`.]+)*\s+from\s+[\w`.]+)",
            std::regex::ECMAScript | std::regex::optimize);
        return re;
    }

    // 词法切分复用 Decoder::tokenizeLex：按关键字边界切词，分隔符全部丢弃，
    // 覆盖括号/注释/全角括号/反引号及其组合；token 完整匹配避免子串误命中。
    static bool hasAdjacentKeywords(const std::string& s, const char* first, const char* second) {
        std::vector<std::string> tokens;
        Decoder::tokenizeLex(s, tokens);
        for (size_t i = 1; i < tokens.size(); ++i)
            if (tokens[i - 1] == first && tokens[i] == second) return true;
        return false;
    }

    // ---- 逻辑运算符的语义上下文判定（对齐 OWASP CRS 的 anomaly 累积思路） ----
    // 旧实现"or/and + 裸字面量即注入"把自然语言枚举一并命中：
    //   "1 or 2"、"true or false"、"a and b"（复测确认均为确定性误报）。
    // 现改为加权累积，只有出现真正的 SQL 结构才达到拦截阈值（kLogicScoreThreshold）：
    //   +3 右侧是完整布尔表达式：引号串 / 括号表达式 / 函数调用 / 比较运算 / select 等
    //   +2 左侧是"值闭合"上下文（引号、右括号、分号、数字），即典型的 ' or ... 片段
    //   +1 载荷含 SQL 注释（-- 或 /*），注释本身只出现在 SQL 语义中
    // 于是 ' or true--（+2 引号闭合 +1 注释）达标，而 1 or 2（仅 +2）不达标。
    static constexpr int kLogicScoreThreshold = 3;

    static int logicContextScore(const std::string& s) {
        int score = 0;
        bool sawOp = false;
        const bool arithmeticProse = isArithmeticProse(s);  // 只算一次：O(n)，避免每运算符重复扫描
        size_t n = s.size(), i = 0;
        while (i < n) {
            // 符号逻辑运算符 || / &&：左侧值闭合 + 右侧是值/表达式起点才计分，
            // 覆盖 1||1、1&&1 这类永真，又不把代码片段 "a||b"、"a&&b" 误当注入。
            if ((s[i] == '|' || s[i] == '&') && i + 1 < n && s[i + 1] == s[i]) {
                size_t p = i + 2;
                while (p < n && std::isspace(static_cast<unsigned char>(s[p]))) ++p;
                bool rhsValue = p < n && (std::isalnum(static_cast<unsigned char>(s[p])) ||
                                          s[p] == '\'' || s[p] == '"' || s[p] == '(');
                if (rhsValue && Decoder::isValueClosureLeft(s, i)) score = std::max(score, 3);
                i += 2;
                continue;
            }
            if (!std::isalnum(static_cast<unsigned char>(s[i]))) { ++i; continue; }
            size_t start = i;
            while (i < n && std::isalnum(static_cast<unsigned char>(s[i]))) ++i;
            std::string tok = s.substr(start, i - start);
            if (tok != "or" && tok != "and" && tok != "xor" && tok != "not") continue;
            sawOp = true;
            size_t p = i;
            while (p < n && std::isspace(static_cast<unsigned char>(s[p]))) ++p;
            if (startsBooleanExpression(s, p, start, arithmeticProse)) score = std::max(score, 3);
            if (Decoder::isValueClosureLeft(s, start)) score += 2;
        }
        if (sawOp && (s.find("--") != std::string::npos || s.find("/*") != std::string::npos))
            score += 1;
        return score;
    }

    // 纯数字关系表达式（数学/说明文字）：仅由数字、空白、'<'、'>' 与逻辑词 and/or/xor/not 组成，
    // 不含引号、等号、注释、标识符、括号与函数调用。例："1 < 2 and 3 > 2"、"2>1 or 3>4"。
    // 查询串形态（"q=1 < 2 and 3 > 2"）先跳过首个 "参数名=" 前缀，按参数值判定。
    // 这类文本是数学/筛选语义，不构成 SQL 结构；真实数值注入必然带 '='（1 or 1=1）、
    // 引号（' or '1'='1）、注释（1 and 1>0--）或函数（or sleep(5)），不会被本豁免放行。
    static bool isArithmeticProse(const std::string& s) {
        size_t begin = 0;
        size_t i = 0;
        while (i < s.size() && (std::isalnum(static_cast<unsigned char>(s[i])) ||
                                s[i] == '_' || s[i] == '-' || s[i] == '.'))
            ++i;
        if (i > 0 && i < s.size() && s[i] == '=') begin = i + 1;  // 跳过 "参数名="
        bool sawComparison = false;
        for (size_t k = begin; k < s.size();) {
            unsigned char c = static_cast<unsigned char>(s[k]);
            if (std::isspace(c)) { ++k; continue; }
            if (c == '<' || c == '>') { sawComparison = true; ++k; continue; }
            if (std::isdigit(c)) {
                while (k < s.size() && std::isdigit(static_cast<unsigned char>(s[k]))) ++k;
                continue;
            }
            if (std::isalpha(c)) {
                size_t st = k;
                while (k < s.size() && std::isalpha(static_cast<unsigned char>(s[k]))) ++k;
                std::string w = s.substr(st, k - st);
                if (w == "and" || w == "or" || w == "xor" || w == "not") continue;
                return false;
            }
            return false;
        }
        return sawComparison;
    }

    // 运算符右侧是否以"布尔表达式"起始。s 必须是保留引号/括号的归一化文本
    // （Decoder::normalize），被折叠掉分隔符的 lex 不能用于此处。
    // opStart 用于函数调用分支的两档收敛（与 Decoder::hasLogicFunctionCall 一致：
    // 左侧值闭合，或参数区含 SQL 特征），避免 "black or white(1)" 这类自然语言误判。
    // arithmeticProse：整段是纯数字关系表达式时，'<'/'>' 比较不再计分（数学/说明语义）。
    static bool startsBooleanExpression(const std::string& s, size_t p, size_t opStart,
                                        bool arithmeticProse) {
        size_t n = s.size();
        if (p >= n) return false;
        char c = s[p];
        if (c == '\'' || c == '"') return true;   // 引号字符串：' or '1'='1
        if (c == '(') return true;                // 括号表达式：or (id=1)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') return false;
        size_t st = p;
        while (p < n && (std::isalnum(static_cast<unsigned char>(s[p])) ||
                         s[p] == '_' || s[p] == '.'))
            ++p;
        std::string operand = s.substr(st, p - st);
        if (operand == "select" || operand == "exists" || operand == "case" ||
            operand == "not" || operand == "xor")
            return true;
        size_t q = p;
        while (q < n && std::isspace(static_cast<unsigned char>(s[q]))) ++q;
        if (q >= n) return false;                 // 裸操作数结尾：1 or 2 / true or false
        if (s[q] == '(')                          // 函数调用：or sleep(5) / or if(1=1,1,0)
            return Decoder::isValueClosureLeft(s, opStart) || Decoder::hasSqlArgFeature(s, q);
        if (s[q] == '=' || s[q] == '!')
            return true;                          // 等值比较：or 1=1 / and id=1
        if (s[q] == '<' || s[q] == '>') {
            // 关系比较：纯数字关系表达式（如 "1 < 2 and 3 > 2"）属数学/说明语义，不计分
            return !arithmeticProse;              // 其余：and id>0 / or 1<2--
        }
        // 比较关键字：or id like 1 / and x between 1 and 2
        size_t w = q;
        while (w < n && (std::isalnum(static_cast<unsigned char>(s[w])) || s[w] == '_')) ++w;
        std::string kw = s.substr(q, w - q);
        return kw == "like" || kw == "between" || kw == "in" || kw == "is" || kw == "regexp";
    }
    // token 级 SQL 关键字预筛：任一关键字 token 命中即进入语义二次确认，
    // 取代依赖固定短语的 AC 词典对 or/and/xor/||/&& 的覆盖。
    static bool hasSqlKeywordToken(const std::string& lex) {
        std::vector<std::string> tokens;
        Decoder::tokenizeLex(lex, tokens);
        for (auto& t : tokens) {
            if (t == "union" || t == "or" || t == "and" || t == "xor" ||
                t == "not" || t == "select" || t == "where" || t == "insert" ||
                t == "drop" || t == "delete" || t == "update" ||
                t == "information_schema" || t == "||" || t == "&&")
                return true;
        }
        return false;
    }

    // ---- SQL 堆叠查询：分号后接 SQL 语句关键字 ----
    // 典型形态 1;select 1、1;drop table t、1;shutdown。既有词典与强结构正则只认
    // 语句内部的关键字组合，堆叠片段整段放行（复测漏检 1;id 同类形态）。
    // 尾部判定沿用"强上下文才计分"的收敛思路，避免 "note; select the option" 被误判。
    static bool isSqlStatementKeyword(const std::string& t) {
        static const char* kKw[] = {"select", "insert", "update", "delete", "drop",  "exec",
                                    "execute", "alter", "create", "truncate", "grant", "revoke",
                                    "shutdown", "waitfor", "declare", "call", "replace", "merge"};
        for (const char* k : kKw)
            if (t == k) return true;
        return false;
    }

    // 语句关键字之后是否呈现 SQL 语句形态（数字/*/括号/引号/注释，或 from/where/into… 等）
    static bool stackedTailIsSql(const std::string& s, size_t p) {
        size_t n = s.size();
        size_t q = p;
        while (q < n && std::isspace(static_cast<unsigned char>(s[q]))) ++q;
        if (q >= n) return true;  // 1;shutdown、1;select
        char c = s[q];
        if (std::isdigit(static_cast<unsigned char>(c)) || c == '*' || c == '(' ||
            c == '\'' || c == '"' || c == '-' || c == '#' || c == '@')
            return true;  // 1;select 1 / select * / select(...) / 注释
        size_t t = q;
        while (t < n && (std::isalnum(static_cast<unsigned char>(s[t])) || s[t] == '_' ||
                         s[t] == '@'))
            ++t;
        std::string arg = s.substr(q, t - q);
        static const char* kTail[] = {"from",   "where", "into",     "set",      "table",
                                      "tables", "database", "databases", "values", "dual",
                                      "all",    "distinct", "top",   "version",  "user",
                                      "current_user", "sleep", "benchmark", "union"};
        for (const char* k : kTail)
            if (arg == k) return true;
        return false;
    }

    static bool hasStackedQuery(const std::string& s) {
        if (s.find(';') == std::string::npos) return false;
        size_t n = s.size();
        for (size_t i = 0; i + 1 < n; ++i) {
            if (s[i] != ';') continue;
            size_t p = i + 1;
            while (p < n && std::isspace(static_cast<unsigned char>(s[p]))) ++p;
            size_t ws = p;
            while (p < n && (std::isalnum(static_cast<unsigned char>(s[p])) || s[p] == '_')) ++p;
            if (p == ws) continue;
            std::string kw = s.substr(ws, p - ws);
            if (!isSqlStatementKeyword(kw)) continue;
            // 语句尾本身即完整语义的关键字（shutdown/exec/waitfor…），无需再看尾部
            if (kw == "shutdown" || kw == "waitfor" || kw == "exec" || kw == "execute" ||
                kw == "declare" || kw == "call" || kw == "grant" || kw == "revoke")
                return true;
            if (stackedTailIsSql(s, p)) return true;
        }
        return false;
    }

    // ---- SQLI-003：ORDER BY 数字列探测 ----
    // 注入者在 UNION 注入前用 "order by N"（N 递增直到报错）探测目标表列数，是标准侦察步骤。
    // 强信号是 "by 之后跟纯数字列号"：正常业务排序参数用列名（created_at / id / name），
    // 不会出现纯数字；且 "order by 10 items" 这类散文尾部不构成 SQL 结构，不计分放行。
    // 不把 order 加入 AC 词典（现有单元测试要求 order by created_at / order by id 放行）。
    // s 是 Decoder::normalize 后的文本：已小写、/**/→空格、控制空白→单空格，-- 与 # 保留。
    static bool isOrderByTailValid(const std::string& s, size_t p) {
        size_t n = s.size();
        while (p < n && std::isspace(static_cast<unsigned char>(s[p]))) ++p;
        if (p >= n) return true;                          // order by 10（载荷结尾）
        char c = s[p];
        if (c == '#' || c == ')' || c == ';' || c == '\'' || c == '"' || c == ',') return true;
        if (c == '-' && p + 1 < n && s[p + 1] == '-') return true;   // order by 10--
        if (c == '/' && p + 1 < n && s[p + 1] == '*') return true;   // order by 10/*
        if (!std::isalnum(static_cast<unsigned char>(c))) return false;
        // 仅允许 asc / desc 作为完整单词（descending 等散文不匹配）
        size_t q = p;
        while (q < n && (std::isalnum(static_cast<unsigned char>(s[q])) || s[q] == '_')) ++q;
        std::string w = s.substr(p, q - p);
        return w == "asc" || w == "desc";
    }

    static bool hasOrderByProbe(const std::string& s) {
        size_t n = s.size();
        for (size_t i = 0; i + 5 <= n; ) {  // "order" 长度 5，快速预筛
            if (!std::isalnum(static_cast<unsigned char>(s[i]))) { ++i; continue; }
            size_t st = i;
            while (i < n && std::isalnum(static_cast<unsigned char>(s[i]))) ++i;
            std::string tok = s.substr(st, i - st);
            if (tok != "order") continue;
            // order 后必须是分隔符，跳过空白后接完整单词 by
            size_t p = i;
            while (p < n && std::isspace(static_cast<unsigned char>(s[p]))) ++p;
            if (p + 2 > n || s.compare(p, 2, "by") != 0) continue;
            size_t afterBy = p + 2;
            if (afterBy < n && std::isalnum(static_cast<unsigned char>(s[afterBy])))
                continue;  // by 非完整单词（如 byte），跳过
            // by 后跳过空白，解析数字列号列表 N (,N)*
            size_t q = afterBy;
            while (q < n && std::isspace(static_cast<unsigned char>(s[q]))) ++q;
            bool sawDigit = false;
            while (q < n) {
                if (!std::isdigit(static_cast<unsigned char>(s[q]))) break;
                sawDigit = true;
                while (q < n && std::isdigit(static_cast<unsigned char>(s[q]))) ++q;
                size_t r = q;
                while (r < n && std::isspace(static_cast<unsigned char>(s[r]))) ++r;
                if (r < n && s[r] == ',') { q = r + 1; continue; }  // 下一列号
                q = r;
                break;
            }
            if (!sawDigit) continue;           // order by <列名/表达式> → 放行
            if (isOrderByTailValid(s, q)) return true;
        }
        return false;
    }

    bool looksLikeSql(const std::string& s, const std::string& lex) {
        bool hasKw = s.find("select") != std::string::npos ||
                     s.find("union") != std::string::npos ||
                     s.find("insert") != std::string::npos ||
                     s.find("drop") != std::string::npos ||
                     s.find("delete") != std::string::npos ||
                     s.find("update") != std::string::npos;
        bool hasComment = s.find("--") != std::string::npos ||
                          s.find("/*") != std::string::npos ||
                          s.find("#") != std::string::npos;
        // 高置信组合特征：union+select 语句、系统表探测，单凭其一即判定。
        // 不做固定短语匹配，按关键字边界切词；lex 已折叠分隔符，union(select、
        // union/**/(/**/select 与 union select 都会成为相邻 token。
        if (hasAdjacentKeywords(lex, "union", "select") ||
            s.find("information_schema") != std::string::npos)
            return true;
        // 逻辑运算符的语义上下文累积（阈值见 kLogicScoreThreshold）：
        // 仅 "or/and + 裸字面量" 不计分，需要完整布尔表达式才判定注入，
        // 消除 "1 or 2" / "true or false" 这类文本枚举误报。
        if (logicContextScore(s) >= kLogicScoreThreshold) return true;
        // 逻辑运算符 + 任意函数调用：结构判定（or/and/xor/not 后紧跟 <函数名>( ），
        // 任意函数名都命中，不依赖 sleep()/benchmark()/exists() 等黑名单。
        if (Decoder::hasLogicFunctionCall(s)) return true;
        bool timeBased = s.find("sleep(") != std::string::npos ||
                         s.find("benchmark(") != std::string::npos ||
                         s.find("waitfor delay") != std::string::npos;
        if (timeBased) return true;
        // 仅保留注释作为弱组合条件：此前用 "含等号" 判定，会把 query 的参数分隔符 q=... 误当 SQL 等号，
        // 导致 "select your favorite color" / "update profile name" 这类正常文本被拦。
        // 数值/引号等值比较（1=1、'1'='1）已由逻辑永真与正则覆盖，不需要这条弱条件。
        return hasKw && hasComment;
    }

    AcAutomaton ac_;
};

// ---- XSS 检测器 ----
// 两级判定（策略模式内的"预筛 → 语义确认"，避免裸关键词匹配）：
//   ① 高置信特征：事件处理器 / JS 伪协议 / JS 函数调用 / 脚本元素结束标签 —— 自带执行语义，
//      在 AC 预筛中命中即拦截，不做二次确认（保证既有攻击样本零回归）。
//   ② 标签结构：仅有 "<script" 字样的模式必须先通过 hasScriptElement() 的结构判定，
//      区分"可执行 script 元素"与"正文/文档里的标签字样"（复测确认的误报根因：
//      test<script>results、please replace <script> with text、<script-example>）。
// 开关：NOVA_XSS_TAG_STRUCT=0 回退 rc.27 的"出现 <script 即拦截"行为（回滚用），默认启用结构判定。
class XssDetector : public IDetector {
public:
    XssDetector() {
        // XSS 的 "<" 只认"危险标签 + on* 事件"两类语义，不做裸 "<" 匹配：
        // 自定义标签（<hello>、<b>）在业务里常见（模板/富文本/结构化占位符），
        // 裸尖括号不能作为注入证据。AC 仍作预筛，模式全部是标签级或事件级特征。
        // 单独登记 "<script"：它是唯一需要二次结构确认的模式，其 patternId 供 detect() 区分
        scriptTagPid_ = ac_.addPattern("<script");
        for (auto& p : {"</script>", "javascript:", "onerror=", "onload=",
                         "onclick=", "onmouseover=", "eval(", "alert(", "document.cookie",
                         "<iframe", "<img", "<svg", "<object", "<embed", "vbscript:",
                         "data:text/html"})
            ac_.addPattern(p);
        ac_.build();
        const char* e = std::getenv("NOVA_XSS_TAG_STRUCT");
        legacyTagMatch_ = e && std::string(e) == "0";
    }

    const char* name() const override { return "XSS"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<XssDetector>(); }

    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            if (!ac_.containsAny(norm)) continue;  // 预筛：无任何 XSS 特征，零成本放行
            if (legacyTagMatch_)  // 回滚开关：恢复裸关键词口径
                return {Action::BLOCK, "XSS-001", "XSS", "Cross-site scripting detected", norm};
            // 命中集合只含 "<script" 时进入结构判定；含任一高置信特征即拦截。
            // scan() 为空（预筛命中但逐模式复核无命中）按保守策略拦截，绝不因复核失败放行。
            auto hits = ac_.scan(norm);
            if (hits.empty())
                return {Action::BLOCK, "XSS-001", "XSS", "Cross-site scripting detected", norm};
            for (auto& h : hits) {
                if (h.patternId != scriptTagPid_)
                    return {Action::BLOCK, "XSS-001", "XSS",
                            "Cross-site scripting detected", norm};
            }
            if (hasScriptElement(norm)) {
                return {Action::BLOCK, "XSS-001", "XSS",
                        "script element with executable structure", norm};
            }
        }
        return {};
    }

private:
    // 标签名边界：<script 之后必须紧跟 '>' / '/' / 空白才是合法标签名结束，
    // 否则是 <script-example>、<scriptfoo> 这类正文词形（HTML 解析器不认作 script 标签）。
    static bool isTagNameBoundary(char c) {
        return c == '>' || c == '/' || c == ' ' || c == '\t' || c == '\n' ||
               c == '\r' || c == '\v' || c == '\f';
    }

    // 从 pos 起寻找开始标签的 '>'，跳过引号包裹的属性值（属性值内的 '>' 不结束标签）
    static size_t findTagEnd(const std::string& s, size_t pos) {
        char quote = 0;
        for (size_t i = pos; i < s.size(); ++i) {
            char c = s[i];
            if (quote) {
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' || c == '\'') { quote = c; continue; }
            if (c == '>') return i;
        }
        return std::string::npos;
    }

    // 属性区是否非空（忽略空白与自闭合斜杠）：src= / type= / language= / on*= 等均算属性
    static bool hasAttributes(const std::string& s, size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            char c = s[i];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' ||
                c == '\f' || c == '/')
                continue;
            return true;
        }
        return false;
    }

    // 是否存在配对结束标签 </script>（标签名边界合法）
    static bool hasClosingScript(const std::string& s, size_t pos) {
        static const std::string kClose = "</script";
        while ((pos = s.find(kClose, pos)) != std::string::npos) {
            size_t after = pos + kClose.size();
            if (after >= s.size() || isTagNameBoundary(s[after])) return true;
            pos = after;
        }
        return false;
    }

    // script 开始标签的结构判定：真实可执行元素 vs 正文中的标签字样。
    // 拦截：开始标签带属性（src= 外链脚本、type/language、事件属性等）或存在配对结束标签。
    // 放行：标签名边界非法、标签未闭合、无属性且无结束标签（正文/文档语义）。
    static bool hasScriptElement(const std::string& s) {
        size_t pos = 0;
        while ((pos = s.find("<script", pos)) != std::string::npos) {
            size_t after = pos + 7;
            pos = after;
            if (after >= s.size() || !isTagNameBoundary(s[after])) continue;
            size_t tagEnd = findTagEnd(s, after);
            if (tagEnd == std::string::npos) continue;  // 未闭合的开始标签：无标签结构
            if (hasAttributes(s, after, tagEnd)) return true;   // ① 带属性
            if (hasClosingScript(s, tagEnd + 1)) return true;   // ② 配对的结束标签
        }
        return false;
    }

    AcAutomaton ac_;
    int scriptTagPid_ = 0;
    bool legacyTagMatch_ = false;
};

// ---- 命令注入/RCE 检测器 ----
class CommandInjectionDetector : public IDetector {
public:
    CommandInjectionDetector() {
        // 命令注入的 ">" / "<" 只认 shell 重定向语义（"> /"、">/"、">>/"、"2>&1"、"< /"），
        // 不再用裸尖括号做词典匹配：裸 "<" 会把 <hello>/<b> 这类自定义标签判成命令注入
        // （复测确认基线 RCE-001 误报根因），裸 ">" 也会命中 "price>100" 之类正常比较。
        // 同理去掉裸 "&&"/"||"：查询串里 "a=1&&b=2" 很常见，而 "&&cat /etc/shadow" 这类
        // 真实注入由结构规则（分隔符 + 命令关键字）覆盖，无需短语词典。
        for (auto& p : {";ls", "|ls", "`ls`", "$(",
                         "> /", ">/", ">>/", "2>&1", "< /",
                         "/bin/", "/etc/passwd", "wget ", "curl ", "nc ",
                         "bash -i", "python -c", "perl -e", "system(", "exec(",
                         "passthru(", "shell_exec(", "proc_open("})
            ac_.addPattern(p);
        ac_.build();
    }

    const char* name() const override { return "RCE"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<CommandInjectionDetector>(); }

    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            if (ac_.containsAny(norm)) {
                return {Action::BLOCK, "RCE-001", "RCE", "Command injection / RCE detected", norm};
            }
            // 结构判定：分隔符 + 命令关键字。词典预筛只能覆盖固定短语，攻击者换命令名
            // （|id、`id`、1;id、;whoami …）即可绕过，故补一层与命令名无关的结构规则。
            if (shellStructureScore(payload) >= kShellScoreThreshold) {
                return {Action::BLOCK, "RCE-002", "RCE",
                        "Shell command executed after separator", norm};
            }
        }
        return {};
    }

private:
    // ---- 结构判定：命令分隔符（; | & 反引号 $( 换行）+ 命令关键字 ----
    // 打分口径（阈值 3）：
    //   +3 命令后是强上下文：另一个分隔符/重定向/引号、绝对路径、-选项、通配、数字参数
    //   +2 命令后是普通单词（散文形态，如 "cats; id like dogs"）或命令即结尾
    //   +1 分隔符左侧是值闭合（数字/引号/右括号/= 等）或分隔符位于载荷起始
    // 于是 1;id、|id、`id`、;cat /etc/passwd 命中，而散文里的 id/select 不计分。
    static constexpr int kShellScoreThreshold = 3;

    // 命令关键字词典：只收常见系统/shell 命令，按完整 token 比较
    // （因此 "said" 不会命中 "id"，"java" 这类歧义词靠"裸结尾不加分"兜住）。
    static bool isCommandWord(const std::string& t) {
        static const char* kCmds[] = {
            "id", "whoami", "cat", "ls", "dir", "sh", "bash", "zsh", "dash", "nc", "ncat",
            "netcat", "wget", "curl", "ping", "telnet", "ssh", "scp", "sftp", "ftp", "dig",
            "nslookup", "python", "python3", "perl", "ruby", "php", "node", "java", "gcc",
            "rm", "cp", "mv", "mkdir", "rmdir", "touch", "ln", "chmod", "chown", "chattr",
            "echo", "printf", "sleep", "kill", "killall", "pkill", "ps", "top", "env",
            "export", "uname", "hostname", "ifconfig", "ip", "netstat", "ss", "route", "arp",
            "tar", "unzip", "gzip", "zip", "base64", "xxd", "od", "strings", "find", "grep",
            "awk", "sed", "head", "tail", "sort", "uniq", "wc", "cut", "tr", "xargs", "tee",
            "dd", "mount", "umount", "crontab", "sudo", "su", "passwd", "useradd", "systemctl",
            "service", "reboot", "shutdown", "docker", "kubectl", "nmap", "sqlmap", "busybox",
            "which", "whereis", "locate", "getent", "readlink", "stat", "file", "tcpdump",
            "cmd", "powershell", "certutil", "bitsadmin"};
        for (const char* c : kCmds)
            if (t == c) return true;
        return false;
    }

    // 分隔符识别：返回分隔符长度（0 = 不是分隔符）。$$ 不在此列，避免误吃模板变量。
    static size_t separatorLen(const std::string& s, size_t i) {
        char c = s[i];
        if (c == ';' || c == '|' || c == '&' || c == '`') return 1;
        if (c == '$' && i + 1 < s.size() && s[i + 1] == '(') return 2;
        if (c == '\n' || c == '\r') return 1;
        return 0;
    }

    static bool isValueLikeLeft(const std::string& s, size_t i) {
        if (i == 0) return true;  // 载荷起始即为命令（|id、`id`、;id）
        char c = s[i - 1];
        return std::isdigit(static_cast<unsigned char>(c)) || c == '\'' || c == '"' ||
               c == ')' || c == ']' || c == '}' || c == '=' || c == ';' || c == '|' ||
               c == '&' || c == '`';
    }

    // 命令名之后的上下文强度：3 = 明确的命令参数形态，2 = 普通单词/结尾（弱信号）
    static int commandTailScore(const std::string& s, size_t p) {
        size_t n = s.size();
        size_t q = p;
        while (q < n && (s[q] == ' ' || s[q] == '\t')) ++q;
        if (q >= n) return 2;  // 命令即结尾：裸命令，靠左侧值闭合加分才达标
        char c = s[q];
        if (c == ';' || c == '|' || c == '&' || c == '>' || c == '<' || c == ')' ||
            c == '`' || c == '\'' || c == '"' || c == '\n' || c == '\r' || c == '/' ||
            c == '-' || c == '*' || c == '$' || std::isdigit(static_cast<unsigned char>(c)))
            return 3;  // 另一个分隔符/重定向/路径/选项/通配/变量/数字参数
        size_t t = q;
        while (t < n && (std::isalnum(static_cast<unsigned char>(s[t])) || s[t] == '_' ||
                         s[t] == '-' || s[t] == '.' || s[t] == '/'))
            ++t;
        std::string arg = s.substr(q, t - q);
        if (!arg.empty() && (arg[0] == '/' || arg[0] == '-' || arg[0] == '.')) return 3;
        if (arg.compare(0, 4, "http") == 0) return 3;
        bool allDigits = !arg.empty();
        for (char ch : arg)
            if (!std::isdigit(static_cast<unsigned char>(ch))) { allDigits = false; break; }
        return allDigits ? 3 : 2;
    }

    static int shellStructureScore(const std::string& payload) {
        // 用 evasionNormalize（URL 解码多层 + NFKC + 小写，保留分隔符）而不是 normalize：
        // normalize 会把换行/制表折叠成空格、把注释块抹掉，换行分隔符形态会丢失。
        std::string s = Decoder::evasionNormalize(payload);
        if (s.find_first_of(";|&`$") == std::string::npos && s.find('\n') == std::string::npos)
            return 0;  // 快速排除：无任何分隔符候选
        int best = 0;
        for (size_t i = 0, n = s.size(); i < n; ++i) {
            size_t sl = separatorLen(s, i);
            if (!sl) continue;
            size_t p = i + sl;
            while (p < n && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
            size_t ws = p;
            while (p < n && (std::isalnum(static_cast<unsigned char>(s[p])) ||
                             s[p] == '_' || s[p] == '-'))
                ++p;
            if (p == ws) continue;
            if (!isCommandWord(s.substr(ws, p - ws))) continue;
            int score = commandTailScore(s, p);
            if (isValueLikeLeft(s, i)) ++score;
            if (score > best) best = score;
        }
        return best;
    }

    AcAutomaton ac_;
};

// ---- 路径遍历检测器 ----
class PathTraversalDetector : public IDetector {
public:
    PathTraversalDetector() {
        for (auto& p : {"../", "..\\", "%2e%2e", "....//", "..%2f", "/etc/", "c:\\", "c:/",
                         "boot.ini", "win.ini", "php://", "file://"})
            ac_.addPattern(p);
        ac_.build();
    }

    const char* name() const override { return "Traversal"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<PathTraversalDetector>(); }

    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            if (ac_.containsAny(norm)) {
                return {Action::BLOCK, "TRAV-001", "Traversal", "Path traversal detected", norm};
            }
            // TRAV-002：/proc 敏感文件/目录读取（LFI）。AC 不含 /proc，必须单独结构判定；
            // 不启用整个 IPS 模块（会引入 HPP/C2 等额外误报面），这里只覆盖 proc 敏感路径。
            // queryParams 的值已是独立载荷；对 body / 原始 query 串这类 key=value、a=b&c=d
            // 形态，再按 & 和 = 切片，让值部分也参与路径判定（路径不含 =/&，切片零误伤）。
            if (hasProtectedProcPath(norm)) {
                return {Action::BLOCK, "TRAV-002", "Traversal",
                        "Sensitive proc filesystem access", norm};
            }
        }
        return {};
    }

    // 在归一化载荷中定位受保护 proc 路径：整串 + 按 &/= 切出的值片段。
    static bool hasProtectedProcPath(const std::string& norm) {
        if (isProtectedProcPath(norm)) return true;
        size_t seg = 0;
        while (seg <= norm.size()) {
            size_t amp = norm.find_first_of("&=", seg);
            std::string frag = (amp == std::string::npos)
                                   ? norm.substr(seg)
                                   : norm.substr(seg, amp - seg);
            if (!frag.empty() && isProtectedProcPath(frag)) return true;
            if (amp == std::string::npos) break;
            seg = amp + 1;
        }
        return false;
    }

private:
    // TRAV-002：判定归一化后的载荷是否指向 /proc 敏感文件/目录。
    // 做法：剥离查询串/锚点 → \ 转 / → 合并重复斜杠 → 按段解析 . / ..，
    // 然后要求 proc 段位于路径根（排除 /tmp/proc/... 这类非 procfs 路径），
    // 进程标识为 self / thread-self / 数字 PID，目标段精确匹配受保护文件或目录。
    // 精确段匹配避免子串误伤：/proc/self/environ.bak 放行、/proc/self/status 放行。
    static bool isProtectedProcPath(const std::string& norm) {
        std::string p = norm;
        size_t q = p.find_first_of("?#");
        if (q != std::string::npos) p.resize(q);
        if (p.empty()) return false;
        // \ → / 并合并重复斜杠
        std::string col;
        col.reserve(p.size());
        bool prevSlash = false;
        for (char c : p) {
            char ch = (c == '\\') ? '/' : c;
            if (ch == '/') { if (!prevSlash) col.push_back('/'); prevSlash = true; }
            else { col.push_back(ch); prevSlash = false; }
        }
        // 按 / 切分并解析 . / ..（.. 在根段被忽略，等价于路径解析到根后不再上溯）
        std::vector<std::string> resolved;
        std::string cur;
        for (size_t i = 0; i <= col.size(); ++i) {
            if (i == col.size() || col[i] == '/') {
                if (!cur.empty()) {
                    if (cur == ".") {}
                    else if (cur == "..") { if (!resolved.empty()) resolved.pop_back(); }
                    else resolved.push_back(cur);
                    cur.clear();
                }
            } else {
                cur.push_back(col[i]);
            }
        }
        if (resolved.size() < 3 || resolved[0] != "proc") return false;
        // 进程标识：self / thread-self / 纯数字 PID
        const std::string& pid = resolved[1];
        bool pidOk = (pid == "self" || pid == "thread-self");
        if (!pidOk && !pid.empty()) {
            pidOk = true;
            for (char c : pid)
                if (!std::isdigit(static_cast<unsigned char>(c))) { pidOk = false; break; }
        }
        if (!pidOk) return false;
        const std::string& tgt = resolved[2];
        static const char* kFiles[] = {"environ", "cmdline", "maps", "mem",
                                       "mounts", "mountinfo", "auxv"};
        for (const char* f : kFiles)
            if (tgt == f) return true;
        // fd / root / cwd 是指向敏感资源的符号链接目录，其下任意子路径均敏感
        if (tgt == "fd" || tgt == "root" || tgt == "cwd") return true;
        return false;
    }

    AcAutomaton ac_;
};

// ---- 服务端模板注入 SSTI 检测器 ----
class SstiDetector : public IDetector {
public:
    SstiDetector() {
        // 注意：裸 "{{"/"}}" 不进 AC 词典——嵌套 JSON（{"a":{"b":1}}）结尾必然带
        // 连续 "}"，单括号模式会系统性误伤合法 JSON（复测 C4r 项证实 5000 层
        // 嵌套 JSON 被 SSTI-001 误拦）。{{...}} 改为 detect 中成对共现判定。
        for (auto& p : {"${", "<%=", "%{", "{%", "%}",
                         "7*7", "config.items", "self.__init__", "__globals__",
                         "request|attr", "lipsum.__globals__", "get_flashed_messages"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "SSTI"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<SstiDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            if (ac_.containsAny(norm)) {
                return {Action::BLOCK, "SSTI-001", "SSTI", "Server-side template injection", norm};
            }
            // Jinja/Twig 风格 {{表达式}}：要求成对共现（JSON 中 "{" 后必跟引号，
            // "{{" 在合法 JSON 中不存在，成对判定对 JSON 永假，零误伤）
            if (norm.find("{{") != std::string::npos &&
                norm.find("}}") != std::string::npos) {
                return {Action::BLOCK, "SSTI-001", "SSTI", "Server-side template injection", norm};
            }
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- XXE / XML 外部实体检测器 ----
class XxeDetector : public IDetector {
public:
    XxeDetector() {
        // 仅匹配 XML 上下文特征，避免裸词 system/public 误伤正常路径/字段(如 /api/auth/system/info)
        // 真实 XXE 必带 <!ENTITY>/<!DOCTYPE，由下方精确特征兜底
        for (auto& p : {"<!entity", "<!doctype", "externalentity",
                         "%remote;", "file:///etc", "expect://"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "XXE"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<XxeDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            if (ac_.containsAny(norm)) {
                return {Action::BLOCK, "XXE-001", "XXE", "XML external entity injection", norm};
            }
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- SSRF 服务器端请求伪造检测器 ----
class SsrfDetector : public IDetector {
public:
    SsrfDetector() {
        // 强特征：非常规协议与云元数据——业务输入中几乎不会合法出现，命中即拦
        for (auto& p : {"gopher://", "dict://", "ftp://", "tftp://", "ldap://",
                         "100.100.100.200", "metadata.google", "169.254."})
            acStrong_.addPattern(p);
        acStrong_.build();
        // 弱特征：内网地址字面量。裸出现于描述性参数属正常业务——无线 AC Portal
        // 重定向会携带 wlanuserip/wlanapip 等内网地址（复测确认被 SSRF-001 误杀），
        // 必须结合「请求目标上下文」二次确认才可判定：前有 scheme://、//、@，
        // 或处于 URL 类参数（url/redirect/next 等）的值中。
        for (auto& p : {"127.0.0.1", "localhost", "0.0.0.0", "[::1]",
                         "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                         "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                         "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31."})
            acWeak_.addPattern(p);
        acWeak_.build();
    }
    const char* name() const override { return "SSRF"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<SsrfDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        // 仅检测用户可控输入（path/query/body/参数），不扫 Host 等头，避免误报正常回环地址
        std::vector<std::string> payloads{req.path, req.query, req.body};
        for (auto& [k, v] : req.queryParams) {
            payloads.push_back(k); payloads.push_back(v);
            // URL 类参数名 + 内网地址值 → 直接判定（?url=http://内网/、?redirect=//内网 等）
            std::string vn = Decoder::normalize(v);
            if (isUrlParam(Decoder::normalize(k)) && containsInternal(vn))
                return {Action::BLOCK, "SSRF-001", "SSRF", "Server-side request forgery", vn};
        }
        for (auto& payload : payloads) {
            std::string norm = Decoder::normalize(payload);
            if (acStrong_.containsAny(norm)) {
                return {Action::BLOCK, "SSRF-001", "SSRF", "Server-side request forgery", norm};
            }
            // 弱特征需二次确认内网地址处于请求目标上下文
            if (acWeak_.containsAny(norm) && internalAsTarget(norm)) {
                return {Action::BLOCK, "SSRF-001", "SSRF", "Server-side request forgery", norm};
            }
        }
        return {};
    }
private:
    // 常见可被后端当作请求目标使用的 URL 类参数名（小写）。
    // wlanuserip/wlanapip/clientip/userip 等描述性参数刻意不在列。
    static bool isUrlParam(const std::string& k) {
        static const char* names[] = {
            "url", "uri", "link", "src", "href", "redirect", "redirecturl", "redirecturi",
            "next", "target", "callback", "return", "returnurl", "continue", "dest",
            "destination", "site", "load", "fetch", "proxy", "feed", "host", "img",
            "image", "view", "page", "domain", "remote", "addr", "address", "endpoint",
            "goto", "forward", "forwardurl", "toredirect", "rurl", "u", "ref"};
        for (auto n : names) if (k == n) return true;
        return false;
    }

    static bool containsInternal(const std::string& s) {
        static const char* feats[] = {
            "127.0.0.1", "localhost", "0.0.0.0", "[::1]", "10.", "192.168.",
            "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
            "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
            "172.28.", "172.29.", "172.30.", "172.31."};
        for (auto f : feats) if (s.find(f) != std::string::npos) return true;
        return false;
    }

    // 内网地址是否处于「请求目标」位置：紧邻前缀为 ://、//、@ 即视为被当作
    // 请求目标使用（http://内网、//内网、user@内网）；等号/引号/JSON 键值等
    // 描述性上下文一律放行。
    static bool internalAsTarget(const std::string& s) {
        static const char* feats[] = {
            "127.0.0.1", "localhost", "0.0.0.0", "[::1]", "10.", "192.168.",
            "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
            "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
            "172.28.", "172.29.", "172.30.", "172.31."};
        for (auto f : feats) {
            std::string fs(f);
            size_t pos = 0;
            while ((pos = s.find(fs, pos)) != std::string::npos) {
                if (pos >= 3 && s.compare(pos - 3, 3, "://") == 0) return true;
                if (pos >= 2 && s.compare(pos - 2, 2, "//") == 0) return true;
                if (pos >= 1 && s[pos - 1] == '@') return true;
                pos += fs.size();
            }
        }
        return false;
    }

    AcAutomaton acStrong_;
    AcAutomaton acWeak_;
};

// ---- CRLF 注入 / HTTP 响应拆分 / 请求走私 检测器 ----
class CrlfDetector : public IDetector {
public:
    CrlfDetector() {
        for (auto& p : {"%0d%0a", "%0a", "set-cookie", "content-length", "transfer-encoding",
                         "\r\n\r\n", "0\r\n\r\n"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "CRLF"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<CrlfDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        // CRLF 注入/响应拆分的注入面是 URL 与请求头，请求体含 CRLF 属正常
        // （如 multipart 边界），故不扫描 body，避免上传误报。
        std::vector<std::string> payloads;
        payloads.push_back(req.path);
        payloads.push_back(req.query);
        for (auto& [k, v] : req.headers) payloads.push_back(v);
        for (auto& [k, v] : req.queryParams) {
            payloads.push_back(k);
            payloads.push_back(v);
        }
        for (auto& payload : payloads) {
            std::string norm = Decoder::normalize(payload);
            if (ac_.containsAny(norm)) {
                return {Action::BLOCK, "CRLF-001", "CRLF", "CRLF injection / response splitting", norm};
            }
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- 敏感信息泄露 / 探针 检测器 ----
class InfoLeakDetector : public IDetector {
public:
    InfoLeakDetector() {
        for (auto& p : {".env", ".git/", ".svn/", "web.config", ".htaccess",
                         "/wp-admin", "phpinfo", ".bak", ".sql", "/.aws/",
                         "id_rsa", ".pem", "debug=true", "actuator"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "InfoLeak"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<InfoLeakDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            if (ac_.containsAny(norm)) {
                // 合法证书分发路径例外：ca.pem 为 RADIUS 业务必需的对客分发
                // （V6 复测误报项）。精确匹配归一化路径，不影响其它 .pem 探测拦截。
                if (norm == "/api/radius/config/ca.pem") continue;
                return {Action::BLOCK, "LEAK-001", "InfoLeak", "Sensitive path / info probing", norm};
            }
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- 扫描器/恶意爬虫 User-Agent 检测器 ----
class ScannerDetector : public IDetector {
public:
    ScannerDetector() {
        for (auto& p : {"sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus",
                         "dirbuster", "gobuster", "wfuzz", "burpsuite", "burp",
                         "zgrab", "havij", "wpscan", "metasploit", "skipfish", "hydra"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "Scanner"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<ScannerDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        auto it = req.headers.find("User-Agent");
        if (it != req.headers.end()) {
            std::string ua = it->second;
            for (auto& c : ua) c = (char)std::tolower((unsigned char)c);
            if (ac_.containsAny(ua)) {
                return {Action::BLOCK, "SCAN-001", "Scanner", "Security scanner / malicious UA", ua};
            }
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- 文件上传检测器：危险扩展名 / multipart 内嵌可执行内容 ----
class FileUploadDetector : public IDetector {
public:
    FileUploadDetector() {
        // 危险可执行/脚本扩展名（出现在 filename= 或路径中即高危）
        for (auto& p : {".php", ".phtml", ".php3", ".php5", ".jsp", ".jspx",
                         ".asp", ".aspx", ".asa", ".cer", ".ashx", ".asmx",
                         ".exe", ".dll", ".so", ".sh", ".py", ".pl", ".cgi",
                         ".war", ".jar", ".htaccess", ".user.ini"})
            ac_.addPattern(p);
        // multipart 内嵌的可执行内容特征
        for (auto& p : {"<?php", "<%", "eval(", "#!/bin", "pk\x03\x04"})
            ac2_.addPattern(p);
        ac_.build(); ac2_.build();
    }
    const char* name() const override { return "FileUpload"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<FileUploadDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        // 仅 multipart/form-data 或含 filename= 才视为上传面，避免普通请求误报
        std::string ct;
        auto it = req.headers.find("Content-Type");
        if (it != req.headers.end()) { ct = it->second; for (auto& c : ct) c = (char)std::tolower((unsigned char)c); }
        bool isUpload = ct.find("multipart/form-data") != std::string::npos ||
                        req.body.find("filename=") != std::string::npos;
        if (!isUpload) return {};
        // PHP2Shell 类畸形 multipart 防护（CVE-2026-109618/109619）：
        // 特制 multipart POST 触发 PHP 核心内存破坏。正常表单 part 数量远低于 500，
        // 超限即视为畸形 multipart 洪泛/内存破坏尝试，直接拦截。
        {
            std::string low = req.body;
            for (auto& c : low) c = (char)std::tolower((unsigned char)c);
            size_t parts = 0, pos = 0;
            while ((pos = low.find("content-disposition", pos)) != std::string::npos) {
                if (++parts > 500)
                    return {Action::BLOCK, "UPLOAD-003", "FileUpload", "Malformed multipart flood (PHP2Shell)", ""};
                pos += 19;
            }
        }
        std::string norm = Decoder::normalize(req.body);
        std::string normPath = Decoder::normalize(req.path);
        std::string normQ = Decoder::normalize(req.query);
        if (ac_.containsAny(norm) || ac_.containsAny(normPath) || ac_.containsAny(normQ))
            return {Action::BLOCK, "UPLOAD-001", "FileUpload", "Dangerous upload file extension", norm};
        if (ac2_.containsAny(norm))
            return {Action::BLOCK, "UPLOAD-002", "FileUpload", "Executable content in upload body", norm};
        return {};
    }
private:
    AcAutomaton ac_, ac2_;
};

// ---- Java 代码注入检测器：OGNL / SpEL / EL 表达式 / Runtime.exec ----
class JavaCodeInjectionDetector : public IDetector {
public:
    JavaCodeInjectionDetector() {
        for (auto& p : {"runtime.getruntime", ".exec(", "processbuilder",
                         "ognl.ognlcontext", "@ognl", "getclass().forname",
                         "t(java.lang.runtime)", "new java.lang.processbuilder",
                         "class.forname", "method.invoke", "spel", "${t(", "#runtime",
                         "getmethod(", "scriptengine", "javax.script"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "JavaCode"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<JavaCodeInjectionDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            for (auto& c : norm) c = (char)std::tolower((unsigned char)c);
            if (ac_.containsAny(norm))
                return {Action::BLOCK, "JCODE-001", "JavaCode", "Java code injection (OGNL/SpEL/EL)", norm};
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- Java 反序列化检测器：序列化魔数 / 危险 gadget 类名 ----
class JavaDeserializationDetector : public IDetector {
public:
    JavaDeserializationDetector() {
        // 危险 gadget 类/包名（ysoserial 常见链）
        for (auto& p : {"org.apache.commons.collections", "commons.beanutils",
                         "invokertransformer", "chainedtransformer", "annotationinvocationhandler",
                         "jrmpclient", "lookupsecuresystray", "badattributevalueexp",
                         "templatesimpl", "javassist", "groovy.lang.metaclass",
                         "readobject", "defaultreadobject", "priorityqueue"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "JavaDeser"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<JavaDeserializationDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            // Java 序列化魔数 AC ED 00 05（原始字节）
            if (payload.size() >= 4 && (unsigned char)payload[0] == 0xAC &&
                (unsigned char)payload[1] == 0xED && payload[2] == 0x00 && payload[3] == 0x05)
                return {Action::BLOCK, "JDESER-001", "JavaDeser", "Java serialized object magic bytes", payload.substr(0, 8)};
            // Base64 编码的魔数 rO0AB
            if (payload.find("rO0AB") != std::string::npos)
                return {Action::BLOCK, "JDESER-002", "JavaDeser", "Base64 Java serialized object", "rO0AB"};
            std::string norm = Decoder::normalize(payload);
            for (auto& c : norm) c = (char)std::tolower((unsigned char)c);
            if (ac_.containsAny(norm))
                return {Action::BLOCK, "JDESER-003", "JavaDeser", "Java deserialization gadget", norm};
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- PHP 反序列化检测器：serialize 对象字面量 / __wakeup / __destruct ----
class PhpDeserializationDetector : public IDetector {
public:
    PhpDeserializationDetector() {
        for (auto& p : {"__wakeup", "__destruct", "__construct", "__tostring",
                         "__call", "__get", "__set", "phar://"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "PhpDeser"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<PhpDeserializationDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            // PHP 序列化对象字面量：O:<len>:"<class>":<n>:{...}
            if (hasPhpSerializedObject(norm))
                return {Action::BLOCK, "PDESER-001", "PhpDeser", "PHP serialized object literal", norm};
            std::string low = norm; for (auto& c : low) c = (char)std::tolower((unsigned char)c);
            if (ac_.containsAny(low))
                return {Action::BLOCK, "PDESER-002", "PhpDeser", "PHP magic method / phar deserialization", norm};
        }
        return {};
    }
private:
    // 匹配 O:数字:" 或 C:数字:"（PHP 对象/可序列化类开头，normalize 后已统一小写），并含 ":{" / "s:"
    static bool hasPhpSerializedObject(const std::string& s) {
        for (size_t i = 0; i + 4 < s.size(); ++i) {
            char c0 = (char)std::tolower((unsigned char)s[i]);
            if ((c0 == 'o' || c0 == 'c') && s[i+1] == ':') {
                size_t j = i + 2;
                if (j < s.size() && s[j] == '+') ++j;
                size_t d = j;
                while (d < s.size() && std::isdigit((unsigned char)s[d])) ++d;
                if (d > j && d + 1 < s.size() && s[d] == ':' && s[d+1] == '"') {
                    if (s.find(":{", d) != std::string::npos || s.find("s:", d) != std::string::npos)
                        return true;
                }
            }
        }
        return false;
    }
    AcAutomaton ac_;
};

// ---- ASP/ASPX 代码注入检测器：vbscript/jscript/eval request ----
class AspCodeInjectionDetector : public IDetector {
public:
    AspCodeInjectionDetector() {
        for (auto& p : {"eval request", "execute request", "execute(request",
                         "eval(request", "response.write", "createobject(\"wscript",
                         "createobject(\"shell", "wscript.shell", "shell.application",
                         "server.createobject", "<%eval", "<%execute", "vbscript:",
                         "request.form", "request.querystring" ,"eval vbs", "executeglobal"})
            ac_.addPattern(p);
        ac_.build();
    }
    const char* name() const override { return "ASPCode"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<AspCodeInjectionDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        for (auto& payload : req.collectPayloads()) {
            std::string norm = Decoder::normalize(payload);
            for (auto& c : norm) c = (char)std::tolower((unsigned char)c);
            if (ac_.containsAny(norm))
                return {Action::BLOCK, "ASP-001", "ASPCode", "ASP/ASPX code injection", norm};
        }
        return {};
    }
private:
    AcAutomaton ac_;
};

// ---- CSRF 检测器：跨站状态变更请求缺少同源凭证/Token ----
// 对"改变状态"的方法(POST/PUT/DELETE/PATCH)做同源校验：存在 Referer/Origin 时必须是同源，
// 且带自定义防 CSRF 头(X-CSRF-Token/X-XSRF-TOKEN)的视为已防护直接放行；跨域且无 Token → 拦截。
class CsrfDetector : public IDetector {
public:
    CsrfDetector() = default;
    const char* name() const override { return "CSRF"; }
    std::unique_ptr<IDetector> clone() const override { return std::make_unique<CsrfDetector>(); }
    DetectionResult detect(const HttpRequest& req) override {
        // 只对状态变更方法校验；GET/HEAD/OPTIONS 不做（幂等/预检）
        std::string m = req.method; for (auto& c : m) c = (char)std::toupper((unsigned char)c);
        if (!(m == "POST" || m == "PUT" || m == "DELETE" || m == "PATCH")) return {};
        // 已带防 CSRF Token 头 → 视为业务已防护
        if (req.headers.count("X-CSRF-Token") || req.headers.count("X-XSRF-TOKEN") ||
            req.headers.count("X-Csrf-Token") || req.headers.count("X-Xsrf-Token"))
            return {};
        std::string host = headerCi(req, "Host");
        // 前置可信反代(nginx)会把 Host 重写为内部上游名(如 novawaf-admin)，
        // 同源校验须以用户可见的原始 Host 为准，由 X-Forwarded-Host 透传
        std::string xfh = headerCi(req, "X-Forwarded-Host");
        if (!xfh.empty()) host = xfh;
        std::string origin = headerCi(req, "Origin");
        std::string referer = headerCi(req, "Referer");
        std::string src = !origin.empty() ? origin : referer;
        if (src.empty() || host.empty()) return {};  // 无来源头：交由浏览器 SameSite/业务处理，不拦
        std::string srcHost = hostOf(src);
        for (auto& c : srcHost) c = (char)std::tolower((unsigned char)c);
        std::string h = host; for (auto& c : h) c = (char)std::tolower((unsigned char)c);
        stripPort(h); stripPort(srcHost);
        if (!srcHost.empty() && !h.empty() && srcHost != h)
            return {Action::BLOCK, "CSRF-001", "CSRF", "Cross-site state-changing request without token", src};
        return {};
    }
private:
    static std::string headerCi(const HttpRequest& req, const std::string& name) {
        for (auto& [k, v] : req.headers) {
            std::string lk = k; for (auto& c : lk) c = (char)std::tolower((unsigned char)c);
            std::string ln = name; for (auto& c : ln) c = (char)std::tolower((unsigned char)c);
            if (lk == ln) return v;
        }
        return {};
    }
    static std::string hostOf(const std::string& url) {
        size_t p = url.find("://");
        std::string s = (p == std::string::npos) ? url : url.substr(p + 3);
        size_t slash = s.find('/');
        return slash == std::string::npos ? s : s.substr(0, slash);
    }
    static void stripPort(std::string& h) {
        size_t c = h.rfind(':');
        if (c != std::string::npos && h.find(']') == std::string::npos) h = h.substr(0, c);
    }
};

// ---- 威胁情报 IOC 适配检测器：把 ThreatIntel 接入流水线 ----
class TiDetector : public IDetector {
public:
    explicit TiDetector(std::shared_ptr<ThreatIntel> ti) : ti_(std::move(ti)) {}
    const char* name() const override { return "ThreatIntel"; }
    std::unique_ptr<IDetector> clone() const override {
        return std::make_unique<TiDetector>(ti_);
    }
    DetectionResult detect(const HttpRequest& req) override {
        if (!ti_) return {};
        auto r = ti_->match(req);
        return r ? *r : DetectionResult{};
    }
private:
    std::shared_ptr<ThreatIntel> ti_;
};

}  // namespace novawaf
