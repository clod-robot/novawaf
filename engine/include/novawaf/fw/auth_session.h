// NovaWAF - 已认证会话识别（用于 L3 封禁降级）
// opt-in：仅当配置了 NOVA_AUTH_COOKIE 或 NOVA_AUTH_HEADER 时启用。
// 命中任一标记 → 视为已认证会话，不投 fw L3 封禁（仍单笔 403 + 走现有 rate guard 限流），
// 避免 NAT 出口共享 IP 场景下，一个账号的攻击触发把同 IP 其他用户全端口封掉。
#pragma once

#include "novawaf/detect/http_model.h"

#include <cctype>
#include <cstdlib>
#include <string>
#include <string_view>

namespace novawaf {

// 大小写不敏感地从 headers 取值（与 main.cpp 的 hdrCi 行为一致，独立实现避免跨 TU 依赖）
inline std::string headerFindCi(const std::unordered_map<std::string, std::string>& headers,
                                const std::string& key) {
    for (const auto& kv : headers) {
        if (kv.first.size() != key.size()) continue;
        bool eq = true;
        for (size_t i = 0; i < key.size(); ++i) {
            if (std::tolower((unsigned char)kv.first[i]) != std::tolower((unsigned char)key[i])) {
                eq = false;
                break;
            }
        }
        if (eq) return kv.second;
    }
    return {};
}

// Cookie: "a=1; session=abc; Path=/" 中是否存在 name= 且值非空
inline bool cookieHasValue(const std::string& cookie, const std::string& name) {
    if (cookie.empty() || name.empty()) return false;
    std::string_view sv(cookie);
    const std::string prefix = name + "=";
    size_t pos = 0;
    while (pos < sv.size()) {
        size_t sep = sv.find(';', pos);
        std::string_view seg = (sep == std::string_view::npos) ? sv.substr(pos) : sv.substr(pos, sep - pos);
        // trim leading spaces
        size_t s = 0;
        while (s < seg.size() && (seg[s] == ' ' || seg[s] == '\t')) ++s;
        if (seg.size() - s >= prefix.size() &&
            seg.compare(s, prefix.size(), prefix) == 0) {
            // 值非空（= 后面至少一个字符，忽略纯空白）
            std::string_view val = seg.substr(s + prefix.size());
            size_t e = 0;
            while (e < val.size() && (val[e] == ' ' || val[e] == '\t')) ++e;
            if (e < val.size()) return true;
        }
        if (sep == std::string_view::npos) break;
        pos = sep + 1;
    }
    return false;
}

inline bool isAuthenticatedSession(const HttpRequest& req) {
    const char* cookieName = std::getenv("NOVA_AUTH_COOKIE");
    const char* headerName = std::getenv("NOVA_AUTH_HEADER");
    const bool hasCookie = cookieName && *cookieName;
    const bool hasHeader = headerName && *headerName;
    if (!hasCookie && !hasHeader) return false;  // 未配置 → 恒 false，行为不变
    if (hasCookie) {
        std::string cookie = headerFindCi(req.headers, "Cookie");
        if (cookieHasValue(cookie, cookieName)) return true;
    }
    if (hasHeader) {
        std::string v = headerFindCi(req.headers, headerName);
        if (!v.empty()) return true;
    }
    return false;
}

}  // namespace novawaf
