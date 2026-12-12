// 本机密钥读取：与 scripts/secrets_tool.py、管理端 EnvironmentPostProcessor 共用格式。
// 密钥由 /etc/machine-id 经 PBKDF2-HMAC-SHA256 派生，字段值使用 AES-256-GCM。
#pragma once

#include <openssl/evp.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

namespace novawaf::detail {

inline bool decodeBase64(const std::string& text, std::vector<unsigned char>& out) {
    if (text.empty() || text.size() % 4 != 0) return false;
    out.resize(text.size());
    int n = EVP_DecodeBlock(out.data(),
                            reinterpret_cast<const unsigned char*>(text.data()),
                            static_cast<int>(text.size()));
    if (n < 0) return false;
    size_t padding = 0;
    if (!text.empty() && text.back() == '=') ++padding;
    if (text.size() > 1 && text[text.size() - 2] == '=') ++padding;
    out.resize(static_cast<size_t>(n) - padding);
    return true;
}

inline std::string decryptSecret(const std::string& name, const std::string& payload,
                                 const std::array<unsigned char, 32>& key) {
    size_t p1 = payload.find(':');
    size_t p2 = p1 == std::string::npos ? p1 : payload.find(':', p1 + 1);
    if (p1 == std::string::npos || p2 == std::string::npos ||
        payload.substr(0, p1) != "v1") return {};
    std::vector<unsigned char> nonce, ciphertext;
    if (!decodeBase64(payload.substr(p1 + 1, p2 - p1 - 1), nonce) || nonce.size() != 12 ||
        !decodeBase64(payload.substr(p2 + 1), ciphertext) || ciphertext.size() < 16) return {};

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return {};
    int len = 0;
    std::vector<unsigned char> plaintext(ciphertext.size() - 16);
    bool ok = EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                                  static_cast<int>(nonce.size()), nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1 &&
              EVP_DecryptUpdate(ctx.get(), nullptr, &len,
                                reinterpret_cast<const unsigned char*>(name.data()),
                                static_cast<int>(name.size())) == 1;
    if (ok) {
        ok = EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, ciphertext.data(),
                               static_cast<int>(ciphertext.size() - 16)) == 1;
    }
    int plaintextLen = len;
    if (ok) {
        auto* tag = const_cast<unsigned char*>(ciphertext.data() + ciphertext.size() - 16);
        ok = EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
             EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + plaintextLen, &len) == 1;
    }
    if (!ok) return {};
    return std::string(reinterpret_cast<const char*>(plaintext.data()),
                       static_cast<size_t>(plaintextLen + len));
}

}  // namespace novawaf::detail

namespace novawaf {

// 显式环境变量仅用于开发/测试兼容；生产环境移除后从本机加密文件读取。
// 静态初始化保证 PBKDF2 与解密最多执行一次，返回指针在进程生命周期内稳定。
inline const char* redisPassword() {
    static const std::string password = []() -> std::string {
        if (const char* value = std::getenv("NOVA_REDIS_PASS")) return value;
        const char* configured = std::getenv("NOVA_SECRETS_FILE");
        const std::string path = configured && *configured
            ? configured : "/etc/novawaf/novawaf.secrets.enc";
        const char* machineConfigured = std::getenv("NOVA_MACHINE_ID_FILE");
        const std::string machinePath = machineConfigured && *machineConfigured
            ? machineConfigured : "/etc/machine-id";
        std::ifstream machineFile(machinePath);
        std::string machineId;
        std::getline(machineFile, machineId);
        while (!machineId.empty() && (machineId.back() == '\r' || machineId.back() == '\n' ||
                                      machineId.back() == ' ' || machineId.back() == '\t')) {
            machineId.pop_back();
        }
        std::ifstream input(path);
        if (machineId.empty() || !input) return {};

        std::array<unsigned char, 32> key{};
        const std::string salt = "novawaf/secrets/v1";
        if (PKCS5_PBKDF2_HMAC(machineId.data(), static_cast<int>(machineId.size()),
                              reinterpret_cast<const unsigned char*>(salt.data()),
                              static_cast<int>(salt.size()), 100000, EVP_sha256(),
                              static_cast<int>(key.size()), key.data()) != 1) {
            std::fprintf(stderr, "[secrets] PBKDF2 key derivation failed\n");
            return {};
        }
        std::string line;
        while (std::getline(input, line)) {
            const std::string prefix = "NOVA_REDIS_PASS=";
            if (line.starts_with(prefix)) {
                std::string value = detail::decryptSecret("NOVA_REDIS_PASS",
                                                          line.substr(prefix.size()), key);
                if (value.empty()) std::fprintf(stderr, "[secrets] Redis credential decrypt failed\n");
                return value;
            }
        }
        return {};
    }();
    return password.c_str();
}

}  // namespace novawaf
