#!/usr/bin/env bash
# 编译透明网桥用户态引擎（零第三方依赖：仅内核 uapi 头 + OpenSSL）
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
ROOT="$(cd .. && pwd)"
OUT="${1:-./novawaf-bridge-nfq}"
g++ -std=c++20 -O2 -Wall -Wextra -I "$ROOT/engine/include" \
    bridge_nfq.cpp -o "$OUT" -pthread -lssl -lcrypto
echo "[build] 完成: $OUT"
