#!/usr/bin/env bash
# 编译旁路镜像（SPAN）检测引擎（零第三方依赖：内核 uapi 头 + OpenSSL）
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
ROOT="$(cd .. && pwd)"
OUT="${1:-./novawaf-span}"
g++ -std=c++20 -O2 -Wall -Wextra -I "$ROOT/engine/include" \
    span_sensor.cpp -o "$OUT" -pthread -lssl -lcrypto
echo "[build] 完成: $OUT"
