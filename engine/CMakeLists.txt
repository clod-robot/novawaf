cmake_minimum_required(VERSION 3.16)
project(novawaf_engine CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# ---- 硬件加速构建选项 ----
# 设计：一份引擎二进制到处运行。GPU/NPU 后端在“运行时”按固定 SONAME 白名单 dlopen，
#       构建期不依赖 CUDA/ROCm/CANN SDK；下列 WITH_* 仅登记能力开关，不引入链接依赖。
option(NOVA_WITH_OPENCL "编入 OpenCL 运行时探测(dlsym，无需 SDK)" ON)
option(NOVA_WITH_CUDA   "编入 CUDA 运行时探测(dlsym，无需 SDK)" ON)
option(NOVA_WITH_HIP    "编入 HIP/海光 DCU 运行时探测(dlsym，无需 SDK)" ON)
option(NOVA_WITH_CANN   "编入昇腾 CANN 运行时探测(dlsym，无需 SDK)" ON)
option(NOVA_FORCE_SCALAR "强制只编译标量后端(关闭 SIMD，用于对照/兼容旧 CPU)" OFF)

# 平台无关头文件路径
include_directories(${CMAKE_SOURCE_DIR}/include)

# 性能优化选项
add_compile_options(-O2 -Wall -Wextra -Wno-unused-parameter -pthread)

# ---- Linux 检测引擎可执行文件 ----
if(UNIX AND NOT APPLE)
    add_executable(novawaf-engine src/main.cpp)
    # TLS 终结(OpenSSL) + HTTP/2(nghttp2) + HTTP/3(ngtcp2+ngtcp2_crypto_ossl+nghttp3)
    # + YARA(文件特征检测)。TLS/QUIC 请求经 H1Bridge 回环复用 h1 检测管线。
    target_link_libraries(novawaf-engine
        pthread ${CMAKE_DL_LIBS}
        yara nghttp2 ngtcp2 ngtcp2_crypto_ossl nghttp3 ssl crypto)
    # 崩溃自取证（backtrace_symbols_fd 符号解析）
    target_link_options(novawaf-engine PRIVATE -rdynamic)
    if(NOVA_FORCE_SCALAR)
        target_compile_definitions(novawaf-engine PRIVATE NOVA_FORCE_SCALAR=1)
    endif()
endif()

# ---- 单元测试（平台无关，Windows/Linux 均可） ----
enable_testing()
add_executable(test_core tests/test_core.cpp)
if(NOVA_FORCE_SCALAR)
    target_compile_definitions(test_core PRIVATE NOVA_FORCE_SCALAR=1)
endif()
add_test(NAME test_core COMMAND test_core)

# ---- char3gram + LightGBM 数据面打分器：一致性校验 + 延迟微基准 ----
# 依赖离线训练产物 models/char3gram_lgbm/{model.nwm,parity.tsv}，不参与线上构建。
add_executable(bench_char3gram tests/bench_char3gram.cpp)
