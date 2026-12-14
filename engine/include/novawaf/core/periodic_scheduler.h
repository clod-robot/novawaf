// NovaWAF - 周期任务调度器（定时线程 + 工作线程池 + 同一任务防重入）
// 设计模式：
//   Scheduler（调度器）—— 定时线程只负责按最近到期时间唤醒派发，不执行具体任务；
//   Command（命令）    —— 每个任务是一个 std::function<void()>，注册方与调度方解耦；
//   Object Pool / Worker Pool —— 任务派发到有界 ThreadPool 执行，慢 IO/编译不阻塞定时线程与其他任务；
//   Guard（在途标记）  —— 每个任务自带 atomic inFlight，上一轮未结束时跳过本轮，避免堆积。
// 动机：原先后台刷新用 "每个关注点各自 std::thread + sleep_for 循环"，N 个关注点就是
//       N 条常驻线程（各自栈空间 + 各自定时漂移）。收敛为一个调度器后，新增刷新任务
//       只需注册一行，不再占用额外线程；慢任务最多占用工作池的一个 worker。
#pragma once

#include "novawaf/core/noncopyable.h"
#include "novawaf/core/thread_pool.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace novawaf {

class PeriodicScheduler : public NonCopyable {
public:
    using Job = std::function<void()>;
    using Clock = std::chrono::steady_clock;

    // workers > 0：任务派发到内部有界线程池执行（推荐）；
    // workers == 0：任务在定时线程内联执行（仅适用于极短的小任务/单测）。
    explicit PeriodicScheduler(size_t workers = 0) : workers_(workers) {}
    ~PeriodicScheduler() { stop(); }

    // 注册周期任务：firstDelay 后首次执行，之后每隔 interval 执行一次。
    // 任务抛出的异常由调度器兜底捕获，不会拖垮定时线程或工作线程。
    void every(std::string name, std::chrono::milliseconds interval, Job job,
               std::chrono::milliseconds firstDelay = std::chrono::milliseconds(0)) {
        if (interval.count() <= 0) interval = std::chrono::milliseconds(1);
        {
            std::lock_guard<std::mutex> lk(mtx_);
            Entry e;
            e.name = std::move(name);
            e.interval = interval;
            e.next = Clock::now() + firstDelay;
            e.job = std::move(job);
            entries_.push_back(std::move(e));
        }
        cv_.notify_all();
    }

    // 注册并确保调度器已启动（供全局单例使用）
    void schedule(std::string name, std::chrono::milliseconds interval, Job job,
                  std::chrono::milliseconds firstDelay = std::chrono::milliseconds(0)) {
        every(std::move(name), interval, std::move(job), firstDelay);
        start();
    }

    void start() {
        bool expected = false;
        if (!started_.compare_exchange_strong(expected, true)) return;
        stop_.store(false, std::memory_order_release);
        if (workers_ > 0) {
            pool_ = std::make_shared<ThreadPool>(workers_, 256);
            pool_->start();
        }
        worker_ = std::thread([this] { loop(); });
    }

    void stop() {
        if (!started_.exchange(false)) return;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            stop_.store(true, std::memory_order_release);
        }
        cv_.notify_all();
        if (worker_.joinable()) worker_.join();
        if (pool_) {
            pool_->stop();     // 排空已派发任务后退出
            pool_.reset();
        }
    }

    size_t jobCount() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return entries_.size();
    }

    // 进程级共享调度器：2 个 worker，容忍单个慢刷新任务不拖累其他周期任务
    static PeriodicScheduler& global() {
        static PeriodicScheduler inst(2);
        return inst;
    }

private:
    struct Entry {
        std::string name;
        std::chrono::milliseconds interval{1000};
        Clock::time_point next{};
        Job job;
        std::shared_ptr<std::atomic<bool>> inFlight{std::make_shared<std::atomic<bool>>(false)};
    };

    void loop() {
        std::unique_lock<std::mutex> lk(mtx_);
        while (!stop_.load(std::memory_order_acquire)) {
            if (entries_.empty()) {
                cv_.wait(lk, [this] {
                    return stop_.load(std::memory_order_acquire) || !entries_.empty();
                });
                continue;
            }
            auto it = std::min_element(
                entries_.begin(), entries_.end(),
                [](const Entry& a, const Entry& b) { return a.next < b.next; });
            const auto due = it->next;
            if (Clock::now() < due) {
                // 无谓词等待：新任务注册的 notify 或 spurious wake 都会回到循环重算最近到期时间
                cv_.wait_until(lk, due);
                continue;
            }
            // 先排下一次：任务耗时不会导致周期漂移累积
            it->next = Clock::now() + it->interval;
            if (it->inFlight->exchange(true, std::memory_order_acq_rel)) {
                // 上一轮还没执行完（慢 IO/编译）：跳过本轮，绝不并行重入同一任务
                continue;
            }
            std::string name = it->name;
            Job job = it->job;                              // 拷贝任务，解锁后执行
            auto inFlight = it->inFlight;
            auto pool = pool_;
            lk.unlock();
            auto invoke = [name, job = std::move(job), inFlight]() {
                try {
                    if (job) job();
                } catch (const std::exception& ex) {
                    std::fprintf(stderr, "[sched] job '%s' exception: %s\n", name.c_str(), ex.what());
                } catch (...) {
                    std::fprintf(stderr, "[sched] job '%s' unknown exception\n", name.c_str());
                }
                inFlight->store(false, std::memory_order_release);
            };
            if (pool) {
                if (!pool->submit(std::move(invoke)))      // 工作池队列满：放弃本轮，等下一周期
                    inFlight->store(false, std::memory_order_release);
            } else {
                invoke();
            }
            lk.lock();
        }
    }

    std::vector<Entry> entries_;
    mutable std::mutex mtx_;
    std::condition_variable cv_;
    std::thread worker_;
    std::shared_ptr<ThreadPool> pool_;
    size_t workers_ = 0;
    std::atomic<bool> started_{false};
    std::atomic<bool> stop_{false};
};

}  // namespace novawaf
