#!/usr/bin/env python3
"""Short-connection benchmark for NovaWAF LLM on/off comparison.

Each request uses a unique URL and XFF to avoid CC hot-url/single-IP limits.
Normal requests do not trigger AI; suspicious requests use unique SQLi payloads
so the AI cache cannot turn the measurement into a cache-hit test.
"""
import argparse
import asyncio
import json
import statistics
import time
import urllib.parse


def percentile(values, p):
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))]


async def one(host, port, idx, mode, sem):
    async with sem:
        nonce = "%d-%d" % (time.time_ns(), idx)
        if mode == "normal":
            path = "/api/health?nonce=%s&q=hello" % nonce
        else:
            payload = "%d' OR '%d'='%d" % (idx + 1, idx + 1, idx + 1)
            path = "/api/test?nonce=%s&q=%s" % (nonce, urllib.parse.quote(payload))
        ip = "114.114.114.%d" % (1 + idx % 250)
        request = (
            "GET %s HTTP/1.1\r\nHost: enterprise-platform\r\n"
            "User-Agent: NovaWAF-LLM-bench\r\nX-Forwarded-For: %s\r\n"
            "X-Real-IP: %s\r\nConnection: close\r\n\r\n"
        ) % (path, ip, ip)
        started = time.perf_counter()
        status = 0
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            writer.write(request.encode())
            await writer.drain()
            response = await asyncio.wait_for(reader.readuntil(b"\r\n"), 10)
            status = int(response.split()[1])
            writer.close()
            await writer.wait_closed()
        except Exception:
            status = 0
        return (time.perf_counter() - started) * 1000.0, status


async def run(args):
    sem = asyncio.Semaphore(args.concurrency)
    started = time.perf_counter()
    results = await asyncio.gather(*(one(args.host, args.port, i, args.mode, sem)
                                     for i in range(args.count)))
    elapsed = time.perf_counter() - started
    latencies = [r[0] for r in results]
    statuses = {}
    for _, status in results:
        statuses[str(status)] = statuses.get(str(status), 0) + 1
    return {
        "host": args.host, "port": args.port, "mode": args.mode,
        "concurrency": args.concurrency, "count": args.count,
        "elapsed_s": round(elapsed, 4), "rps": round(args.count / elapsed, 2),
        "mean_ms": round(statistics.mean(latencies), 3),
        "p50_ms": round(percentile(latencies, 0.50), 3),
        "p95_ms": round(percentile(latencies, 0.95), 3),
        "p99_ms": round(percentile(latencies, 0.99), 3),
        "statuses": statuses,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--mode", choices=["normal", "suspicious"], required=True)
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--count", type=int, default=100)
    args = ap.parse_args()
    print(json.dumps(asyncio.run(run(args)), ensure_ascii=False))


if __name__ == "__main__":
    main()
