"""Load test: concurrent requests against the API (direct, bypassing the nginx edge rate limit) with an
API key of the performance organization. Reports throughput, p50/p95/p99 and errors per endpoint.

  python load.py <base_url> <api_key> [concurrency] [seconds_per_endpoint]
"""
import asyncio
import statistics
import sys
import time

import httpx

ENDPOINTS = [
    "/api/v1/overview",
    "/api/v1/findings?status=active&limit=50",
    "/api/v1/findings?status=active&severity=critical,high&sort=risk&limit=50",
    "/api/v1/findings?q=finding%2042&limit=50",
    "/api/v1/findings/summary",
    "/api/v1/assets?limit=50",
    "/api/v1/vulnerabilities?limit=100",
    "/api/v1/remediation",
    "/api/v1/rating",
    "/api/v1/rating/history?days=30",
    "/api/v1/improvement-plan",
    "/api/v1/news?limit=50",
    "/api/v1/ransomware/overview",
]


async def run(base: str, key: str, conc: int, secs: float, path: str) -> dict:
    lat: list[float] = []
    errors = 0
    stop = time.monotonic() + secs

    async with httpx.AsyncClient(base_url=base, headers={"Authorization": f"Bearer {key}"}, timeout=60) as c:
        async def worker():
            nonlocal errors
            while time.monotonic() < stop:
                t = time.perf_counter()
                r = await c.get(path)
                lat.append((time.perf_counter() - t) * 1000)
                if r.status_code != 200:
                    errors += 1
        await asyncio.gather(*(worker() for _ in range(conc)))
    lat.sort()
    q = lambda p: lat[min(len(lat) - 1, int(len(lat) * p))]  # noqa: E731
    return {"path": path, "n": len(lat), "rps": round(len(lat) / secs, 1), "p50": round(q(0.5)), "p95": round(q(0.95)),
            "p99": round(q(0.99)), "max": round(lat[-1]), "errors": errors, "mean": round(statistics.mean(lat))}


async def main():
    base, key = sys.argv[1], sys.argv[2]
    conc = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    secs = float(sys.argv[4]) if len(sys.argv) > 4 else 15
    print(f"concurrency={conc} duration={secs}s per endpoint")
    print(f"{'endpoint':<75}{'req':>6}{'rps':>8}{'p50':>7}{'p95':>7}{'p99':>7}{'err':>5}")
    for path in ENDPOINTS:
        r = await run(base, key, conc, secs, path)
        print(f"{r['path']:<75}{r['n']:>6}{r['rps']:>8}{r['p50']:>7}{r['p95']:>7}{r['p99']:>7}{r['errors']:>5}")


if __name__ == "__main__":
    asyncio.run(main())
