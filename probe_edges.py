#!/usr/bin/env python3
"""本机宽带零依赖探活脚本：挑出真正落到亚太 (HKG/TPE/NRT/ICN/SIN) 且零丢包的 :443 CF 入口并写入 edge_hosts.txt。"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
import socket
import ssl
import time

from vpngate import DEFAULT_EDGE_HOSTS

APAC_PRIORITY = {"HKG": 0, "MFM": 0, "TPE": 0, "KHH": 0, "NRT": 1, "KIX": 1, "ICN": 1, "PUS": 1, "SIN": 2, "KUL": 2}
US_WEST = {"SJC", "LAX", "SEA", "SFO", "PAO", "PDX", "SAN"}
# 额外抽样官方 172.64.229.x（国内电信常见低延迟 NRT 段）与现有静态入口一起实测
EXTRA_SAMPLES = (
    "172.64.229.25:443",
    "172.64.229.37:443",
    "172.64.229.66:443",
    "172.64.229.68:443",
    "172.64.229.71:443",
    "172.64.229.135:443",
    "172.64.229.173:443",
)


def probe_once(host: str, port: int, timeout: float, ctx: ssl.SSLContext) -> tuple[str, float, float]:
    ip = socket.gethostbyname(host)
    t0 = time.perf_counter()
    sock = socket.create_connection((ip, port), timeout=timeout)
    t1 = time.perf_counter()
    try:
        sock.settimeout(timeout)
        with ctx.wrap_socket(sock, server_hostname="cloudflare.com") as ss:
            t2 = time.perf_counter()
            ss.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n")
            data = ss.recv(2048).decode("utf-8", "ignore")
    finally:
        sock.close()
    colo = next((line[5:].strip() for line in data.splitlines() if line.startswith("colo=")), "")
    if not colo:
        raise RuntimeError("not cloudflare")
    return colo, (t1 - t0) * 1000.0, (t2 - t1) * 1000.0


def probe_endpoint(endpoint: str, rounds: int, timeout: float) -> dict | None:
    host, _, port_s = endpoint.rpartition(":")
    port = int(port_s) if port_s.isdigit() else 443
    host = host.strip("[]")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    totals: list[float] = []
    colos: list[str] = []
    for _ in range(rounds):
        try:
            colo, tcp_ms, tls_ms = probe_once(host, port, timeout, ctx)
            totals.append(tcp_ms + tls_ms)
            colos.append(colo)
        except Exception:
            return None
    avg_ms = sum(totals) / len(totals)
    colo = max(set(colos), key=colos.count)
    tier = 0 if colo in APAC_PRIORITY else (1 if colo in US_WEST else 2)
    return {"endpoint": f"{host}:{port}", "colo": colo, "tier": tier, "avg_ms": avg_ms, "sub_tier": APAC_PRIORITY.get(colo, 9)}


def main() -> int:
    parser = argparse.ArgumentParser(description="从本机宽带实测并生成 gate/edge_hosts.txt（建议临时关闭代理后运行）。")
    parser.add_argument("--top", type=int, default=8, help="保留前 N 个最优 :443 入口（默认 8）")
    parser.add_argument("--rounds", type=int, default=2, help="每入口连续探活轮数（全部成功才保留，默认 2）")
    parser.add_argument("--timeout", type=float, default=2.5, help="单轮超时秒数（默认 2.5）")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent / "edge_hosts.txt")
    parser.add_argument("--dry-run", action="store_true", help="仅打印结果，不写入文件")
    parser.add_argument("extra", nargs="*", help="可选追加的候选 host:port")
    args = parser.parse_args()

    candidates = list(dict.fromkeys([*DEFAULT_EDGE_HOSTS, *EXTRA_SAMPLES, *args.extra]))
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = [r for r in pool.map(lambda ep: probe_endpoint(ep, args.rounds, args.timeout), candidates) if r]

    # 优先亚太 Tier 0（排除欧非绕路），再按 TCP+TLS 总延迟升序排列
    apac = [r for r in results if r["tier"] == 0]
    pool_out = apac if apac else [r for r in results if r["tier"] <= 1] or results
    pool_out.sort(key=lambda r: (r["avg_ms"], r["sub_tier"]))
    picked = pool_out[: max(1, args.top)] if pool_out else []

    print(f"探测完成: 候选 {len(candidates)} -> 零丢包可用 {len(results)} -> 精选 {len(picked)}")
    for r in picked:
        print(f"  {r['colo']:4s}  {r['avg_ms']:6.1f}ms  {r['endpoint']}")

    if not picked:
        raise SystemExit("未探测到可用 CF 入口，请检查本机网络或关闭代理后重试。")
    if args.dry_run:
        return 0

    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [
        f"# 由 probe_edges.py 于 {ts} 本机实测生成（保留顺序，gate Actions 仅探活不重排）",
        *[f"{r['endpoint']}  # {r['colo']} {r['avg_ms']:.0f}ms" for r in picked],
    ]
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"已写入: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
