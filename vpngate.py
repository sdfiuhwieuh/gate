#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测流水线（模板仓库）。

流程:
  1. 多源合并抓取 VPN Gate 原始节点（官方 API + 官方网页 + GitHub 镜像 + 上轮在线住宅续期）
  2. 只保留带 TCP/SSTP 入口的节点
  3. 去重 → 按 Ping 预排序 →（可选）截断
  4. 并发调用检测 Worker 实测可用性与出口属性
  5. 合并静态优选入口与优选 API 端点
  6. 生成 public/data.json + public/index.html + public/nodes.txt（订阅仅含纯住宅）

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import html
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

# Cloudflare Workers 免费版每日请求额度（仅用于日志占比提示）
CF_FREE_DAILY_REQUESTS = 100_000

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_WEB = "https://www.vpngate.net/en/"
DEFAULT_VPNGATE_MIRROR = ",".join(
    (
        "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json",
        "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
        "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    )
)
# 默认仅使用本地实测的静态双栈入口池；需要外接第三方 API 时通过 OPTIMAL_API 传入
DEFAULT_OPTIMAL_API = ""
# 若显式配置 OPTIMAL_API，最多采纳前 4 个非重复端点作补充，让本地实测池始终占入口多数
MAX_OPTIMAL_ENDPOINTS = 4
DEFAULT_IP_API_URL = (
    "http://ip-api.com/batch?fields=status,query,countryCode,isp,org,as,asname,mobile,proxy,hosting"
)
DEFAULT_LOCAL_CHECK_SCRIPT = os.path.join(REPO_DIR, "sstp_check.mjs")
DEFAULT_EDGE_HOSTS_FILE = os.path.join(REPO_DIR, "edge_hosts.txt")

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 默认放开全部国家（可通过 INCLUDE_COUNTRIES 环境变量按需收紧）
DEFAULT_INCLUDE_COUNTRIES = ""

# 静态优选入口池（仅 443 端口；剔除握手失败与实测绕欧 FRA/AMS 的入口，保留亚太 NRT/SIN 与美西 SJC/LAX）
DEFAULT_EDGE_HOSTS = [
    "cdn.ctn32.us.kg:443",
    "cf.nyanya.moe:443",
    "saas.sin.fan:443",
    "cdn.204910.best:443",
    "cf.877774.xyz:443",
    "img.856518.xyz:443",
    "auto.dolby.dpdns.org:443",
    "172.64.145.198:443",
    "www.dbs.com.sg:443",
    "cdn.7zz.cn:443",
    "cf.vvhan.com:443",
    "www.shopify.com:443",
    "p.etime.vip:443",
    "store.ubi.com:443",
    "cf.468123.xyz:443",
    "www.wto.org:443",
    "cf2.996616.xyz:443",
    "172.64.155.7:443",
    "cdns.doon.eu.org:443",
    "www.visa.com.sg:443",
    "cf.090227.xyz:443",
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

# 明确属于永久性失败或限流的特征：命中则不再重试，避免白耗 Worker 额度
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 429",
    "too many requests",
    "quota",
    "refused",
    "econnrefused",
    "nxdomain",
    "enotfound",
    "no such host",
    "invalid",
    "unauthorized",
    "auth failed",
)

_FORBIDDEN_PUBLIC_PATTERNS = (
    re.compile(r"vless://", re.I),
    re.compile(r"\b(?:ADMIN|KEY|TOKEN|UUID)\s*[:=]", re.I),
    re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", re.I),
)

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

ACADEMIC_KEYWORDS = (
    "UNIVERSITY", "ACADEMIC", "TSUKUBA", "COLLEGE", "RESEARCH",
    "INSTITUTE OF", "POLYTECHNIC", "CAMPUS", "SINET", "SCHOOL",
)

# 实测漏网的企业专线 / VPS / 托管 ASN 关键字（单独校验，不破坏 DATA_CENTER_ORG_KEYWORDS 既有优先级约定）
HOSTING_ORG_KEYWORDS = (
    "NTT PC", "ARTERIA", "VECTANT", "SAKURA INTERNET", "CONOHA", "GMO INTERNET",
    "XSERVER", "KAGOYA", "DATACENTER", "DATA CENTER", "HOSTING", "VPS",
    "COLOCATION", "M247",
)

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} 需要是布尔值（1/0/true/false），当前值：{raw!r}")


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    try:
        _ = parts.port
    except ValueError:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}") from None
    if not parts.netloc or not parts.hostname or parts.path.startswith("//"):
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    params = [item for item in parts.query.split("&") if item]
    sstp_param = "sstp=vpn:vpn@"
    other_params: list[str] = []
    for item in params:
        if item.startswith("sstp="):
            target = item[len("sstp="):]
            sstp_param = item if "@" in target else f"sstp={target or 'vpn:vpn'}@"
        else:
            other_params.append(item)
    other_params.append(sstp_param)
    query = "&".join(other_params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return None
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                return None
        if colons <= 1 and (
            ".." in host or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host)
        ):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").strip().lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_host_port(endpoint: str, default_port: int = 443) -> tuple[str, int]:
    text = endpoint.strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
        if match:
            return match.group(1), int(match.group(2) or default_port)
    if text.count(":") == 1:
        host, raw_port = text.rsplit(":", 1)
        if raw_port.isdigit():
            return host, int(raw_port)
    return text, default_port


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


def derive_prev_data_url(nodes_url: str) -> str:
    """从 nodes_url 推导上一轮线上 data.json 地址；占位或非 HTTP 地址返回空串。"""
    if "PREV_DATA_URL" in os.environ:
        return os.environ["PREV_DATA_URL"].strip()
    if nodes_url.startswith(("http://", "https://")) and "<" not in nodes_url and ">" not in nodes_url:
        return nodes_url.rsplit("/", 1)[0] + "/data.json"
    return ""


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_web: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    prev_data_url: str
    min_success_ratio: float
    max_residential_per_country: int
    include_countries: tuple[str, ...] = ()
    check_mode: str = "worker"
    ip_api_url: str = ""
    min_clean_score: int = 80
    min_streak: int = 2
    retry_443: bool = True
    min_prev_keep_ratio: float = 0.25
    local_check_script: str = DEFAULT_LOCAL_CHECK_SCRIPT
    max_latency_ms: int = 0
    probe_edges: bool = True
    edge_probe_timeout: float = 3.5
    check_retries: int = 1
    edge_per_node: int = 2
    preserve_edge_order: bool = False

    @classmethod
    def load(cls) -> "Config":
        check_mode = os.environ.get("CHECK_MODE", "worker").strip().lower() or "worker"
        if check_mode not in ("worker", "local", "auto"):
            raise ConfigError(f"CHECK_MODE 仅支持 worker / local / auto，当前值：{check_mode!r}")

        raw_worker = os.environ.get("CHECK_WORKER", "").strip() or os.environ.get("DOMAIN", "").strip()
        if check_mode == "worker" or raw_worker:
            worker_base = normalize_worker_base(raw_worker)
        else:
            worker_base = ""

        preserve_edge_order = False
        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            file_hosts = load_edge_hosts_file(DEFAULT_EDGE_HOSTS_FILE)
            if file_hosts:
                edge_hosts = file_hosts
                preserve_edge_order = True
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        raw_countries = os.environ.get("INCLUDE_COUNTRIES", DEFAULT_INCLUDE_COUNTRIES).strip()
        if raw_countries.upper() in ("ALL", "*"):
            raw_countries = ""
        include_countries = tuple(
            dict.fromkeys(c.strip().upper() for c in raw_countries.split(",") if c.strip())
        )

        nodes_url = derive_nodes_url()
        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API).strip(),
            vpngate_web=os.environ.get("VPNGATE_WEB", DEFAULT_VPNGATE_WEB).strip(),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR).strip(),
            worker_base=worker_base,
            concurrency=_env_int("CHECK_CONCURRENCY", 32, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 0),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=nodes_url,
            prev_data_url=derive_prev_data_url(nodes_url),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 5),
            include_countries=include_countries,
            check_mode=check_mode,
            ip_api_url=os.environ.get("IP_API_URL", DEFAULT_IP_API_URL).strip(),
            min_clean_score=_env_int("MIN_CLEAN_SCORE", 80),
            min_streak=_env_int("MIN_STREAK", 2),
            retry_443=_env_bool("RETRY_443", True),
            min_prev_keep_ratio=_env_float("MIN_PREV_KEEP_RATIO", 0.25, minimum=0.0),
            local_check_script=os.environ.get("LOCAL_CHECK_SCRIPT", DEFAULT_LOCAL_CHECK_SCRIPT).strip()
            or DEFAULT_LOCAL_CHECK_SCRIPT,
            max_latency_ms=_env_int("MAX_LATENCY_MS", 3500),
            probe_edges=_env_bool("PROBE_EDGES", True),
            edge_probe_timeout=_env_float("EDGE_PROBE_TIMEOUT", 3.5, minimum=0.5),
            check_retries=_env_int("CHECK_RETRIES", 1),
            edge_per_node=_env_int("EDGE_PER_NODE", 1, minimum=1),
            preserve_edge_order=preserve_edge_order,
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        connect=retries,
        read=retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析
# ---------------------------------------------------------------------------
_TR_RE = re.compile(r"<tr\b[^>]*>(.*?)</tr>", re.S | re.I)
_TD_RE = re.compile(r"<td\b[^>]*>(.*?)</td>", re.S | re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_FLAG_RE = re.compile(r"flags/([A-Za-z]{2})\.png", re.I)
_SSTP_HOST_RE = re.compile(
    r"SSTP\s+Hostname\s*:\s*(?:<[^>]+>|\s)*([A-Za-z0-9.-]+)(?::(\d+))?",
    re.I,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PING_RE = re.compile(r"Ping:\s*<b>\s*(\d+)\s*ms\s*</b>", re.I)
_SESSIONS_RE = re.compile(r"([\d,]+)\s+sessions", re.I)
_SPEED_MBPS_RE = re.compile(r"([\d.,]+)\s*Mbps", re.I)


def parse_web_html(text: str) -> list[Node]:
    """从 VPN Gate 网页版 HTML 表格提取带 SSTP Hostname 的节点。"""
    nodes: list[Node] = []
    for tr_match in _TR_RE.finditer(text):
        row_html = tr_match.group(1)
        sstp_match = _SSTP_HOST_RE.search(row_html)
        if not sstp_match:
            continue
        host = sstp_match.group(1).strip().lower()
        if not host:
            continue
        if "." not in host:
            host = f"{host}.opengw.net"
        port = int(sstp_match.group(2)) if sstp_match.group(2) else 443
        if not 1 <= port <= 65535:
            continue

        cells = _TD_RE.findall(row_html)
        flag_match = _FLAG_RE.search(row_html)
        country_code = flag_match.group(1).upper() if flag_match else ""
        country = ""
        if cells:
            country = html.unescape(_TAG_RE.sub(" ", cells[0])).strip()

        ip_target = cells[1] if len(cells) > 1 else row_html
        ip_match = _IPV4_RE.search(ip_target)
        ip = ip_match.group(0) if ip_match else ""

        ping_match = _PING_RE.search(row_html)
        ping = int(ping_match.group(1)) if ping_match else None

        sess_match = _SESSIONS_RE.search(row_html)
        sessions = int(sess_match.group(1).replace(",", "")) if sess_match else None

        speed_match = _SPEED_MBPS_RE.search(row_html)
        speed_mbps: float | None = None
        if speed_match:
            try:
                speed_mbps = round(float(speed_match.group(1).replace(",", "")), 1)
            except ValueError:
                speed_mbps = None

        score: int | None = None
        if cells:
            raw_score = html.unescape(_TAG_RE.sub("", cells[-1])).replace(",", "").strip()
            try:
                score = int(raw_score)
            except ValueError:
                score = None

        operator = ""
        if len(cells) >= 9:
            operator = html.unescape(_TAG_RE.sub(" ", cells[-2])).strip()

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=ip,
                country=country,
                country_code=country_code,
                ping=ping,
                score=score,
                operator=operator,
                sessions=sessions,
                speed_mbps=speed_mbps,
            )
        )
    return nodes


def fetch_previous_residential(
    cfg: Config, session: requests.Session
) -> tuple[list[Node], dict[tuple[str, int], int]]:
    """拉取上一轮已发布的 data.json 中存活的住宅节点及连续存活轮数，用于滚动扩容。"""
    url = cfg.prev_data_url
    if not url:
        return [], {}
    try:
        resp = session.get(url, timeout=min(cfg.http_timeout, 15))
        if resp.status_code != 200:
            log("VPN GATE", f"跳过历史续期 ({url}): HTTP {resp.status_code}")
            return [], {}
        payload = resp.json()
        countries = payload.get("countries") or {}
        if not isinstance(countries, dict):
            return [], {}
        prev_nodes: list[Node] = []
        streaks: dict[tuple[str, int], int] = {}
        for group in countries.values():
            if not isinstance(group, dict):
                continue
            for item in group.get("nodes") or []:
                if not isinstance(item, dict) or item.get("residential") != "residential":
                    continue
                host = str(item.get("host") or "").strip().lower()
                try:
                    port = int(item.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if not host or not 1 <= port <= 65535:
                    continue
                ping_val = item.get("ping")
                score_val = item.get("score")
                prev_streak = item.get("streak")
                streak_val = prev_streak if isinstance(prev_streak, int) and prev_streak >= 1 else 1
                key = (host, port)
                streaks[key] = max(streaks.get(key, 0), streak_val)
                prev_nodes.append(
                    Node(
                        host=host,
                        port=port,
                        ip=str(item.get("ip") or "").strip(),
                        country=str(item.get("country") or group.get("name") or "").strip(),
                        country_code=str(item.get("country_code") or group.get("code") or "").strip().upper(),
                        ping=ping_val if isinstance(ping_val, int) else None,
                        score=score_val if isinstance(score_val, int) else None,
                    )
                )
        if prev_nodes:
            log("VPN GATE", f"历史线上住宅节点 {len(prev_nodes)} 个将纳入本轮复测")
        return prev_nodes, streaks
    except Exception as exc:  # noqa: BLE001 - 历史文件缺失或格式不符不影响主流程
        log("VPN GATE", f"跳过历史续期 ({url}): {exc}")
        return [], {}


def fetch_vpngate(
    cfg: Config, session: requests.Session | None = None
) -> tuple[list[Node], int, str, dict[tuple[str, int], int]]:
    """并发合并抓取官方 API、官方网页、镜像源，并附带上一轮线上住宅节点做复测。"""

    def run_with_session(fn: Any) -> tuple[str | None, list[Node], int, dict[tuple[str, int], int], list[str]]:
        if session is not None and not isinstance(session, requests.Session):
            return fn(session)
        with make_session(pool_size=2) as local_session:
            return fn(local_session)

    def fetch_api(
        active: requests.Session,
    ) -> tuple[str | None, list[Node], int, dict[tuple[str, int], int], list[str]]:
        logs = [f"获取官方 API: {cfg.vpngate_api}"]
        try:
            resp = active.get(cfg.vpngate_api, timeout=cfg.http_timeout)
            resp.raise_for_status()
            rows = parse_csv(resp.text)
            if rows:
                parsed = to_sstp_nodes(rows)
                logs.append(f"官方 API 获取原始 {len(rows)} 个，SSTP {len(parsed)} 个")
                return "vpngate.net/api/iphone", parsed, len(rows), {}, logs
            logs.append("官方 API 返回 0 行数据")
        except Exception as exc:  # noqa: BLE001 - 单源失败不影响其他源
            logs.append(f"官方 API 获取失败: {exc}")
        return None, [], 0, {}, logs

    def fetch_web(
        active: requests.Session,
    ) -> tuple[str | None, list[Node], int, dict[tuple[str, int], int], list[str]]:
        logs = [f"获取官方网页: {cfg.vpngate_web}"]
        try:
            resp = active.get(cfg.vpngate_web, timeout=cfg.http_timeout)
            resp.raise_for_status()
            web_nodes = parse_web_html(resp.text)
            if web_nodes:
                logs.append(f"官方网页提取 SSTP {len(web_nodes)} 个")
                return "vpngate.net/en", web_nodes, len(web_nodes), {}, logs
            logs.append("官方网页未解析出 SSTP 节点")
        except Exception as exc:  # noqa: BLE001
            logs.append(f"官方网页获取失败: {exc}")
        return None, [], 0, {}, logs

    mirror_urls = [u.strip() for u in cfg.vpngate_mirror.split(",") if u.strip()]

    def make_mirror_task(url: str, label: str, src_name: str):
        def task(
            active: requests.Session,
        ) -> tuple[str | None, list[Node], int, dict[tuple[str, int], int], list[str]]:
            logs = [f"获取{label}: {url}"]
            try:
                resp = active.get(url, timeout=cfg.http_timeout)
                resp.raise_for_status()
                text = resp.text
                rows = parse_mirror_json(resp.json()) if text.lstrip().startswith(("[", "{")) else parse_csv(text)
                if rows:
                    parsed = to_sstp_nodes(rows)
                    logs.append(f"{label}获取原始 {len(rows)} 个，SSTP {len(parsed)} 个")
                    return src_name, parsed, len(rows), {}, logs
                logs.append(f"{label}返回 0 行数据")
            except Exception as exc:  # noqa: BLE001
                logs.append(f"{label}获取失败: {exc}")
            return None, [], 0, {}, logs

        return task

    def fetch_prev(
        active: requests.Session,
    ) -> tuple[str | None, list[Node], int, dict[tuple[str, int], int], list[str]]:
        prev_nodes, prev_streaks = fetch_previous_residential(cfg, active)
        src = "prev-residential" if prev_nodes else None
        return src, prev_nodes, 0, prev_streaks, []

    tasks = []
    if cfg.vpngate_api:
        tasks.append(fetch_api)
    if cfg.vpngate_web:
        tasks.append(fetch_web)
    for index, mirror_url in enumerate(mirror_urls, start=1):
        label = "镜像源" if len(mirror_urls) == 1 else f"镜像源 {index}"
        src_name = "github-mirror" if len(mirror_urls) == 1 else f"github-mirror-{index}"
        tasks.append(make_mirror_task(mirror_url, label, src_name))
    if cfg.prev_data_url:
        tasks.append(fetch_prev)

    all_nodes: list[Node] = []
    raw_count = 0
    sources: list[str] = []
    prev_streaks: dict[tuple[str, int], int] = {}
    has_prev = False

    if tasks:
        log("VPN GATE", f"并发抓取 {len(tasks)} 个数据源…")
        if session is not None and not isinstance(session, requests.Session):
            outcomes = [run_with_session(task) for task in tasks]
        else:
            with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
                futures = [pool.submit(run_with_session, task) for task in tasks]
                outcomes = [future.result() for future in futures]

        for src_name, nodes_part, raw_delta, streaks_part, logs in outcomes:
            for line in logs:
                log("VPN GATE", line)
            if src_name:
                sources.append(src_name)
            if src_name == "prev-residential":
                has_prev = True
                prev_streaks = streaks_part
            raw_count += raw_delta
            all_nodes.extend(nodes_part)

    if raw_count == 0 and not has_prev:
        die("VPN GATE", "官方 API、网页与回退镜像均不可用，数据源完全失败")
    if not all_nodes:
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")
    return all_nodes, raw_count, " + ".join(sources), prev_streaks


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_speed = pick("speed")
    idx_sessions = pick("numvpnsessions", "sessions")
    idx_operator = pick("operator")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            try:
                return int(raw)
            except ValueError:
                return None

        def to_speed_mbps(index: int | None) -> float | None:
            val = to_int(index)
            if val is None or val <= 0:
                return None
            return round(val / 1_000_000.0, 1)

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
                "sessions": to_int(idx_sessions),
                "speed_mbps": to_speed_mbps(idx_speed),
                "operator": cell(idx_operator),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        raw_speed = as_int("speed")
        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
                "sessions": as_int("numvpnsessions") if as_int("numvpnsessions") is not None else as_int("sessions"),
                "speed_mbps": round(raw_speed / 1_000_000.0, 1) if (raw_speed is not None and raw_speed > 0) else None,
                "operator": str(server.get("operator") or "").strip(),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None
    operator: str = ""
    sessions: int | None = None
    speed_mbps: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
            "sessions": self.sessions,
            "speed_mbps": self.speed_mbps,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
                operator=str(row.get("operator") or "").strip(),
                sessions=row.get("sessions"),
                speed_mbps=row.get("speed_mbps"),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    by_key: dict[tuple[str, int], Node] = {}
    unique: list[Node] = []
    for node in nodes:
        key = (node.host, node.port)
        existing = by_key.get(key)
        if existing is not None:
            if not existing.operator and node.operator:
                existing.operator = node.operator
            if not existing.ip and node.ip:
                existing.ip = node.ip
            if node.speed_mbps is not None and (existing.speed_mbps is None or node.speed_mbps > existing.speed_mbps):
                existing.speed_mbps = node.speed_mbps
            if node.sessions is not None and (existing.sessions is None or node.sessions < existing.sessions):
                existing.sessions = node.sessions
            continue
        by_key[key] = node
        unique.append(node)
    return unique


def _is_academic(org: str | None = None, operator: str | None = None) -> bool:
    """判断出口组织或源站 Operator 是否属于高校/科研/学术网络。"""
    upper_org = (org or "").upper()
    upper_op = (operator or "").upper()
    return any(kw in upper_org or kw in upper_op for kw in ACADEMIC_KEYWORDS)


def prioritize(
    nodes: list[Node],
    prev_streaks: dict[tuple[str, int], int] | None = None,
) -> list[Node]:
    """优先排布历史稳节点（streak >= 2）及上轮存活住宅，再按 Ping 升序、Score 降序排序。"""
    streaks = prev_streaks or {}
    return sorted(
        nodes,
        key=lambda n: (
            streaks.get((n.host, n.port), 0) < 2,
            streaks.get((n.host, n.port), 0) == 0,
            n.ping is None,
            n.ping or 0,
            -streaks.get((n.host, n.port), 0),
            -(n.score or 0),
            n.host,
        ),
    )


def _is_hosting_org(org: str | None = None) -> bool:
    """判断出口 ASN/ISP 名称是否命中实测漏网的企业/VPS/托管关键字。"""
    upper_org = (org or "").upper()
    return any(kw in upper_org for kw in HOSTING_ORG_KEYWORDS)


# ---------------------------------------------------------------------------
# 分类（排除学术/高校网与企业/VPS 托管网，其余以出口属性及关键字为准）
# ---------------------------------------------------------------------------
def classify_network(
    org: str | None,
    is_datacenter: bool | None,
    operator: str | None = None,
) -> str:
    if _is_academic(org, operator) or _is_hosting_org(org):
        return "datacenter"
    upper_org = (org or "").upper()
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    if upper_org:
        if any(keyword in upper_org for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(keyword in upper_org for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测
# ---------------------------------------------------------------------------
def _make_result_stub(node: Node, *, error: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": error,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
            "clean_score": None,
            "attempts": 0,
        }
    )
    return result


def _build_result_from_payload(node: Node, payload: dict[str, Any]) -> dict[str, Any]:
    result = _make_result_stub(node)
    success = bool(payload.get("success"))
    result["success"] = success
    result["status"] = "success" if success else "failed"
    result["latency_ms"] = payload.get("responseTime")
    result["colo"] = payload.get("colo")
    result["error"] = None if success else (
        payload.get("error") or payload.get("message") or "check failed"
    )

    exit_info = payload.get("exit") or {}
    if success and exit_info:
        asn = exit_info.get("asn") or {}
        org = str(asn.get("org") or asn.get("name") or "")
        result["exit"] = {
            "ip": exit_info.get("ip"),
            "country": exit_info.get("country"),
            "country_code": exit_info.get("country_code"),
            "city": exit_info.get("city"),
            "continent": exit_info.get("continent"),
            "asn": asn.get("asn"),
            "org": org,
            "is_datacenter": exit_info.get("is_datacenter"),
        }
        result["residential"] = classify_network(
            org, exit_info.get("is_datacenter"), node.operator
        )
    elif success:
        result["residential"] = "unknown"
    return result


def _is_retryable_failure(result: dict[str, Any]) -> bool:
    if result.get("success") or result.get("rate_limited"):
        return False
    err = str(result.get("error") or "").lower()
    if not err:
        return True
    return not any(marker in err for marker in NON_RETRYABLE_ERROR_MARKERS)


def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result = _make_result_stub(node)
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            if response.status_code == 429:
                result["rate_limited"] = True
            return result
        return _build_result_from_payload(node, response.json())
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["worker_error"] = True
        return result


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    retries: int = 0,
    retry_delay: float = 1.5,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if stop_event is not None and stop_event.is_set():
        stub = _make_result_stub(node, error="Worker 限流保护，已跳过剩余检测")
        stub["worker_error"] = True
        stub["rate_limited"] = True
        return stub

    attempts = 1
    result = _check_once(node, session, worker_base, timeout)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result

    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            time.sleep(retry_delay)
        attempts += 1
        result = _check_once(node, session, worker_base, timeout)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break

    result["attempts"] = attempts
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session | None,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发调用检测 Worker；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    thread_local = threading.local()
    stop_event = threading.Event()

    def run_node(target: Node) -> dict[str, Any]:
        active = session
        if active is None:
            active = getattr(thread_local, "session", None)
            if active is None:
                active = make_session(pool_size=1, retries=0)
                thread_local.session = active
        if cfg.check_retries > 0:
            return check_one(
                target,
                active,
                cfg.worker_base,
                cfg.check_timeout,
                retries=cfg.check_retries,
                stop_event=stop_event,
            )
        return check_one(target, active, cfg.worker_base, cfg.check_timeout)

    pool = ThreadPoolExecutor(max_workers=cfg.concurrency)
    pending: set[Any] = set()
    futures: dict[Any, Node] = {}
    try:
        futures = {pool.submit(run_node, node): node for node in nodes}
        pending = set(futures)
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                results.append(future.result())
        except TimeoutError:
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    timed_out = 0
    for future in pending:
        node = futures[future]
        if future.done() and not future.cancelled():
            try:
                results.append(future.result())
                continue
            except Exception:  # noqa: BLE001
                pass
        future.cancel()
        results.append(_make_result_stub(node, error="整体检测超时，未完成"))
        timed_out += 1
    if stop_event.is_set():
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已自动熔断剩余检测以保护免费额度")
    return results, timed_out


def check_via_local(nodes: list[Node], cfg: Config) -> tuple[list[dict[str, Any]], int]:
    """调用本地零依赖 Node.js 脚本 sstp_check.mjs 直拨 SSTP+PPP 完成检测。"""
    if not nodes:
        return [], 0
    node_bin = shutil.which("node") or (r"C:\Program Files\nodejs\node.exe" if os.name == "nt" else "node")
    if not os.path.exists(cfg.local_check_script):
        err = f"未找到本地检测脚本: {cfg.local_check_script}"
        log("LOCAL CHECK", err)
        return [_make_result_stub(n, error=err) for n in nodes], 0

    payload = {
        "nodes": [
            {"host": n.host, "port": n.port, "username": "vpn", "password": "vpn"}
            for n in nodes
        ],
        "concurrency": cfg.concurrency,
        "timeoutMs": int(cfg.check_timeout * 1000),
    }
    try:
        proc = subprocess.run(
            [node_bin, cfg.local_check_script],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=max(10.0, cfg.deadline_s),
        )
    except FileNotFoundError:
        err = "未找到 node 运行时（CHECK_MODE=local/auto 回退需要 Node.js >= 18）"
        log("LOCAL CHECK", err)
        return [_make_result_stub(n, error=err) for n in nodes], 0
    except subprocess.TimeoutExpired:
        log("LOCAL CHECK", f"本地检测器整体超时（{cfg.deadline_s:.0f}s）")
        return [_make_result_stub(n, error="本地检测超时，未完成") for n in nodes], len(nodes)

    if proc.returncode != 0:
        err = f"本地检测器异常退出 (exit {proc.returncode}): {(proc.stderr or '')[-240:].strip()}"
        log("LOCAL CHECK", err)
        return [_make_result_stub(n, error=err) for n in nodes], 0

    try:
        raw_results = json.loads(proc.stdout)["results"]
        by_key = {
            (str(item["host"]).lower(), int(item["port"])): item
            for item in raw_results
            if isinstance(item, dict) and item.get("host")
        }
    except Exception as exc:  # noqa: BLE001
        err = f"本地检测器输出解析失败: {type(exc).__name__}: {exc}"
        log("LOCAL CHECK", err)
        return [_make_result_stub(n, error=err) for n in nodes], 0

    results = [
        _build_result_from_payload(n, by_key[(n.host, n.port)])
        if (n.host, n.port) in by_key
        else _make_result_stub(n, error="本地检测器未返回该节点结果")
        for n in nodes
    ]
    return results, 0


def _collect_443_retry_nodes(
    results: list[dict[str, Any]],
    known_keys: set[tuple[str, int]],
    prev_streaks: dict[tuple[str, int], int],
    *,
    max_retries: int = 40,
) -> list[Node]:
    """从失败的非 443 候选中挑出历史住宅或低 Ping 节点，补测同主机 :443。"""
    retries: list[Node] = []
    seen_hosts: set[str] = set()
    for item in results:
        if item.get("success") or item.get("worker_error"):
            continue
        host = str(item.get("host") or "").strip().lower()
        port = int(item.get("port") or 0)
        if not host or port == 443 or (host, 443) in known_keys or host in seen_hosts:
            continue
        ping = item.get("ping")
        is_prev = (host, port) in prev_streaks
        if not is_prev and (ping is None or ping > 80):
            continue
        seen_hosts.add(host)
        retries.append(
            Node(
                host=host,
                port=443,
                ip=str(item.get("ip") or ""),
                country=str(item.get("country") or ""),
                country_code=str(item.get("country_code") or ""),
                ping=ping if isinstance(ping, int) else None,
                score=item.get("score") if isinstance(item.get("score"), int) else None,
            )
        )
        if len(retries) >= max_retries:
            break
    return retries


def _assess_node_quality(node: dict[str, Any], ipa_row: dict[str, Any] | None) -> None:
    """结合 ip-api 批量风险标记、扩展托管关键词与主机名启发式计算 0-100 纯净分。"""
    host = str(node.get("host") or "").lower()
    exit_info = node.get("exit") or {}
    org = str(exit_info.get("org") or "")

    risk = 0
    if host.startswith("public-vpn"):
        risk += 25
    if _is_hosting_org(org):
        risk += 40

    if ipa_row:
        proxy = ipa_row.get("proxy") is True
        hosting = ipa_row.get("hosting") is True
        mobile = ipa_row.get("mobile") is True
        ipa_text = " ".join(
            str(ipa_row.get(k) or "") for k in ("isp", "org", "as", "asname")
        )
        exit_info["proxy"] = proxy
        exit_info["hosting"] = hosting
        exit_info["mobile"] = mobile

        if hosting:
            risk += 40
        if proxy:
            risk += 35
        if _is_hosting_org(ipa_text):
            risk += 40
        if mobile and not hosting and not _is_hosting_org(ipa_text):
            risk = max(0, risk - 15)
        if (hosting and not mobile) or _is_hosting_org(ipa_text):
            node["residential"] = "datacenter"

    if node.get("residential") == "datacenter":
        node["clean_score"] = 0
    elif ipa_row is not None or risk > 0:
        node["clean_score"] = max(0, min(100, 100 - risk))
    else:
        node["clean_score"] = None


def enrich_exit_quality(
    available: list[dict[str, Any]],
    session: requests.Session | None,
    cfg: Config,
) -> None:
    """批量调用 ip-api.com 查验可用节点出口风险并赋 clean_score（失败自动降级）。"""
    ipa_map: dict[str, dict[str, Any]] = {}
    unique_ips = list(
        dict.fromkeys(
            str((n.get("exit") or {}).get("ip") or "").strip()
            for n in available
            if str((n.get("exit") or {}).get("ip") or "").strip()
        )
    )
    if cfg.ip_api_url and unique_ips and session is not None:
        for start in range(0, len(unique_ips), 100):
            batch = unique_ips[start : start + 100]
            try:
                resp = session.post(
                    cfg.ip_api_url,
                    json=[{"query": ip} for ip in batch],
                    timeout=min(cfg.http_timeout, 15),
                )
                if resp.status_code != 200:
                    log("RISK CHECK", f"ip-api 批量查询返回 HTTP {resp.status_code}，本批跳过")
                    continue
                for row in resp.json():
                    if isinstance(row, dict) and row.get("status") == "success" and row.get("query"):
                        ipa_map[str(row["query"])] = row
            except Exception as exc:  # noqa: BLE001 - 外部风控库故障不影响主流程
                log("RISK CHECK", f"ip-api 批量查询失败（自动降级）: {exc}")
        if ipa_map:
            flagged_proxy = sum(1 for r in ipa_map.values() if r.get("proxy") is True)
            flagged_hosting = sum(1 for r in ipa_map.values() if r.get("hosting") is True)
            log(
                "RISK CHECK",
                f"ip-api 已核验 {len(ipa_map)}/{len(unique_ips)} 个出口 IP（proxy 标脏 {flagged_proxy}, hosting {flagged_hosting}）",
            )

    for node in available:
        exit_ip = str((node.get("exit") or {}).get("ip") or "").strip()
        _assess_node_quality(node, ipa_map.get(exit_ip))


# ---------------------------------------------------------------------------
# 优选入口
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def _recv_http_sample(sock: socket.socket, limit: int = 4096) -> str:
    chunks: list[bytes] = []
    received = 0
    while received < limit:
        try:
            data = sock.recv(min(2048, limit - received))
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        received += len(data)
        if b"colo=" in data.lower():
            break
    return b"".join(chunks).decode("utf-8", "ignore")


def probe_one_edge(
    endpoint: str, timeout: float, check_host: str = ""
) -> tuple[str, int, bool, int | None]:
    """执行 TCP/TLS + /cdn-cgi/trace 校验，剔除失效或非 Cloudflare 优选入口。"""
    host, port = split_host_port(endpoint, 443)
    if _is_ip_literal(host):
        sni = check_host if (check_host and not _is_ip_literal(check_host)) else "cloudflare.com"
        req_host = sni
    else:
        sni = host
        req_host = host
    req = (
        f"GET /cdn-cgi/trace HTTP/1.1\r\n"
        f"Host: {req_host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port not in NON_TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
                    tls_sock.sendall(req)
                    raw = _recv_http_sample(tls_sock)
            else:
                sock.sendall(req)
                raw = _recv_http_sample(sock)

        first_line = raw.splitlines()[0].lower() if raw else ""
        lower = raw.lower()
        is_cf = ("colo=" in lower) or (
            "200 ok" in first_line and ("cf-ray:" in lower or "server: cloudflare" in lower)
        )
        if not is_cf:
            return endpoint, port, False, None
        return endpoint, port, True, int((time.monotonic() - t0) * 1000)
    except Exception:  # noqa: BLE001
        return endpoint, port, False, None


def load_edge_hosts_file(path: str) -> list[str]:
    """读取本机实测生成的 edge_hosts.txt（忽略空行与 # 注释），保持文件顺序并去重。"""
    if not path or not os.path.isfile(path):
        return []
    out: list[str] = []
    seen: set[str] = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                ep = normalize_endpoint(line)
                if ep and ep not in seen:
                    seen.add(ep)
                    out.append(ep)
    except OSError:
        return []
    return out


def probe_edge_hosts(
    endpoints: list[str],
    timeout: float,
    check_host: str = "",
    preserve_order: bool = False,
) -> list[str]:
    """并发探活优选入口；preserve_order=True 时保留国内实测顺序，仅剔除死链。"""
    if not endpoints:
        return []
    alive_443: list[tuple[int, str]] = []
    alive_other: list[tuple[int, str]] = []
    alive_set: set[str] = set()
    failed: list[str] = []
    workers = min(16, max(1, len(endpoints)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_one_edge, ep, timeout, check_host) for ep in endpoints]
        for fut in as_completed(futures):
            ep, port, ok, ms = fut.result()
            if ok and ms is not None:
                alive_set.add(ep)
                (alive_443 if port == 443 else alive_other).append((ms, ep))
            else:
                failed.append(ep)

    if preserve_order:
        ordered = [ep for ep in endpoints if ep in alive_set]
    else:
        alive_443.sort(key=lambda x: x[0])
        alive_other.sort(key=lambda x: x[0])
        ordered = [ep for _, ep in alive_443] + [ep for _, ep in alive_other]

    log(
        "EDGE POOL",
        f"真 CF 优选探活: 候选 {len(endpoints)} -> 可用 {len(ordered)} "
        f"(443端口 {len(alive_443)} / 其他端口 {len(alive_other)}"
        f"{'，保留国内顺序' if preserve_order else ''})",
    )
    if failed:
        log("EDGE POOL", f"失效/非CF优选入口 ({len(failed)}): {', '.join(sorted(failed))}")
    return ordered


def get_combined_edge_hosts(
    cfg: Config,
    session: requests.Session,
    edge_stats: dict[str, int] | None = None,
) -> list[str]:
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in cfg.edge_hosts:
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    added_api = 0
    for endpoint in api_endpoints:
        if endpoint and endpoint not in seen:
            if added_api >= MAX_OPTIMAL_ENDPOINTS:
                break
            seen.add(endpoint)
            combined.append(endpoint)
            added_api += 1
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API 采纳 {added_api}/{len(api_endpoints)} 个, 合并 {len(combined)} 个",
    )
    edge_total = len(combined)
    edge_alive = edge_total
    result = combined
    if cfg.probe_edges and not _is_loopback_url(cfg.worker_base):
        worker_host = urlsplit(cfg.worker_base).hostname or ""
        probed = probe_edge_hosts(
            combined,
            cfg.edge_probe_timeout,
            check_host=worker_host,
            preserve_order=cfg.preserve_edge_order and added_api == 0,
        )
        edge_alive = len(probed)
        if probed:
            result = probed
        else:
            log("EDGE POOL", "探活全部失败，回退使用原始合并列表")
    if edge_stats is not None:
        edge_stats["edge_total"] = edge_total
        edge_stats["edge_alive"] = edge_alive
    return result


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def country_flag(code: str) -> str:
    """将两位国家代码转换为国旗 Emoji（如 JP -> 🇯🇵，UK 规范为 GB）。"""
    normalized = (code or "").strip().upper()
    if normalized == "UK":
        normalized = "GB"
    if len(normalized) != 2 or not ("A" <= normalized[0] <= "Z" and "A" <= normalized[1] <= "Z"):
        return ""
    return chr(0x1F1E6 + ord(normalized[0]) - ord("A")) + chr(0x1F1E6 + ord(normalized[1]) - ord("A"))


def _display_path(path: str) -> str:
    try:
        return os.path.relpath(path, REPO_DIR)
    except ValueError:
        return path


def _node_sort_key(node: dict[str, Any]) -> tuple[Any, ...]:
    """排序权重：纯住宅 > 极净(clean>=80/未核验) > 稳节点(streak>=2) > 200ms延迟档位 > 源站Ping > 高带宽Mbps > 低负载sessions > 443优先。"""
    streak = int(node.get("streak") or 0)
    clean = node.get("clean_score")
    clean_val = int(clean) if isinstance(clean, int) else -1
    is_clean = clean is None or clean_val >= 80
    lat = node.get("latency_ms")
    ping = node.get("ping")
    speed = node.get("speed_mbps")
    speed_val = float(speed) if isinstance(speed, (int, float)) else None
    sessions = node.get("sessions")
    return (
        node.get("residential") != "residential",
        not is_clean,
        streak < 2,
        lat is None,
        (int(lat) // 200) if lat is not None else 0,
        ping is None,
        (int(ping) // 50) if ping is not None else 0,
        speed_val is None,
        -(int(speed_val // 50)) if speed_val is not None else 0,
        sessions is None,
        (int(sessions) // 25) if sessions is not None else 0,
        int(lat) if lat is not None else 0,
        -(speed_val or 0.0),
        -clean_val,
        -streak,
        int(node.get("port") or 0) != 443,
        int(ping) if ping is not None else 0,
    )


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    duration_s: float,
    timed_out: int,
    prev_streaks: dict[tuple[str, int], int] | None = None,
    session: requests.Session | None = None,
    cfg: Config | None = None,
    worker_requests: int = 0,
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    if available:
        if cfg is not None:
            enrich_exit_quality(available, session, cfg)
        else:
            for item in available:
                if item.get("clean_score") is None:
                    _assess_node_quality(item, None)

    streaks = prev_streaks or {}
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        key = (str(node.get("host") or ""), int(node.get("port") or 0))
        node["streak"] = streaks.get(key, 0) + 1 if node.get("residential") == "residential" else 0
        code = (node.get("country_code") or "").upper() or "??"
        name = node.get("country") or COUNTRY_ZH.get(code) or code
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(key=_node_sort_key)

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "worker_requests": worker_requests,
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "clean_residential": sum(
            1
            for n in available
            if n.get("residential") == "residential"
            and isinstance(n.get("clean_score"), int)
            and n["clean_score"] >= 80
        ),
        "stable_residential": sum(
            1
            for n in available
            if n.get("residential") == "residential" and int(n.get("streak") or 0) >= 2
        ),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    lines: list[str] = []
    seen_links: set[str] = set()
    seen_ip_ports: set[tuple[str, int]] = set()
    ip_line_counts: dict[str, int] = {}
    index = 0
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("residential") or 0), str(kv[1].get("code") or kv[0])),
    )
    for code, group in ordered:
        if cfg.include_countries and code.upper() not in cfg.include_countries:
            continue
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        label = f"{name}{country_flag(code)}"
        residential = sorted(
            (n for n in group["nodes"] if n.get("residential") == "residential"),
            key=_node_sort_key,
        )
        counter = 0
        for node in residential:
            if cfg.max_residential_per_country > 0 and counter >= cfg.max_residential_per_country:
                break
            streak = int(node.get("streak") or 0)
            if cfg.min_streak > 0 and streak < cfg.min_streak:
                continue
            clean = node.get("clean_score")
            if cfg.min_clean_score > 0 and isinstance(clean, int) and clean < cfg.min_clean_score:
                continue
            latency_ms = node.get("latency_ms")
            if cfg.max_latency_ms > 0 and latency_ms is not None and int(latency_ms) > cfg.max_latency_ms:
                continue
            port = int(node["port"])
            link = f"sstp://vpn:vpn@{node['host']}:{port}"
            if link in seen_links:
                continue
            exit_ip = str((node.get("exit") or {}).get("ip") or "").strip()
            node_ip = exit_ip or str(node.get("ip") or "").strip()
            if node_ip and (node_ip, port) in seen_ip_ports:
                continue
            seen_links.add(link)
            line_num = 1
            if node_ip:
                seen_ip_ports.add((node_ip, port))
                line_num = ip_line_counts.get(node_ip, 0) + 1
                ip_line_counts[node_ip] = line_num
            counter += 1
            copies = max(1, min(cfg.edge_per_node, len(edge_hosts)))
            streak = int(node.get("streak") or 0)
            tag = f"住宅-稳×{streak}" if streak >= 2 else "住宅"
            line_suffix = f"-线路{line_num}" if line_num >= 2 else ""

            # 优先为同一节点挑选不同主机名的入口，避免 443/8443 绑定同一域名导致单点同时失效
            used_hosts: set[str] = set()
            picked_entries: list[str] = []
            scanned = 0
            while len(picked_entries) < copies and scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                scanned += 1
                cand_host, _ = split_host_port(candidate, 443)
                if cand_host not in used_hosts:
                    used_hosts.add(cand_host)
                    picked_entries.append(candidate)

            fallback_scanned = 0
            while len(picked_entries) < copies and fallback_scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                fallback_scanned += 1
                if candidate not in picked_entries:
                    picked_entries.append(candidate)

            for k, entry in enumerate(picked_entries, start=1):
                edge_suffix = f"-线{k}" if len(picked_entries) > 1 else ""
                remark = f"{label}-{tag}-{counter:02d}{line_suffix}{edge_suffix}"
                lines.append(f"{entry}#{sanitize_remark(remark)}${link}")
    return "\n".join(lines) + ("\n" if lines else "")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def verify_public_outputs(artifacts: dict[str, str], cfg: Config) -> None:
    """扫描待发布产物，防止误将私密凭据或 Worker 域名写入公开目录。"""
    worker_host = (urlsplit(cfg.worker_base).hostname or "").strip().lower()
    check_worker_leak = bool(worker_host and not _is_loopback_url(cfg.worker_base))
    for name, content in artifacts.items():
        for pattern in _FORBIDDEN_PUBLIC_PATTERNS:
            if pattern.search(content):
                raise ConfigError(f"公开产物 {name} 命中敏感凭据特征，已中止写入")
        if check_worker_leak and worker_host in content.lower():
            raise ConfigError(f"公开产物 {name} 包含 Worker 域名，已中止写入")


def write_outputs(
    data: dict[str, Any],
    cfg: Config,
    edge_hosts: list[str],
    nodes_text: str | None = None,
) -> tuple[str, str, str, str]:
    if nodes_text is None:
        nodes_text = build_nodes_text(data, edge_hosts, cfg)
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            page_html = handle.read()
    else:
        page_html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>document.getElementById('out').textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>document.getElementById('out').textContent='加载失败: '+e)</script></html>"
        )
    data_json = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    verify_public_outputs(
        {"data.json": data_json, "index.html": page_html, "nodes.txt": nodes_text},
        cfg,
    )
    atomic_write_text(data_path, data_json)
    atomic_write_text(html_path, page_html)
    atomic_write_text(nodes_path, nodes_text)
    return data_path, html_path, nodes_path, nodes_text


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 已检测 | {stats['checked']} |\n",
        f"| 可用 | {stats['success']} |\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        (
            f"| Worker 请求数 | {stats['worker_requests']}（占 CF 日免费额 "
            f"{stats['worker_requests'] / CF_FREE_DAILY_REQUESTS:.2%}）|\n"
            if stats.get("worker_requests")
            else ""
        ),
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']}（稳定 {stats.get('stable_residential', 0)} · 极净 {stats.get('clean_residential', 0)}）/ {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 活跃优选入口 | {stats.get('edge_alive', 0)} / {stats.get('edge_total', 0)} |\n",
        f"| 发布节点行数（纯住宅） | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["residential"])[:5]
    if top:
        rows.append("\n**住宅节点最多的 5 个国家/地区**\n\n| 国家/地区 | 住宅 | 全部可用 |\n| :--- | ---: | ---: |\n")
        for group in top:
            rows.append(f"| {group['name']}（{group['code']}）| {group['residential']} | {group['count']} |\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


def _run_checker(nodes: list[Node], cfg: Config) -> tuple[str, list[dict[str, Any]], int]:
    """按 CHECK_MODE 选择 Worker 或本地 sstp_check.mjs 执行检测，支持 auto 回退。"""
    if cfg.check_mode == "local" or (cfg.check_mode == "auto" and not cfg.worker_base):
        log("LOCAL CHECK", f"使用内置 SSTP+PPP 检测器提交: {len(nodes)}")
        return "local", *check_via_local(nodes, cfg)

    log("CLOUDFLARE WORKER", f"提交检测: {len(nodes)}")
    results, timed_out = check_all(nodes, None, cfg)
    if (
        cfg.check_mode == "auto"
        and nodes
        and not any(r.get("success") for r in results)
        and all(r.get("worker_error") for r in results)
    ):
        log("LOCAL CHECK", "Cloudflare Worker 全部异常，auto 模式回退至内置 sstp_check.mjs")
        return "local", *check_via_local(nodes, cfg)
    return "worker", results, timed_out


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    session = make_session(pool_size=cfg.concurrency)
    target_desc = f"{cfg.worker_base.rsplit('?', 1)[0]}?sstp=***" if cfg.worker_base else "内置 sstp_check.mjs"
    log("CONFIG", f"模式 {cfg.check_mode}, 检测入口: {target_desc}, 最低纯净分: {cfg.min_clean_score}")
    log("CONFIG", f"并发 {cfg.concurrency}, 单节点超时 {cfg.check_timeout}s, 整体截止 {cfg.deadline_s}s")

    sstp_nodes, raw_count, source, prev_streaks = fetch_vpngate(cfg, session)
    sstp_count = len(sstp_nodes)
    deduped = dedupe_nodes(sstp_nodes)
    filtered = [n for n in deduped if not _is_academic(operator=n.operator)]
    skipped_academic = len(deduped) - len(filtered)
    if skipped_academic:
        log("VPN GATE", f"源站预过滤学术网节点 {skipped_academic} 个")

    unique_nodes = prioritize(filtered, prev_streaks)
    if cfg.max_check_nodes > 0:
        unique_nodes = unique_nodes[: cfg.max_check_nodes]

    log("VPN GATE", f"原始节点 {raw_count}, SSTP {sstp_count}, 候选 {len(unique_nodes)}")

    check_started = time.time()
    backend, results, timed_out = _run_checker(unique_nodes, cfg)

    remaining_s = cfg.deadline_s - (time.time() - started)
    if (
        cfg.retry_443
        and timed_out == 0
        and any(r.get("success") for r in results)
        and remaining_s >= cfg.check_timeout
    ):
        retry_nodes = _collect_443_retry_nodes(
            results, {(n.host, n.port) for n in deduped}, prev_streaks
        )
        if retry_nodes:
            log("PORT 443 RETRY", f"对 {len(retry_nodes)} 个失败历史/低延迟非 443 节点补测 :443")
            retry_results, retry_to = (
                check_via_local(retry_nodes, cfg)
                if backend == "local"
                else check_all(retry_nodes, None, cfg)
            )
            results.extend(retry_results)
            timed_out += retry_to
            retry_ok = sum(1 for r in retry_results if r.get("success"))
            log("PORT 443 RETRY", f":443 补测可用 {retry_ok}/{len(retry_nodes)} 个")

    elapsed = time.time() - check_started
    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]
    section_name = "LOCAL CHECK" if backend == "local" else "CLOUDFLARE WORKER"

    log(section_name, f"成功 {len(success)}, 失败 {len(failed)}（异常 {len(worker_errors)}）, 用时 {elapsed:.1f}s")

    if results and not success and len(worker_errors) == len(results):
        die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")

    if results and not success:
        die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    ratio = len(success) / len(results) if results else 0.0
    if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
        die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )

    if cfg.min_prev_keep_ratio > 0 and len(prev_streaks) >= 20:
        prev_hosts = {host for host, _ in prev_streaks}
        kept = len({str(r.get("host") or "") for r in success if str(r.get("host") or "") in prev_hosts})
        keep_ratio = kept / len(prev_hosts)
        if keep_ratio < cfg.min_prev_keep_ratio:
            die(
                "RESULT",
                f"历史住宅留存率 {keep_ratio:.1%}（{kept}/{len(prev_hosts)}）低于阈值 "
                f"{cfg.min_prev_keep_ratio:.1%}，疑为检测端/Runner 异常，本次不发布（保留上一次产物）",
            )

    worker_requests = sum(int(r.get("attempts") or 0) for r in results) if backend == "worker" else 0
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        duration_s=time.time() - started,
        timed_out=timed_out,
        prev_streaks=prev_streaks,
        session=session,
        cfg=cfg,
        worker_requests=worker_requests,
    )

    edge_stats: dict[str, int] = {}
    edge_hosts = get_combined_edge_hosts(cfg, session, edge_stats=edge_stats)
    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    if not nodes_text.strip() and cfg.min_streak > 0 and cfg.prev_data_url and not prev_streaks:
        log("RESULT", "未获取到历史在线记录，本轮暂放宽 MIN_STREAK=0 以生成初始订阅")
        nodes_text = build_nodes_text(data, edge_hosts, replace(cfg, min_streak=0))
    if not nodes_text.strip():
        die("RESULT", "没有可用的稳+极净住宅节点，本次不发布（保留上一次产物）")

    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    data["stats"]["edge_total"] = edge_stats.get("edge_total", len(edge_hosts))
    data["stats"]["edge_alive"] = edge_stats.get("edge_alive", len(edge_hosts))
    data["stats"]["exported_nodes"] = nodes_count

    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts, nodes_text)
    log(
        "RESULT",
        f"可用节点 {data['stats']['success']}（住宅 {data['stats']['residential_est']}，极净 {data['stats']['clean_residential']}）, "
        f"国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行",
    )
    log("WEBSITE", f"生成 {_display_path(data_path)}")
    log("WEBSITE", f"生成 {_display_path(html_path)}")
    log("WEBSITE", f"生成 {_display_path(nodes_path)}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
