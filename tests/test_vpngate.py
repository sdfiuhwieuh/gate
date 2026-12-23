import base64
import json
import time

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_web="",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        prev_data_url="",
        min_success_ratio=0.0,
        max_residential_per_country=0,
        probe_edges=False,
        check_retries=0,
        edge_per_node=1,
        min_streak=0,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_moves_sstp_to_end():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=vpn:vpn@&foo=1")
    assert result == "https://abc.workers.dev/check?foo=1&sstp=vpn:vpn@"


def test_normalize_worker_double_scheme_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://https://abc.workers.dev/check?sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("foo:bar:baz", None),
        ("[not::valid]:443", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


# ---------------------------------------------------------------------------
# CSV / 网页 HTML / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_parse_web_html_extracts_sstp_nodes():
    html = """
    <table>
      <tr>
        <td><img src='../images/flags/JP.png'><br>Japan</td>
        <td><b>vpn647204175.opengw.net</b><br><span>126.107.144.157</span></td>
        <td>Ping: <b>14 ms</b></td>
        <td>SSTP Hostname :<br><b>vpn647204175.opengw.net:1667</b></td>
        <td><b><span>1,551,410</span></b></td>
      </tr>
      <tr>
        <td><img src='../images/flags/KR.png'><br>Korea Republic of</td>
        <td><b>vpn111.opengw.net</b><br><span>1.2.3.4</span></td>
        <td>Ping: <b>25 ms</b></td>
        <td>No SSTP</td>
        <td>100</td>
      </tr>
    </table>
    """
    nodes = vpngate.parse_web_html(html)
    assert len(nodes) == 1
    assert nodes[0].host == "vpn647204175.opengw.net"
    assert nodes[0].port == 1667
    assert nodes[0].ip == "126.107.144.157"
    assert nodes[0].country == "Japan"
    assert nodes[0].country_code == "JP"
    assert nodes[0].ping == 14
    assert nodes[0].score == 1551410


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类 / 超时
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


def test_check_all_deadline_cancels_queued_tasks(monkeypatch):
    def slow_check(node, session, worker_base, timeout):
        time.sleep(0.4)
        return vpngate._make_result_stub(node, error="slow")

    monkeypatch.setattr(vpngate, "check_one", slow_check)
    nodes = [Node(f"n{i}.opengw.net", 443, "1.1.1.1", "Japan", "JP") for i in range(6)]
    cfg = make_config(concurrency=1, deadline_s=0.15)
    t0 = time.monotonic()
    results, timed_out = vpngate.check_all(nodes, None, cfg)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0
    assert len(results) == 6
    assert timed_out >= 5


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 4,
                "residential": 2,
                "datacenter": 1,
                "unknown": 1,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                    {"host": "d.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 15},
                ],
            }
        }
    }


def test_build_nodes_text_only_residential_and_respects_cap():
    cfg = make_config(max_residential_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert lines == [
        "a.example.com:443#日本🇯🇵-住宅-01$sstp://vpn:vpn@a.opengw.net:443"
    ]


def test_build_nodes_text_unlimited_when_zero_and_excludes_non_residential():
    cfg = make_config(max_residential_per_country=0)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert "c.opengw.net" not in text
    assert "d.opengw.net" not in text


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "residential": 2, "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 5},
    ]}}}
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_omits_worker_host():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    assert data["stats"]["stable_residential"] == 0
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert group["nodes"][0]["streak"] == 1
    assert "worker_host" not in data
    assert "available" not in data


def test_classify_rejects_academic_org_and_operator_even_if_not_datacenter():
    assert vpngate.classify_network("University of Tsukuba", False) == "datacenter"
    assert (
        vpngate.classify_network("KDDI", False, "By Daiyuu Nobori, Japan. Academic Use Only.")
        == "datacenter"
    )
    assert vpngate.classify_network("KDDI", False, "home-volunteer") == "residential"


def test_build_outputs_and_nodes_text_prioritize_stable_streak_nodes():
    results = [
        {"host": "fresh.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 20, "worker_error": False},
        {"host": "steady.opengw.net", "port": 995, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 150, "worker_error": False},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=2,
        sstp_count=2,
        source="api",
        duration_s=1.0,
        timed_out=0,
        prev_streaks={("steady.opengw.net", 995): 2},
    )
    assert data["stats"]["stable_residential"] == 1
    jp_nodes = data["countries"]["JP"]["nodes"]
    assert jp_nodes[0]["host"] == "steady.opengw.net"
    assert jp_nodes[0]["streak"] == 3
    assert jp_nodes[1]["streak"] == 1

    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], make_config())
    lines = text.strip().splitlines()
    assert lines == [
        "edge.example.com:443#日本🇯🇵-住宅-稳×3-01$sstp://vpn:vpn@steady.opengw.net:995",
        "edge.example.com:443#日本🇯🇵-住宅-02$sstp://vpn:vpn@fresh.opengw.net:443",
    ]


def test_fetch_previous_residential_extracts_only_residential():
    class DummyResp:
        status_code = 200

        def json(self):
            return {
                "countries": {
                    "JP": {
                        "code": "JP",
                        "name": "Japan",
                        "nodes": [
                            {"host": "res.opengw.net", "port": 443, "residential": "residential", "ping": 20},
                            {"host": "steady.opengw.net", "port": 995, "residential": "residential", "ping": 30, "streak": 3},
                            {"host": "dc.opengw.net", "port": 443, "residential": "datacenter", "ping": 10},
                        ],
                    }
                }
            }

    class DummySession:
        def get(self, url, timeout):
            return DummyResp()

    cfg = make_config(prev_data_url="https://example.invalid/data.json")
    nodes, streaks = vpngate.fetch_previous_residential(cfg, DummySession())
    assert len(nodes) == 2
    assert [n.host for n in nodes] == ["res.opengw.net", "steady.opengw.net"]
    assert streaks == {("res.opengw.net", 443): 1, ("steady.opengw.net", 995): 3}


def test_prioritize_puts_steady_and_prev_residential_first():
    nodes = [
        Node("new-fast.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=5, score=999),
        Node("prev-once.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=60, score=100),
        Node("prev-steady.opengw.net", 995, "1.1.1.3", "Japan", "JP", ping=120, score=50),
    ]
    ordered = vpngate.prioritize(
        nodes,
        prev_streaks={("prev-once.opengw.net", 443): 1, ("prev-steady.opengw.net", 995): 3},
    )
    assert [n.host for n in ordered] == [
        "prev-steady.opengw.net",
        "prev-once.opengw.net",
        "new-fast.opengw.net",
    ]


def test_build_nodes_text_dedupes_same_ip_port_and_labels_extra_lines():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "residential": 4,
                "nodes": [
                    {
                        "host": "dup-highport.opengw.net", "port": 995,
                        "residential": "residential", "latency_ms": 40, "streak": 2,
                        "exit": {"ip": "198.51.100.7"},
                    },
                    {
                        "host": "dup-443.opengw.net", "port": 443,
                        "residential": "residential", "latency_ms": 40, "streak": 2,
                        "exit": {"ip": "198.51.100.7"},
                    },
                    {
                        "host": "dup-same-port.opengw.net", "port": 443,
                        "residential": "residential", "latency_ms": 50, "streak": 2,
                        "exit": {"ip": "198.51.100.7"},
                    },
                    {
                        "host": "distinct.opengw.net", "port": 443,
                        "residential": "residential", "latency_ms": 80, "streak": 1,
                        "exit": {"ip": "198.51.100.8"},
                    },
                ],
            }
        }
    }
    cfg = make_config(max_residential_per_country=0)
    text = vpngate.build_nodes_text(data, ["e.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert lines == [
        "e.example.com:443#日本🇯🇵-住宅-稳×2-01$sstp://vpn:vpn@dup-443.opengw.net:443",
        "e.example.com:443#日本🇯🇵-住宅-稳×2-02-线路2$sstp://vpn:vpn@dup-highport.opengw.net:995",
        "e.example.com:443#日本🇯🇵-住宅-03$sstp://vpn:vpn@distinct.opengw.net:443",
    ]


def test_build_nodes_text_uses_entry_ip_fallback_and_numbers_multiple_ports():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "residential": 4,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 20},
                    {"host": "b.opengw.net", "port": 443, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 30},
                    {"host": "c.opengw.net", "port": 995, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 40},
                    {"host": "d.opengw.net", "port": 1697, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 50},
                ],
            }
        }
    }
    text = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config())
    lines = text.strip().splitlines()
    assert lines == [
        "e.example.com:443#日本🇯🇵-住宅-01$sstp://vpn:vpn@a.opengw.net:443",
        "e.example.com:443#日本🇯🇵-住宅-02-线路2$sstp://vpn:vpn@c.opengw.net:995",
        "e.example.com:443#日本🇯🇵-住宅-03-线路3$sstp://vpn:vpn@d.opengw.net:1697",
    ]


def test_default_edge_hosts_uses_clean_443_only():
    assert all(not h.startswith("[") for h in vpngate.DEFAULT_EDGE_HOSTS)
    assert all(h.endswith(":443") for h in vpngate.DEFAULT_EDGE_HOSTS)
    blocked = (
        "openai.com",
        "mfa.gov.ua",
        "ahrefs.com",
        "bbs.alipansou.com",
        "cmcc.vvvv.ee",
        "cloudflare-cn.com",
        "icook.hk",
        "icook.tw",
        "time.is",
        "ip.sb",
        "cf.0sm.com",
    )
    assert all(not any(b in h for b in blocked) for h in vpngate.DEFAULT_EDGE_HOSTS)


def test_probe_edge_hosts_filters_dead_and_prefers_443(monkeypatch):
    def fake_probe(ep, timeout, check_host=""):
        mapping = {
            "slow443.example.com:443": ("slow443.example.com:443", 443, True, 120),
            "fast443.example.com:443": ("fast443.example.com:443", 443, True, 30),
            "fast8443.example.com:8443": ("fast8443.example.com:8443", 8443, True, 45),
            "dead.example.com:443": ("dead.example.com:443", 443, False, None),
        }
        return mapping[ep]

    monkeypatch.setattr(vpngate, "probe_one_edge", fake_probe)
    result = vpngate.probe_edge_hosts(
        [
            "slow443.example.com:443",
            "fast443.example.com:443",
            "fast8443.example.com:8443",
            "dead.example.com:443",
        ],
        timeout=2.0,
    )
    assert result == [
        "fast443.example.com:443",
        "slow443.example.com:443",
        "fast8443.example.com:8443",
    ]


def test_get_combined_edge_hosts_falls_back_when_all_probes_fail(monkeypatch):
    monkeypatch.setattr(vpngate, "probe_edge_hosts", lambda *args, **kwargs: [])
    cfg = make_config(probe_edges=True)
    stats = {}
    assert vpngate.get_combined_edge_hosts(cfg, object(), edge_stats=stats) == [
        "a.example.com:443",
        "b.example.com:443",
    ]
    assert stats == {"edge_total": 2, "edge_alive": 0}


def test_build_nodes_text_multi_edge_per_node_with_multi_port_suffix():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "residential": 2,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 20},
                    {"host": "b.opengw.net", "port": 995, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 40},
                ],
            }
        }
    }
    cfg = make_config(edge_per_node=2)
    text = vpngate.build_nodes_text(data, ["e1.example.com:443", "e2.example.com:8443"], cfg)
    assert text.strip().splitlines() == [
        "e1.example.com:443#日本🇯🇵-住宅-01-线1$sstp://vpn:vpn@a.opengw.net:443",
        "e2.example.com:8443#日本🇯🇵-住宅-01-线2$sstp://vpn:vpn@a.opengw.net:443",
        "e1.example.com:443#日本🇯🇵-住宅-02-线路2-线1$sstp://vpn:vpn@b.opengw.net:995",
        "e2.example.com:8443#日本🇯🇵-住宅-02-线路2-线2$sstp://vpn:vpn@b.opengw.net:995",
    ]


def test_check_one_retries_soft_failure_and_skips_non_retryable(monkeypatch):
    monkeypatch.setattr(vpngate.time, "sleep", lambda _: None)
    calls = []

    class Resp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def __init__(self, sequence):
            self._seq = list(sequence)

        def get(self, url, timeout):
            calls.append(url)
            return self._seq.pop(0)

    node = Node("vpn1.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    ok_res = vpngate.check_one(
        node,
        FakeSession([
            Resp(200, {"success": False, "error": "timeout"}),
            Resp(200, {"success": True, "responseTime": 99, "exit": {"ip": "1.1.1.2", "is_datacenter": False, "asn": {"org": "KDDI"}}}),
        ]),
        "https://worker.example.com/check?sstp=vpn:vpn@",
        5.0,
        retries=1,
    )
    assert ok_res["success"] is True
    assert ok_res["attempts"] == 2
    assert len(calls) == 2

    calls.clear()
    refused_res = vpngate.check_one(
        node,
        FakeSession([Resp(200, {"success": False, "error": "ECONNREFUSED"})]),
        "https://worker.example.com/check?sstp=vpn:vpn@",
        5.0,
        retries=1,
    )
    assert refused_res["success"] is False
    assert refused_res["attempts"] == 1
    assert len(calls) == 1

    calls.clear()
    stop_event = vpngate.threading.Event()
    rate_res = vpngate.check_one(
        node,
        FakeSession([Resp(429, {})]),
        "https://worker.example.com/check?sstp=vpn:vpn@",
        5.0,
        retries=1,
        stop_event=stop_event,
    )
    assert rate_res["rate_limited"] is True
    assert stop_event.is_set() is True
    skipped_res = vpngate.check_one(
        node,
        FakeSession([]),
        "https://worker.example.com/check?sstp=vpn:vpn@",
        5.0,
        retries=1,
        stop_event=stop_event,
    )
    assert skipped_res["rate_limited"] is True
    assert skipped_res["attempts"] == 0


def test_build_nodes_text_prefers_distinct_edge_host_per_node():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "residential": 1,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "ip": "203.0.113.10", "residential": "residential", "latency_ms": 20},
                ],
            }
        }
    }
    cfg = make_config(edge_per_node=2)
    text = vpngate.build_nodes_text(data, ["same.example.com:443", "same.example.com:8443", "other.example.com:8443"], cfg)
    assert text.strip().splitlines() == [
        "same.example.com:443#日本🇯🇵-住宅-01-线1$sstp://vpn:vpn@a.opengw.net:443",
        "other.example.com:8443#日本🇯🇵-住宅-01-线2$sstp://vpn:vpn@a.opengw.net:443",
    ]


def test_node_sort_key_prefers_fewer_sessions_within_same_latency_tier():
    nodes = [
        {"host": "busy.opengw.net", "port": 443, "residential": "residential", "latency_ms": 1020, "ping": 20, "sessions": 180, "streak": 2, "clean_score": 100},
        {"host": "quiet.opengw.net", "port": 443, "residential": "residential", "latency_ms": 1080, "ping": 25, "sessions": 5, "streak": 2, "clean_score": 100},
    ]
    ordered = sorted(nodes, key=vpngate._node_sort_key)
    assert [n["host"] for n in ordered] == ["quiet.opengw.net", "busy.opengw.net"]


def test_verify_public_outputs_blocks_leaks():
    cfg = make_config(worker_base="https://secret-worker.example.com/check?sstp=vpn:vpn@")
    vpngate.verify_public_outputs({"data.json": "{}", "nodes.txt": "e.com:443#jp$sstp://vpn:vpn@a:443"}, cfg)
    with pytest.raises(ConfigError):
        vpngate.verify_public_outputs({"nodes.txt": "vless://abc@1.2.3.4:443"}, cfg)
    with pytest.raises(ConfigError):
        vpngate.verify_public_outputs({"data.json": "secret-worker.example.com"}, cfg)


def test_get_combined_edge_hosts_caps_optimal_api_and_keeps_static_first():
    class DummyResp:
        status_code = 200
        text = "\n".join(
            [
                "a.example.com:443",
                "10.0.0.1:443",
                "10.0.0.2:443",
                "10.0.0.3:443",
                "10.0.0.4:443",
                "10.0.0.5:443",
                "10.0.0.6:443",
            ]
        )

    class DummySession:
        def get(self, url, timeout):
            return DummyResp()

    cfg = make_config(optimal_api="https://example.invalid/edges.txt")
    combined = vpngate.get_combined_edge_hosts(cfg, DummySession())
    assert combined == [
        "a.example.com:443",
        "b.example.com:443",
        "10.0.0.1:443",
        "10.0.0.2:443",
        "10.0.0.3:443",
        "10.0.0.4:443",
    ]


def test_build_nodes_text_filters_include_countries():
    data = {
        "countries": {
            "JP": {"code": "JP", "name": "Japan", "residential": 1, "nodes": [
                {"host": "jp.opengw.net", "port": 443, "residential": "residential", "latency_ms": 10},
            ]},
            "US": {"code": "US", "name": "United States", "residential": 1, "nodes": [
                {"host": "us.opengw.net", "port": 443, "residential": "residential", "latency_ms": 20},
            ]},
            "RU": {"code": "RU", "name": "Russia", "residential": 1, "nodes": [
                {"host": "ru.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
            ]},
        }
    }
    filtered = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config(include_countries=("JP", "US")))
    assert "jp.opengw.net:443" in filtered
    assert "us.opengw.net:443" in filtered
    assert "ru.opengw.net" not in filtered

    unfiltered = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config())
    assert "ru.opengw.net:443" in unfiltered


def test_config_load_parses_include_countries(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "abc.workers.dev")
    monkeypatch.setenv("INCLUDE_COUNTRIES", " jp , kr, ,JP ")
    monkeypatch.delenv("EDGE_HOSTS", raising=False)
    monkeypatch.delenv("HOSTS_ENTRY", raising=False)
    cfg = vpngate.Config.load()
    assert cfg.include_countries == ("JP", "KR")

    monkeypatch.setenv("INCLUDE_COUNTRIES", "ALL")
    assert vpngate.Config.load().include_countries == ()


def test_classify_rejects_hosting_org_keywords():
    assert vpngate.classify_network("NTT PC Communications, Inc.", False) == "datacenter"
    assert vpngate.classify_network("ARTERIA Networks Corporation", False) == "datacenter"
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"


def test_enrich_exit_quality_scores_proxy_hosting_mobile_and_public_vpn():
    class DummyResp:
        status_code = 200

        def json(self):
            return [
                {"status": "success", "query": "1.1.1.1", "proxy": False, "hosting": False, "mobile": False, "isp": "CTC", "org": "CTC", "as": "AS18126"},
                {"status": "success", "query": "1.1.1.2", "proxy": True, "hosting": False, "mobile": False, "isp": "So-net", "org": "So-net", "as": "AS2527"},
                {"status": "success", "query": "1.1.1.3", "proxy": False, "hosting": True, "mobile": False, "isp": "SomeCloud", "org": "SomeCloud", "as": "AS9999"},
                {"status": "success", "query": "1.1.1.4", "proxy": False, "hosting": False, "mobile": False, "isp": "Home", "org": "Home", "as": "AS100"},
                {"status": "success", "query": "1.1.1.5", "proxy": True, "hosting": False, "mobile": True, "isp": "CellNet", "org": "CellNet", "as": "AS200"},
            ]

    class DummySession:
        def post(self, url, json, timeout):  # noqa: A002 - 参数名对齐 requests
            return DummyResp()

    available = [
        {"host": "vpn1.opengw.net", "port": 443, "residential": "residential", "exit": {"ip": "1.1.1.1", "org": "CTC"}},
        {"host": "vpn2.opengw.net", "port": 995, "residential": "residential", "exit": {"ip": "1.1.1.2", "org": "So-net"}},
        {"host": "vpn3.opengw.net", "port": 443, "residential": "residential", "exit": {"ip": "1.1.1.3", "org": "SomeCloud"}},
        {"host": "public-vpn-9.opengw.net", "port": 443, "residential": "residential", "exit": {"ip": "1.1.1.4", "org": "Home"}},
        {"host": "vpn5.opengw.net", "port": 443, "residential": "residential", "exit": {"ip": "1.1.1.5", "org": "CellNet"}},
    ]
    cfg = make_config(ip_api_url="https://example.invalid/ip-api")
    vpngate.enrich_exit_quality(available, DummySession(), cfg)

    assert available[0]["clean_score"] == 100
    assert available[1]["residential"] == "residential" and available[1]["clean_score"] == 65
    assert available[2]["residential"] == "datacenter" and available[2]["clean_score"] == 0
    assert available[3]["clean_score"] == 75
    assert available[4]["clean_score"] == 80


def test_enrich_exit_quality_fail_open_when_ip_api_errors():
    class BrokenSession:
        def post(self, url, json, timeout):  # noqa: A002
            raise RuntimeError("network timeout")

    available = [
        {"host": "vpn1.opengw.net", "port": 443, "residential": "residential", "exit": {"ip": "1.1.1.1", "org": "NTT EAST"}},
    ]
    cfg = make_config(ip_api_url="https://example.invalid/ip-api", min_clean_score=80)
    vpngate.enrich_exit_quality(available, BrokenSession(), cfg)
    assert available[0]["clean_score"] is None
    text = vpngate.build_nodes_text({"countries": {"JP": {"code": "JP", "name": "Japan", "residential": 1, "nodes": available}}}, ["e.example.com:443"], cfg)
    assert "vpn1.opengw.net:443" in text


def test_node_sort_key_and_min_clean_score_filter():
    nodes = [
        {"host": "dirty.opengw.net", "port": 443, "residential": "residential", "latency_ms": 15, "streak": 4, "clean_score": 65},
        {"host": "clean.opengw.net", "port": 995, "residential": "residential", "latency_ms": 120, "streak": 1, "clean_score": 100},
    ]
    ordered = sorted(nodes, key=vpngate._node_sort_key)
    assert [n["host"] for n in ordered] == ["clean.opengw.net", "dirty.opengw.net"]

    data = {"countries": {"JP": {"code": "JP", "name": "Japan", "residential": 2, "nodes": nodes}}}
    strict_text = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config(min_clean_score=80))
    assert "clean.opengw.net:995" in strict_text
    assert "dirty.opengw.net" not in strict_text

    all_text = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config(min_clean_score=0))
    assert "dirty.opengw.net:443" in all_text


def test_collect_443_retry_nodes_selects_only_eligible_failed_non_443():
    results = [
        {"host": "prev.opengw.net", "port": 995, "success": False, "worker_error": False, "ping": 150},
        {"host": "fast.opengw.net", "port": 1411, "success": False, "worker_error": False, "ping": 50},
        {"host": "slow.opengw.net", "port": 1412, "success": False, "worker_error": False, "ping": 120},
        {"host": "already443.opengw.net", "port": 1667, "success": False, "worker_error": False, "ping": 20},
        {"host": "werr.opengw.net", "port": 995, "success": False, "worker_error": True, "ping": 10},
    ]
    known = {("already443.opengw.net", 443)}
    retries = vpngate._collect_443_retry_nodes(results, known, {("prev.opengw.net", 995): 2})
    assert [(n.host, n.port) for n in retries] == [
        ("prev.opengw.net", 443),
        ("fast.opengw.net", 443),
    ]


def test_check_via_local_parses_node_output(tmp_path):
    script = tmp_path / "fake_check.mjs"
    script.write_text(
        "import fs from 'node:fs';\n"
        "const input = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        "const results = input.nodes.map(n => ({\n"
        "  host: n.host, port: n.port, success: true, responseTime: 88, colo: null, error: null,\n"
        "  exit: { ip: '198.51.100.7', country: 'Japan', country_code: 'JP', asn: { asn: 1234, name: 'KDDI' }, is_datacenter: false }\n"
        "}));\n"
        "process.stdout.write(JSON.stringify({ results }));\n",
        encoding="utf-8",
    )
    cfg = make_config(check_mode="local", local_check_script=str(script))
    nodes = [Node("vpn1.opengw.net", 443, "1.1.1.1", "Japan", "JP")]
    results, timed_out = vpngate.check_via_local(nodes, cfg)
    assert timed_out == 0
    assert len(results) == 1
    assert results[0]["success"] is True
    assert results[0]["residential"] == "residential"
    assert results[0]["latency_ms"] == 88


def test_config_load_defaults_steady_clean_and_local_mode(monkeypatch):
    monkeypatch.delenv("CHECK_WORKER", raising=False)
    monkeypatch.delenv("DOMAIN", raising=False)
    monkeypatch.delenv("MIN_CLEAN_SCORE", raising=False)
    monkeypatch.delenv("MIN_STREAK", raising=False)
    monkeypatch.delenv("MAX_LATENCY_MS", raising=False)
    monkeypatch.delenv("OPTIMAL_API", raising=False)
    monkeypatch.delenv("INCLUDE_COUNTRIES", raising=False)
    monkeypatch.delenv("EDGE_PER_NODE", raising=False)
    monkeypatch.setenv("CHECK_MODE", "local")
    cfg = vpngate.Config.load()
    assert cfg.check_mode == "local"
    assert cfg.worker_base == ""
    assert cfg.min_clean_score == 80
    assert cfg.min_streak == 2
    assert cfg.max_latency_ms == 3500
    assert cfg.max_residential_per_country == 5
    assert cfg.include_countries == ()
    assert cfg.optimal_api == ""
    assert cfg.retry_443 is True
    assert cfg.check_retries == 1
    assert cfg.edge_per_node == 1
    assert cfg.probe_edges is True


def test_build_nodes_text_filters_min_streak_and_min_clean_score():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "residential": 3,
                "nodes": [
                    {"host": "steady-clean.opengw.net", "port": 443, "residential": "residential", "latency_ms": 100, "streak": 3, "clean_score": 100},
                    {"host": "steady-dirty.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50, "streak": 4, "clean_score": 65},
                    {"host": "fresh-clean.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30, "streak": 1, "clean_score": 100},
                ],
            }
        }
    }
    cfg = make_config(min_streak=2, min_clean_score=80)
    text = vpngate.build_nodes_text(data, ["e.example.com:443"], cfg)
    assert text.strip().splitlines() == [
        "e.example.com:443#日本🇯🇵-住宅-稳×3-01$sstp://vpn:vpn@steady-clean.opengw.net:443"
    ]


def test_country_flag_helper():
    assert vpngate.country_flag("jp") == "🇯🇵"
    assert vpngate.country_flag("UK") == "🇬🇧"
    assert vpngate.country_flag("??") == ""
    assert vpngate.country_flag("") == ""


def test_build_nodes_text_filters_max_latency_ms():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "Japan",
                "residential": 3,
                "nodes": [
                    {"host": "fast.opengw.net", "port": 443, "residential": "residential", "latency_ms": 3100},
                    {"host": "edge.opengw.net", "port": 443, "residential": "residential", "latency_ms": 4200},
                    {"host": "slow.opengw.net", "port": 443, "residential": "residential", "latency_ms": 5800},
                ],
            }
        }
    }
    capped = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config(max_latency_ms=4200))
    assert "fast.opengw.net:443" in capped
    assert "edge.opengw.net:443" in capped
    assert "slow.opengw.net" not in capped

    unlimited = vpngate.build_nodes_text(data, ["e.example.com:443"], make_config(max_latency_ms=0))
    assert "slow.opengw.net:443" in unlimited


def test_node_sort_key_blends_200ms_bucket_and_ping():
    nodes = [
        {"host": "far.opengw.net", "port": 443, "residential": "residential", "latency_ms": 3020, "ping": 110, "streak": 2, "clean_score": 100},
        {"host": "near.opengw.net", "port": 443, "residential": "residential", "latency_ms": 3150, "ping": 8, "streak": 2, "clean_score": 100},
    ]
    ordered = sorted(nodes, key=vpngate._node_sort_key)
    assert [n["host"] for n in ordered] == ["near.opengw.net", "far.opengw.net"]


def test_default_edge_hosts_removes_slow_a61a():
    assert all("8926:a61a" not in h for h in vpngate.DEFAULT_EDGE_HOSTS)


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), json.dumps({"ok": True}) + "\n")
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert list(target.parent.glob("*.tmp-*")) == []


def test_speed_mbps_csv_and_sort_prefers_fast_low_session():
    csv_text = (
        "*vpn_servers\n"
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
        f"vpn-fast,1.1.1.1,100,15,250000000,Japan,JP,12,0,0,0,2weeks,op,,{b64('proto tcp\\nremote 1.1.1.1 443\\n')}\n"
        f"vpn-slow,2.2.2.2,100,15,20000000,Japan,JP,95,0,0,0,2weeks,op,,{b64('proto tcp\\nremote 2.2.2.2 443\\n')}\n"
    )
    rows = vpngate.parse_csv(csv_text)
    assert rows[0]["speed_mbps"] == 250.0
    assert rows[1]["speed_mbps"] == 20.0
    slow = {"residential": "residential", "clean_score": 100, "streak": 3, "latency_ms": 2200, "ping": 15, "speed_mbps": 20.0, "sessions": 95, "port": 443}
    fast = {"residential": "residential", "clean_score": 100, "streak": 3, "latency_ms": 2300, "ping": 15, "speed_mbps": 250.0, "sessions": 12, "port": 443}
    assert sorted([slow, fast], key=vpngate._node_sort_key)[0] is fast


def test_load_edge_hosts_file_and_preserve_order(tmp_path, monkeypatch):
    f = tmp_path / "edge_hosts.txt"
    f.write_text("# comment\nsecond.example.com:443  # NRT 70ms\nfirst.example.com:443\ndead.example.com:443\n", encoding="utf-8")
    loaded = vpngate.load_edge_hosts_file(str(f))
    assert loaded == ["second.example.com:443", "first.example.com:443", "dead.example.com:443"]

    def fake_probe(ep, timeout, check_host=""):
        return {
            "second.example.com:443": ("second.example.com:443", 443, True, 200),
            "first.example.com:443": ("first.example.com:443", 443, True, 30),
            "dead.example.com:443": ("dead.example.com:443", 443, False, None),
        }[ep]

    monkeypatch.setattr(vpngate, "probe_one_edge", fake_probe)
    assert vpngate.probe_edge_hosts(loaded, 1.0, preserve_order=True) == ["second.example.com:443", "first.example.com:443"]
