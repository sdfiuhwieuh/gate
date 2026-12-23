import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import pytest

import vpngate

HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_csv() -> str:
    tcp = b64("proto tcp\nremote 203.0.113.9 443\n")
    udp = b64("proto udp\nremote 203.0.113.10 1194\n")
    return "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-1,203.0.113.9,1000,12,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp}",
            f"public-vpn-2,203.0.113.10,900,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp}",
            "*",
        ]
    )


CHECK_OK = {
    "success": True,
    "responseTime": 120,
    "colo": "NRT",
    "exit": {
        "ip": "198.51.100.7",
        "country": "Japan",
        "country_code": "JP",
        "city": "Tokyo",
        "continent": "AS",
        "asn": {"asn": 1234, "name": "NTT", "org": "NTT EAST"},
        "is_datacenter": False,
    },
}

CHECK_FAIL = {"success": False, "error": "sstp handshake timeout"}
CHECK_DC_ONLY = {
    "success": True,
    "responseTime": 30,
    "colo": "NRT",
    "exit": {
        "ip": "198.51.100.8",
        "country": "Japan",
        "country_code": "JP",
        "city": "Tokyo",
        "continent": "AS",
        "asn": {"asn": 15169, "name": "GOOGLE", "org": "Google LLC"},
        "is_datacenter": True,
    },
}


def build_handler(
    csv_body: str,
    payload,
    *,
    web_body: str = "",
    mirror_body: str = "",
    mirror_csv_body: str = "",
    prev_data: dict | None = None,
    ipa_handler=None,
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server 接口
            path = urlsplit(self.path).path
            if path == "/api":
                body, ctype = csv_body.encode("utf-8"), "text/plain; charset=utf-8"
            elif path == "/web" and web_body:
                body, ctype = web_body.encode("utf-8"), "text/html; charset=utf-8"
            elif path == "/mirror" and mirror_body:
                body, ctype = mirror_body.encode("utf-8"), "application/json"
            elif path == "/mirror.csv" and mirror_csv_body:
                body, ctype = mirror_csv_body.encode("utf-8"), "text/plain; charset=utf-8"
            elif path == "/prev.json" and prev_data is not None:
                body, ctype = json.dumps(prev_data).encode("utf-8"), "application/json"
            elif path == "/check":
                body_payload = payload(self.path) if callable(payload) else payload
                if isinstance(body_payload, tuple) and len(body_payload) == 2:
                    status_code, body_payload = body_payload
                else:
                    status_code = 200
                body = json.dumps(body_payload).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802 - http.server 接口
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            req_body = self.rfile.read(length).decode("utf-8") if length else "[]"
            if path == "/ip-api" and ipa_handler is not None:
                rows = ipa_handler(json.loads(req_body))
                body = json.dumps(rows).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):  # noqa: A003 - 静默
            pass

    return Handler


@pytest.fixture
def server():
    servers: list[HTTPServer] = []

    def start(csv_body: str, payload, **routes) -> str:
        httpd = HTTPServer(("127.0.0.1", 0), build_handler(csv_body, payload, **routes))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def prepare_env(monkeypatch, base: str, public_dir, **extra):
    monkeypatch.setenv("VPNGATE_API", f"{base}/api")
    monkeypatch.setenv("VPNGATE_WEB", "")
    monkeypatch.setenv("VPNGATE_MIRROR", "")
    monkeypatch.setenv("PREV_DATA_URL", "")
    monkeypatch.setenv("CHECK_WORKER", f"{base}/check?sstp=vpn:vpn@")
    monkeypatch.setenv("CHECK_MODE", "worker")
    monkeypatch.setenv("PUBLIC_DIR", str(public_dir))
    monkeypatch.setenv("OPTIMAL_API", "")
    monkeypatch.setenv("EDGE_HOSTS", "edge.example.com:443")
    monkeypatch.setenv("IP_API_URL", "")
    monkeypatch.setenv("MIN_CLEAN_SCORE", "0")
    monkeypatch.setenv("MIN_STREAK", "0")
    monkeypatch.setenv("MAX_LATENCY_MS", "0")
    monkeypatch.setenv("RETRY_443", "0")
    monkeypatch.setenv("CHECK_RETRIES", "0")
    monkeypatch.setenv("EDGE_PER_NODE", "1")
    monkeypatch.setenv("INCLUDE_COUNTRIES", "ALL")
    monkeypatch.setenv("MAX_RESIDENTIAL_PER_COUNTRY", "0")
    monkeypatch.setenv("MIN_PREV_KEEP_RATIO", "0")
    monkeypatch.setenv("CHECK_CONCURRENCY", "2")
    monkeypatch.setenv("CHECK_TIMEOUT", "5")
    monkeypatch.setenv("CHECK_DEADLINE", "60")
    monkeypatch.setenv("HTTP_TIMEOUT", "5")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    for key in ("DOMAIN", "MAX_CHECK_NODES", "MIN_SUCCESS_RATIO", "LOCAL_CHECK_SCRIPT"):
        if key not in extra:
            monkeypatch.delenv(key, raising=False)


def test_main_generates_all_artifacts(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["stats"]["raw_nodes"] == 2
    assert data["stats"]["sstp_nodes"] == 1
    assert data["stats"]["success"] == 1
    assert data["stats"]["edge_total"] == 1
    assert data["stats"]["edge_alive"] == 1
    assert data["stats"]["exported_nodes"] == 1
    assert data["countries"]["JP"]["count"] == 1
    assert data["countries"]["JP"]["nodes"][0]["residential"] == "residential"
    assert "worker_host" not in data

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert nodes_text.strip() == (
        "edge.example.com:443#日本🇯🇵-住宅-01$sstp://vpn:vpn@public-vpn-1.opengw.net:443"
    )

    html = (tmp_path / "public" / "index.html").read_text(encoding="utf-8")
    assert "VPN Gate SSTP" in html


def test_main_merges_api_web_mirror_and_prev_residential(server, monkeypatch, tmp_path):
    web_html = (
        "<table><tr>"
        "<td><img src='../images/flags/KR.png'><br>Korea</td>"
        "<td><b>vpn-web.opengw.net</b><br><span>198.51.100.2</span></td>"
        "<td>Ping: <b>10 ms</b></td>"
        "<td>SSTP Hostname : <b>vpn-web.opengw.net:995</b></td>"
        "<td><b>500</b></td>"
        "</tr></table>"
    )
    mirror_json = json.dumps(
        [
            {
                "servers": [
                    {
                        "hostname": "vpn-mirror",
                        "ip": "198.51.100.3",
                        "countrylong": "Japan",
                        "countryshort": "JP",
                        "ping": "20",
                        "score": "800",
                        "openvpn_configdata_base64": b64("proto tcp\nremote 198.51.100.3 443\n"),
                    }
                ]
            }
        ]
    )
    tcp_csvm = b64("proto tcp\nremote 198.51.100.4 443\n")
    mirror_csv_body = "\n".join(
        ["*", HEADER, f"public-csvm,198.51.100.4,700,25,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_csvm}", "*"]
    )
    prev_data = {
        "countries": {
            "US": {
                "code": "US",
                "name": "United States",
                "nodes": [
                    {"host": "vpn-prev.opengw.net", "port": 1443, "residential": "residential", "ping": 30},
                    {"host": "vpn-prev-dc.opengw.net", "port": 443, "residential": "datacenter", "ping": 15},
                ],
            }
        }
    }

    def payload_for(request_path: str) -> dict:
        ip_map = {
            "public-vpn-1.opengw.net": "198.51.100.10",
            "vpn-web.opengw.net": "198.51.100.11",
            "vpn-mirror.opengw.net": "198.51.100.12",
            "public-csvm.opengw.net": "198.51.100.13",
            "vpn-prev.opengw.net": "198.51.100.14",
        }
        exit_ip = next((ip for host, ip in ip_map.items() if host in request_path), "198.51.100.99")
        return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": exit_ip}}

    base = server(
        make_csv(),
        payload_for,
        web_body=web_html,
        mirror_body=mirror_json,
        mirror_csv_body=mirror_csv_body,
        prev_data=prev_data,
    )
    prepare_env(
        monkeypatch,
        base,
        tmp_path / "public",
        VPNGATE_WEB=f"{base}/web",
        VPNGATE_MIRROR=f"{base}/mirror,{base}/mirror.csv",
        PREV_DATA_URL=f"{base}/prev.json",
    )

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "public-vpn-1.opengw.net:443" in nodes_text
    assert "vpn-web.opengw.net:995" in nodes_text
    assert "vpn-mirror.opengw.net:443" in nodes_text
    assert "public-csvm.opengw.net:443" in nodes_text
    assert "美国🇺🇸-住宅-稳×2-01$sstp://vpn:vpn@vpn-prev.opengw.net:1443" in nodes_text
    assert "vpn-prev-dc.opengw.net" not in nodes_text

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["stable_residential"] == 1
    assert data["countries"]["US"]["nodes"][0]["streak"] == 2


def test_main_excludes_academic_operator_from_nodes_txt(server, monkeypatch, tmp_path):
    tcp_acad = b64("proto tcp\nremote 203.0.113.20 443\n")
    tcp_home = b64("proto tcp\nremote 203.0.113.21 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"public-acad,203.0.113.20,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,Academic Use Only,,{tcp_acad}",
            f"public-home,203.0.113.21,900,30,1000000,Japan,JP,1,1,1,1,2weeks,home-op,,{tcp_home}",
            "*",
        ]
    )
    base = server(csv_body, CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "public-home.opengw.net:443" in nodes_text
    assert "public-acad.opengw.net" not in nodes_text
    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["checked"] == 1


def test_main_dedupes_same_ip_port_and_labels_extra_line_in_nodes_txt(server, monkeypatch, tmp_path):
    tcp_a = b64("proto tcp\nremote 203.0.113.30 995\n")
    tcp_b = b64("proto tcp\nremote 203.0.113.31 443\n")
    tcp_c = b64("proto tcp\nremote 203.0.113.32 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"public-a,203.0.113.30,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_a}",
            f"public-b,203.0.113.31,900,20,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_b}",
            f"public-c,203.0.113.32,800,30,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_c}",
            "*",
        ]
    )
    base = server(csv_body, CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    lines = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8").strip().splitlines()
    assert lines == [
        "edge.example.com:443#日本🇯🇵-住宅-01$sstp://vpn:vpn@public-b.opengw.net:443",
        "edge.example.com:443#日本🇯🇵-住宅-02-线路2$sstp://vpn:vpn@public-a.opengw.net:995",
    ]


def test_main_refuses_to_publish_when_zero_residential(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_DC_ONLY)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert not (public_dir / "data.json").exists()
    assert not (public_dir / "nodes.txt").exists()


def test_main_refuses_to_publish_when_all_checks_fail(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_FAIL)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert not (public_dir / "data.json").exists()
    assert not (public_dir / "nodes.txt").exists()


def test_main_fails_fast_without_worker_config(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")
    monkeypatch.delenv("CHECK_WORKER", raising=False)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert not (tmp_path / "public").exists()


def test_main_include_countries_filters_nodes_txt_but_keeps_full_data(server, monkeypatch, tmp_path):
    tcp_jp = b64("proto tcp\nremote 203.0.113.40 443\n")
    tcp_ru = b64("proto tcp\nremote 203.0.113.41 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"public-jp,203.0.113.40,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_jp}",
            f"public-ru,203.0.113.41,900,20,1000000,Russia,RU,1,1,1,1,2weeks,op,,{tcp_ru}",
            "*",
        ]
    )

    def payload_for(request_path: str) -> dict:
        exit_ip = "198.51.100.40" if "public-jp" in request_path else "198.51.100.41"
        return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": exit_ip}}

    base = server(csv_body, payload_for)
    prepare_env(monkeypatch, base, tmp_path / "public", INCLUDE_COUNTRIES="JP")

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "public-jp.opengw.net:443" in nodes_text
    assert "public-ru.opengw.net" not in nodes_text

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert "JP" in data["countries"]
    assert "RU" in data["countries"]


def test_main_default_min_clean_score_filters_proxy_public_vpn_and_hosting(server, monkeypatch, tmp_path):
    cfg1 = b64("proto tcp\nremote 203.0.113.51 443\n")
    cfg2 = b64("proto tcp\nremote 203.0.113.52 995\n")
    cfg3 = b64("proto tcp\nremote 203.0.113.53 443\n")
    cfg4 = b64("proto tcp\nremote 203.0.113.54 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"vpn-clean,203.0.113.51,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg1}",
            f"vpn-dirty,203.0.113.52,900,15,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg2}",
            f"public-vpn-8,203.0.113.53,800,20,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg3}",
            f"vpn-nttpc,203.0.113.54,700,25,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg4}",
            "*",
        ]
    )

    def payload_for(request_path: str) -> dict:
        if "vpn-clean" in request_path:
            return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.51", "asn": {"asn": 1, "org": "NTT EAST"}}}
        if "vpn-dirty" in request_path:
            return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.52", "asn": {"asn": 2, "org": "So-net"}}}
        if "public-vpn-8" in request_path:
            return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.53", "asn": {"asn": 3, "org": "KDDI"}}}
        return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.54", "asn": {"asn": 2514, "org": "NTT PC Communications, Inc."}}}

    def ipa_handler(items):
        return [
            {
                "status": "success",
                "query": item["query"],
                "proxy": item["query"] == "198.51.100.52",
                "hosting": False,
                "mobile": False,
                "isp": "ISP",
                "org": "ORG",
                "as": "AS",
            }
            for item in items
        ]

    base = server(csv_body, payload_for, ipa_handler=ipa_handler)
    prepare_env(monkeypatch, base, tmp_path / "public", IP_API_URL=f"{base}/ip-api", MIN_CLEAN_SCORE="80")

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert nodes_text.strip() == "edge.example.com:443#日本🇯🇵-住宅-01$sstp://vpn:vpn@vpn-clean.opengw.net:443"
    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["clean_residential"] == 1
    assert data["stats"]["residential_est"] == 3
    assert data["stats"]["datacenter_est"] == 1


def test_main_443_fallback_recovers_failed_high_port_node(server, monkeypatch, tmp_path):
    cfg_high = b64("proto tcp\nremote 203.0.113.60 1667\n")
    cfg_live = b64("proto tcp\nremote 203.0.113.61 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"vpn-high,203.0.113.60,1000,25,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg_high}",
            f"vpn-live,203.0.113.61,900,30,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg_live}",
            "*",
        ]
    )

    def payload_for(request_path: str) -> dict:
        if "vpn-high" in request_path and "%3A1667" in request_path:
            return CHECK_FAIL
        exit_ip = "198.51.100.60" if "vpn-high" in request_path else "198.51.100.61"
        return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": exit_ip}}

    base = server(csv_body, payload_for)
    prepare_env(monkeypatch, base, tmp_path / "public")
    monkeypatch.delenv("RETRY_443", raising=False)

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "vpn-high.opengw.net:443" in nodes_text
    assert "vpn-live.opengw.net:443" in nodes_text


def test_main_refuses_publish_when_prev_keep_ratio_below_threshold(server, monkeypatch, tmp_path):
    prev_data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "Japan",
                "nodes": [
                    {"host": f"prev{i}.opengw.net", "port": 443, "residential": "residential", "ping": 20}
                    for i in range(20)
                ],
            }
        }
    }

    def payload_for(request_path: str) -> dict:
        return CHECK_OK if "prev0.opengw.net" in request_path else CHECK_FAIL

    public_dir = tmp_path / "public"
    base = server(make_csv(), payload_for, prev_data=prev_data)
    prepare_env(monkeypatch, base, public_dir, PREV_DATA_URL=f"{base}/prev.json")
    monkeypatch.delenv("MIN_PREV_KEEP_RATIO", raising=False)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert not (public_dir / "nodes.txt").exists()


def test_main_auto_mode_falls_back_to_local_script_when_worker_errors(server, monkeypatch, tmp_path):
    script = tmp_path / "fake_sstp.mjs"
    script.write_text(
        "import fs from 'node:fs';\n"
        "const input = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        "const results = input.nodes.map(n => ({\n"
        "  host: n.host, port: n.port, success: true, responseTime: 77, colo: null, error: null,\n"
        "  exit: { ip: '198.51.100.77', country: 'Japan', country_code: 'JP', asn: { asn: 1234, name: 'KDDI' }, is_datacenter: false }\n"
        "}));\n"
        "process.stdout.write(JSON.stringify({ results }));\n",
        encoding="utf-8",
    )
    base = server(make_csv(), (500, {"error": "worker exploded"}))
    prepare_env(
        monkeypatch,
        base,
        tmp_path / "public",
        CHECK_MODE="auto",
        LOCAL_CHECK_SCRIPT=str(script),
    )

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "public-vpn-1.opengw.net:443" in nodes_text


def test_main_max_latency_ms_drops_slow_nodes_from_nodes_txt(server, monkeypatch, tmp_path):
    cfg_fast = b64("proto tcp\nremote 203.0.113.70 443\n")
    cfg_slow = b64("proto tcp\nremote 203.0.113.71 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"vpn-fast,203.0.113.70,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg_fast}",
            f"vpn-slow,203.0.113.71,900,20,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg_slow}",
            "*",
        ]
    )

    def payload_for(request_path: str) -> dict:
        if "vpn-fast" in request_path:
            return {**CHECK_OK, "responseTime": 2800, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.70"}}
        return {**CHECK_OK, "responseTime": 5900, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.71"}}

    base = server(csv_body, payload_for)
    prepare_env(monkeypatch, base, tmp_path / "public", MAX_LATENCY_MS="4200")

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "vpn-fast.opengw.net:443" in nodes_text
    assert "vpn-slow.opengw.net" not in nodes_text

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["residential_est"] == 2


def test_derive_nodes_url_uses_github_repository(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/gate")
    monkeypatch.delenv("NODES_URL", raising=False)
    assert vpngate.derive_nodes_url() == "https://someone.github.io/gate/nodes.txt"


def test_main_outputs_only_steady_and_clean_when_enabled(server, monkeypatch, tmp_path):
    cfg1 = b64("proto tcp\nremote 203.0.113.81 443\n")
    cfg2 = b64("proto tcp\nremote 203.0.113.82 443\n")
    cfg3 = b64("proto tcp\nremote 203.0.113.83 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"steady-clean,203.0.113.81,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg1}",
            f"steady-dirty,203.0.113.82,900,15,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg2}",
            f"fresh-clean,203.0.113.83,800,20,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg3}",
            "*",
        ]
    )
    prev_data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "Japan",
                "nodes": [
                    {"host": "steady-clean.opengw.net", "port": 443, "residential": "residential", "streak": 2},
                    {"host": "steady-dirty.opengw.net", "port": 443, "residential": "residential", "streak": 3},
                ],
            }
        }
    }

    def payload_for(request_path: str) -> dict:
        if "steady-clean" in request_path:
            return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.81"}}
        if "steady-dirty" in request_path:
            return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.82"}}
        return {**CHECK_OK, "exit": {**CHECK_OK["exit"], "ip": "198.51.100.83"}}

    def ipa_handler(items):
        return [
            {
                "status": "success",
                "query": item["query"],
                "proxy": item["query"] == "198.51.100.82",
                "hosting": False,
                "mobile": False,
                "isp": "ISP",
                "org": "ORG",
                "as": "AS",
            }
            for item in items
        ]

    base = server(csv_body, payload_for, prev_data=prev_data, ipa_handler=ipa_handler)
    prepare_env(
        monkeypatch,
        base,
        tmp_path / "public",
        PREV_DATA_URL=f"{base}/prev.json",
        IP_API_URL=f"{base}/ip-api",
        MIN_CLEAN_SCORE="80",
        MIN_STREAK="2",
    )

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert nodes_text.strip() == (
        "edge.example.com:443#日本🇯🇵-住宅-稳×3-01$sstp://vpn:vpn@steady-clean.opengw.net:443"
    )


def test_main_bootstraps_when_prev_data_missing_and_min_streak_enabled(server, monkeypatch, tmp_path):
    cfg1 = b64("proto tcp\nremote 203.0.113.90 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"vpn-clean,203.0.113.90,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{cfg1}",
            "*",
        ]
    )
    base = server(csv_body, CHECK_OK)
    prepare_env(
        monkeypatch,
        base,
        tmp_path / "public",
        PREV_DATA_URL=f"{base}/missing-prev.json",
        MIN_CLEAN_SCORE="80",
        MIN_STREAK="2",
    )

    vpngate.main()

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "vpn-clean.opengw.net:443" in nodes_text
