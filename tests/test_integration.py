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
                body, ctype = json.dumps(body_payload).encode("utf-8"), "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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
    monkeypatch.setenv("PUBLIC_DIR", str(public_dir))
    monkeypatch.setenv("OPTIMAL_API", "")
    monkeypatch.setenv("EDGE_HOSTS", "edge.example.com:443")
    monkeypatch.setenv("CHECK_CONCURRENCY", "2")
    monkeypatch.setenv("CHECK_TIMEOUT", "5")
    monkeypatch.setenv("CHECK_DEADLINE", "60")
    monkeypatch.setenv("HTTP_TIMEOUT", "5")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    for key in ("DOMAIN", "MAX_CHECK_NODES", "MIN_SUCCESS_RATIO", "INCLUDE_COUNTRIES"):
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
    assert data["countries"]["JP"]["count"] == 1
    assert data["countries"]["JP"]["nodes"][0]["residential"] == "residential"
    assert "worker_host" not in data

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert nodes_text.strip() == (
        "edge.example.com:443#日本-住宅-01$sstp://vpn:vpn@public-vpn-1.opengw.net:443"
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
    assert "美国-住宅-稳-01$sstp://vpn:vpn@vpn-prev.opengw.net:1443" in nodes_text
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


def test_main_dedupes_same_exit_ip_in_nodes_txt(server, monkeypatch, tmp_path):
    tcp_a = b64("proto tcp\nremote 203.0.113.30 995\n")
    tcp_b = b64("proto tcp\nremote 203.0.113.31 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"public-a,203.0.113.30,1000,10,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_a}",
            f"public-b,203.0.113.31,900,20,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_b}",
            "*",
        ]
    )
    base = server(csv_body, CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    lines = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8").strip().splitlines()
    assert lines == ["edge.example.com:443#日本-住宅-01$sstp://vpn:vpn@public-b.opengw.net:443"]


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


def test_derive_nodes_url_uses_github_repository(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/gate")
    monkeypatch.delenv("NODES_URL", raising=False)
    assert vpngate.derive_nodes_url() == "https://someone.github.io/gate/nodes.txt"
