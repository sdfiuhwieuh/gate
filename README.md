# gate

自动检测 [VPN Gate](https://www.vpngate.net/) 的 **SSTP(TCP)** 节点可用性，并用 Cloudflare Worker 实测出口 IP，最后把结果发布到 GitHub Pages，供 edgetunnel 之类的项目当作「自定义优选 IP / 订阅」使用。

> 这是一个模板仓库：**你只需要 Fork、添加一个 Secret、手动跑一次**，不需要改代码。

---

## 特性

- 只用 VPN Gate 的 TCP 节点（VPN Gate 的 TCP 端口即 SSTP 端口），并发检测
- 多源合并抓取（官方 API + 官方网页 + 镜像）+ 自动复用上轮在线住宅节点复测扩容
- Cloudflare Worker 检测真实出口 IP、ASN、机房/住宅属性、延迟
- `nodes.txt` 订阅**仅输出纯住宅节点**（默认不限每国数量），网页仪表盘展示全部检测明细
- 默认集成实测低延迟双栈入口池；检测整体失败或 0 住宅可用时**拒绝发布**，不会覆盖上一份订阅
- 所有配置走环境变量 / GitHub Secret，不写死且不在公开产物中暴露 Worker 域名

## 架构

```
GitHub Actions (手动或 cron)
        │
        ├─ 合并抓取 VPN Gate API + 官方网页 + GitHub 镜像 + 上轮在线住宅节点
        ├─ 解析 OpenVPN / 网页 SSTP Hostname → 去重 + 按 Ping 预排序
        ├─ 并发请求 Cloudflare Worker: /check?sstp=vpn:vpn@host:port
        ├─ 合并静态双栈优选入口 + 优选 API 端点
        └─ 生成 public/{data.json,index.html,nodes.txt（纯住宅）}
                    │
                    └─ GitHub Pages → nodes.txt 作为 edgetunnel 的「自定义优选 IP」
```

## 快速开始

1. **Fork** 本仓库。
2. 打开 `Settings → Secrets and variables → Actions`，新增 Secret：
   - Name：`DOMAIN`
   - Secret：你的检测 Worker 主机名，例如 `abc.workers.dev` 或 `check.example.com`
3. 打开 `Settings → Pages`，把 **Source** 选成 **GitHub Actions**（工作流通常也会自动开启，失败时按此手动配置）。
4. 若你保留了定时任务且为 Fork 仓库，请先去 `Actions → VPN Gate Node Check` 点一次 **Enable workflow** 激活调度。
5. 点击 **Run workflow** 跑完即可访问：
   - 订阅：`https://<你的用户名>.github.io/<仓库名>/nodes.txt`
   - 仪表盘：`https://<你的用户名>.github.io/<仓库名>/`
6. 把订阅地址填入 edgetunnel 后台的「自定义优选 IP / 订阅」中。

## 自动更新

`.github/workflows/check.yml` 已配置每 30 分钟自动执行一次（`*/30 * * * *`），Fork 仓库需先在 Actions 页面手动启用一次工作流才会按 cron 调度。

注意事项：

- GitHub 的定时任务最小间隔约 5 分钟，但实际通常会延迟几分钟，不保证准点。
- 仓库连续 60 天没有提交，定时任务会被 GitHub 自动停用。
- 需要固定时间就写 UTC 时间，例如北京时间 08:00 = `0 0 * * *`。

## 配置项

全部通过环境变量传入，工作流里已经处理好常用的几个。

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CHECK_MODE` | `worker`（工作流默认 `auto`）| 检测模式：`worker`（Cloudflare Worker）、`local`（内置 `sstp_check.mjs`）、`auto`（优先 Worker，异常或未配 `DOMAIN` 时回退本地）|
| `CHECK_WORKER` | `worker` 模式必需 | 检测地址前缀，必须以 `sstp=vpn:vpn@` 结尾。工作流可由 Secret `DOMAIN` 自动补全 |
| `DOMAIN` | 无 | 仅工作流使用；Secret 形式，值为 Worker 的 host（`auto`/`local` 模式下可留空）|
| `CHECK_CONCURRENCY` | `32` | 并发检测数，建议 16–32 |
| `CHECK_RETRIES` | `1` | Worker 单节点软失败重试次数，设为 `0` 关闭 |
| `CHECK_TIMEOUT` | `25` | 单节点检测超时（秒）。检测 Worker 通常十余秒内返回，不建议设太大 |
| `CHECK_DEADLINE` | `1200` | 整轮检测的总截止时间（秒），超时立即停止排队任务并按失败处理 |
| `MAX_CHECK_NODES` | `0` | 最多检测多少个节点，`0` 表示全部；按历史稳节点与 Ping 优先排列 |
| `MIN_SUCCESS_RATIO` | `0` | 成功率低于该比例时拒绝发布（0–1），`0` 表示不启用 |
| `MIN_PREV_KEEP_RATIO` | `0.25` | 上轮历史住宅 ≥ 20 个时要求至少保留的比例，防止 Runner/检测端异常覆盖线上订阅；`0` 关闭 |
| `MIN_CLEAN_SCORE` | `80` | 写入 `nodes.txt` 的最低纯净分（0–100，默认 `80` 只保留极净节点；设为 `0` 不拦截）|
| `MIN_STREAK` | `2` | 写入 `nodes.txt` 的最低连续存活轮数（默认 `2` 只保留稳节点；设为 `0` 不限制）|
| `MAX_LATENCY_MS` | `0` | 建链测活延迟上限（毫秒），`0` 表示不限制 |
| `RETRY_443` | `1` | 对失败的历史住宅/低 Ping 非 443 节点补测 `:443`（最多 40 个），设为 `0` 关闭 |
| `IP_API_URL` | `ip-api.com/batch` | 出口风险批量查验地址（每批 100 IP，异常自动降级跳过）；设空可关闭 |
| `MAX_RESIDENTIAL_PER_COUNTRY` | `0` | 每个国家/地区写入 `nodes.txt` 的住宅节点上限，`0` 表示不限制 |
| `INCLUDE_COUNTRIES` | 空 | 逗号分隔国家代码白名单（如 `JP,KR,HK,SG,TW`，留空或 `ALL` 表示不限地区）|
| `EDGE_HOSTS` / `HOSTS_ENTRY` | 内置 CF 域名池 | 自定义优选入口池（443 + 8443 Cloudflare/SaaS 域名为主，附 IPv4 兜底），逗号分隔，可带端口 |
| `PROBE_EDGES` | `1` | 导出前对入口池执行 `/cdn-cgi/trace` 真 Cloudflare 探活与测速排序（设 `0` 关闭）|
| `EDGE_PROBE_TIMEOUT` | `3.5` | 单个入口探活超时（秒）|
| `EDGE_PER_NODE` | `2` | 每个住宅节点轮换分配的优选入口数（如 `2` 会输出 `-线1`、`-线2` 互为备份）|
| `OPTIMAL_API` | 空（工作流配三网接口）| 可选外部优选 API（最多补充前 4 个非重复端点并统一经 CF 探活验证） |
| `PUBLIC_DIR` | `./public` | 产物目录 |
| `VPNGATE_API` / `VPNGATE_WEB` / `VPNGATE_MIRROR` | 官方 API / 网页 / 三镜像 | 节点数据源（`VPNGATE_MIRROR` 支持逗号分隔 JSON/CSV），设空可禁用 |
| `PREV_DATA_URL` | 自动推导 | 上轮 `data.json` 地址，用于复测保留历史在线住宅节点；设为空可关闭 |
| `NODES_URL` | 自动推导 | 仅用于日志展示与推导 `PREV_DATA_URL`；默认按 `GITHUB_REPOSITORY` 推导 |

## 产物说明

### `nodes.txt`

每行一个 edgetunnel 可识别的纯住宅条目：

```
入口域名:端口#国家国旗-住宅-稳×3-01-线1$sstp://vpn:vpn@节点域名:端口
```

- 仅写入同时满足「稳（`streak >= 2`）+ 极净（`clean_score >= 80`）」的住宅节点（可通过 `MIN_STREAK` / `MIN_CLEAN_SCORE` 调整）
- 备注中的 `#`、`$` 会被剔除，避免破坏行格式
- 同 IP 且同端口自动去重；同 IP 不同端口会保留，并在备注末尾附加 `-线路2`、`-线路3` 等标识
- 默认每个节点按 `EDGE_PER_NODE=2` 分配两条不同入口（`-线1`、`-线2` 交替 443/8443 互为备份）

### `data.json`（schema_version = 1）

下面只截取 1 个国家/1 个节点做示例，真实文件包含全部检测结果（已移除 `worker_host` 字段，避免在公开页面暴露 Worker 域名）。

```json
{
  "schema_version": 1,
  "generated_at": "2026-01-01 00:00:00 UTC",
  "source": "vpngate.net/api/iphone + vpngate.net/en + github-mirror",
  "duration_s": 68.2,
  "stats": {
    "raw_nodes": 95, "sstp_nodes": 87, "checked": 87,
    "success": 31, "failed": 56, "worker_errors": 0,
    "timed_out": 0, "countries": 12,
    "residential_est": 18, "datacenter_est": 13, "unknown_est": 0
  },
  "countries": {
    "JP": {
      "code": "JP", "name": "Japan", "count": 1,
      "residential": 1, "datacenter": 0, "unknown": 0,
      "nodes": [
        {
          "host": "public-vpn-153.opengw.net", "port": 443,
          "ip": "219.100.37.153", "country": "Japan", "country_code": "JP",
          "ping": 45, "score": 123456,
          "protocol": "sstp", "link": "sstp://vpn:vpn@public-vpn-153.opengw.net:443",
          "status": "success", "success": true,
          "latency_ms": 120, "colo": "NRT",
          "residential": "residential",
          "exit": {"ip": "198.51.100.7", "country": "Japan", "country_code": "JP",
                   "city": "Tokyo", "asn": 1234, "org": "NTT EAST", "is_datacenter": false}
        }
      ]
    }
  }
}
```

## 本地运行

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 只检测前 5 个节点，结果写到 ./public
CHECK_WORKER="https://abc.workers.dev/check?sstp=vpn:vpn@" MAX_CHECK_NODES=5 python vpngate.py
```

未设置 `CHECK_WORKER` 时会直接报错并提示如何配置，不会跑出一份坏数据。

## 测试

```bash
pip install -r requirements-dev.txt
pytest        # 含离线端到端测试：本地假数据源 + 假 Worker
ruff check .
```

## 常见问题

**Q：运行失败，提示 `未配置检测地址`**
A：没加 Secret `DOMAIN`，或 Secret 名字写错（区分大小写）。

**Q：自动启用 Pages 失败（403）**
A：去 `Settings → Pages` 手动把 Source 选为 **GitHub Actions**，再重新运行工作流。

**Q：所有节点都检测失败**
A：先确认 Worker 地址能手动访问：浏览器打开
`https://<DOMAIN>/check?sstp=vpn:vpn@www.iplocate.io:443`
能返回 JSON 才说明 Worker 正常。若返回错误，检查 Worker 是否部署、路由是否过期。

**Q：Worker 全部请求异常 / 节点全红**
A：流水线会**拒绝发布**并保留上一次结果，这是预期行为，避免你的订阅被清空。

**Q：成功数很少**
A：VPN Gate 免费节点本身不稳定，且 Cloudflare 免费套餐的 CPU 配额可能不足以完成 SSTP 握手。可先用 `MAX_CHECK_NODES=10` 抽样确认，再考虑换自建检测机。

**Q：`data.json` 里的住宅/机房准不准**
A：主要依据 Worker 返回的出口 ASN 与 `is_datacenter` 标记（来自第三方 IP 库），仅供参考；标记为「未识别」的节点两者都不满足。

**Q：为什么客户端测速延迟常见 1,000–3,000ms+**
A：`edgetunnel` 的 `$sstp://` 属于无状态冷建链，客户端每次测速/新建连接都要让 Worker 重跑一遍完整的 `TLS → SSTP → PPP(LCP/Auth/IPCP) → 内层 TCP/HTTPS`（约 8–12 个 RTT）。可通过以下方式明显降低延迟与波动：
- 可在环境变量或仓库 Variables 中设置 `MAX_LATENCY_MS=4200`、`INCLUDE_COUNTRIES=JP,KR,HK,SG,TW`、`MAX_RESIDENTIAL_PER_COUNTRY=12`，剔除慢速与跨洲节点；
- 在 `edgetunnel` 路径开启 `?ed=2560`（WebSocket 0-RTT），并定期无代理运行本地 `cfst` 更新优选入口；
- 如需降到 `150–300ms` 级别且不再触发每次冷握手，可在轻量 VPS / 软路由上常驻运行 OpenVPN/SSTP 客户端暴露固定 `socks5://` 给 `edgetunnel` 落地。

## 已知限制

- VPN Gate 官方 API 与网页单次各自只提供约 100 个抽样节点，因此已通过多源合并 + 上轮线上住宅复测来扩大覆盖面。
- VPN Gate 官方 API 仅提供 `http://`（网页版走 `https://`），部分网络环境可能需要代理才能访问源站。
- 「`proto tcp` 即 SSTP」是基于 VPN Gate 行为推断的近似：官方 API 没有 SSTP 字段，TCP 端口即 SSTP 监听端口（网页版直接读取 `SSTP Hostname`）。
- 检测依赖第三方 Worker 与 IP 库，结果不代表节点长期稳定。

## 免责声明

本项目仅用于学习网络协议与自动化流水线，请遵守当地法律法规与 VPN Gate 的使用条款，不要用于任何违法用途。节点由第三方无偿提供，可用性与安全性不做任何保证。

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=sdfiuhwieuh/gate&type=Date)](https://star-history.com/#sdfiuhwieuh/gate&Date)