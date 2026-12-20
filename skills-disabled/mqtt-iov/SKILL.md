---
name: mqtt-iov
description: "MQTT broker and connected-vehicle/IoT backend testing: anonymous access, topic enumeration, ACL and cross-device authorization, default credentials, retained-message leakage, TLS posture and broker CVEs. Use when a target exposes 1883/8883/9001, runs EMQX/Mosquitto/HiveMQ, or is a TSP/telemetry backend addressing devices by VIN or device id."
phase: [recon, surface, vuln, exploit]
keywords: [MQTT, mosquitto, EMQX, HiveMQ, VerneMQ, broker, IoV, TSP, VIN, telemetry, 车联网, 物联网, 消息队列, 1883, 8883]
---

## 运行环境前提（requires）

- 网络：**TCP**（1883/8883/9001 均为 TCP，SOCKS 代理可转发）。
- 工具：`mosquitto-clients`(`mosquitto_sub`/`mosquitto_pub`)、可选 `mqttx`。**不要用 nmap NSE（`--script mqtt-subscribe`）**：worker 的 `nmap` 包装器拒绝 `--script` 与 `-sV`，端口探测请用 `nmap -sT -p 1883,8883,9001`。
- 没有 `mosquitto_sub` 时，用 Python `paho-mqtt` 连一条订阅即可，不要空跑 phase。



# MQTT 与车联网（IoV）后端测试

MQTT 是 IoT 与车联网（TSP/遥测）后端最常见的消息总线。下面按“接入 → 主题 → 鉴权/ACL → 保留消息 → TLS/版本”推进。

## 操作纪律

- **读优先**：订阅、枚举、`$SYS` 统计都是只读；向控制/指令主题 publish 会驱动真实车辆或设备，默认不做。
- **越权怎么证明**：用设备 A 的身份订阅设备 B 的主题，能收到就是跨设备越权读；写权限用一个无害的 `.../noop-probe` 主题判定 ACL 是否放行，不碰真实指令主题。
- **别打挂 broker**：小字典、低速。生产 broker 被消息风暴/顶号踢线会影响真实设备。
- **隐私**：遥测正文里常有位置、车牌、用户标识；证据只留字段名和越权事实，正文不入库。

## 工具与端口

- `mosquitto_sub` / `mosquitto_pub`（mosquitto-clients）——最通用。
- `mqttx`、`mqtt`（HiveMQ CLI）——MQTT 5 / WebSocket。
- `mqttsa`、`mqtt-pwn`——枚举与评估。
- nmap NSE：`mqtt-subscribe`。
- 端口：1883 明文 / 8883 TLS / 9001 常见 WebSocket（路径多为 `/mqtt`）；管理面 EMQX 18083、RabbitMQ-MQTT 插件 15672。

## Phase 0 — 端口与形态

```bash
nmap -p 1883,8883,9001,61613,15675 -sV <HOST>
```

区分原生 MQTT、MQTT over WebSocket、以及 broker 管理口。

## Phase 1 — 匿名接入

```bash
mosquitto_sub -h <HOST> -p 1883 -t '$SYS/#' -v -W 5
mosquitto_sub -h <HOST> -p 1883 -t '#' -v -W 10
```

- 能连上并收到消息 = 匿名可读（高危起点）。
- 连接被拒/要口令 → 进 Phase 3。

## Phase 2 — 主题枚举与指纹

```bash
mosquitto_sub -h <HOST> -t '$SYS/broker/version' -v -C 1
mosquitto_sub -h <HOST> -t '$SYS/broker/clients/#' -v -W 5
```

- 用 `#` 订阅几十秒，归纳主题族：`vehicle/{vin}/telemetry`、`device/{id}/up`、`tsp/{tenant}/...`、`$share/...`。
- 从主题结构推断租户/设备标识位（VIN、deviceId、IMEI），这是越权的锚点。
- 输出“有哪些主题族 + 标识位在第几段”，不要贴原始消息刷屏。

## Phase 3 — 认证与 ACL 越权（核心）

```bash
# 默认/弱口令（小字典、低速）
mosquitto_sub -h <HOST> -u admin -P public -t '#' -v -W 5
# 常见默认：admin/public、admin/admin、emqx/public、guest/guest、mqtt/mqtt

# 水平越权：A 的凭据订阅 B 的 VIN
mosquitto_sub -h <HOST> -u <A_user> -P <A_pass> -t 'vehicle/<OTHER_VIN>/#' -v -W 10
# 写权限判定：无害占位主题，不碰真实指令
mosquitto_pub -h <HOST> -u <A_user> -P <A_pass> -t 'vehicle/<OTHER_VIN>/noop-probe' -m 'authz-test' -q 1
```

判定点：

- ACL 是否按 client-id/username 把设备限制在自己的主题子树。
- 通配符 `#`/`+` 是否被限制；`$share` 共享订阅是否绕过 ACL。
- 能跨 VIN 读遥测、能写他人指令主题 = 严重越权，直接 `report_finding`，不需要真的触发动作。

## Phase 4 — 保留消息与敏感数据

- retained 消息在订阅瞬间推送历史值，常含凭据、Token、位置、固件 URL、配置。
- `mosquitto_sub -t '#' -v` 开头收到的就是 retained；归纳敏感字段名。
- LWT 与 `$SYS` 里的 IP/主机名会泄露内网拓扑。

## Phase 5 — TLS 与版本漏洞

```bash
openssl s_client -connect <HOST>:8883 -servername <HOST> </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates
```

- 明文 1883 承载业务 = 传输层未加密（中间人可读写）。
- 按 broker 版本查 CVE：Mosquitto、EMQX、HiveMQ、VerneMQ、NanoMQ 都有历史认证绕过/DoS。
- 管理面（EMQX Dashboard、RabbitMQ 管理台）默认口令与未鉴权 API 一起测，方法回 `api-recon`。

## 车联网（IoV / TSP）专项

- **标识位越权**是头号问题：VIN/IMEI/deviceId 往往可预测，或能从 App/固件里提取；ACL 只认“连上了”而不认“是不是你自己的设备”，就能横向控制整个车队。
- 链路是 App → 云 → MQTT → 车机；逐跳验证设备归属，别只看 App 层。
- 配合：TSP 云 HTTP API（`api-recon`）、车机 App 逆向（`apk-reverse`，提 broker 地址/证书/主题规律）、固件分析（`plc-firmware` 的固件提取段）。

## 交付

- 每个确认问题 `report_finding`：匿名接入、弱/默认口令、跨设备越权读/写、明文传输、retained 泄露敏感数据、管理面未授权、已知 CVE。
- `insert_assets` 写入 broker（host:port、service_name=mqtt、版本）与管理面端点。
- 证据保留订阅/发布命令与 broker 响应、`$SYS` 指纹、越权判定的请求/响应；不保留真实遥测正文。

> 方法整理自 ARTEX-God 的 mqtt-iov 技能，重写为本站格式。
