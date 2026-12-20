---
name: iot-protocols
description: "IoT and OT protocol assessment beyond HTTP: CoAP, Modbus/BACnet/DNP3, BLE, Zigbee/802.15.4, UPnP/SSDP, mDNS/DNS-SD and AMQP. Per-protocol discovery, enumeration, authentication and authorization testing, plus firmware hand-off. Use when a scan shows non-HTTP device ports, or the target is an embedded/IoT/ICS estate rather than a plain web app."
phase: [recon, surface, vuln, exploit]
keywords: [IoT, OT, ICS, CoAP, Modbus, BACnet, DNP3, BLE, Bluetooth, GATT, Zigbee, 802.15.4, UPnP, SSDP, mDNS, DNS-SD, AMQP, RabbitMQ, 工控, 物联网, 蓝牙, 固件, 设备]
---

## 运行环境前提（requires）

- 网络：**TCP + UDP**。CoAP(5683/udp)、BACnet(47808/udp)、SSDP/mDNS(1900/5353 udp) 走 UDP；任务的 SOCKS 代理只转发 TCP CONNECT，UDP 需要 worker 有直连出口（`EGRESS_MODE=off` 或放行 UDP 的环境）。
- 工具：`mosquitto-clients`、`libcoap3-bin`(`coap-client`)、`mbtget`、`avahi-utils`、`snmp`、`python3-pymodbus`。装不上时不要硬跑，改用 `nc -u` + 手工报文并标注「工具缺失」。
- **worker 里的 `nmap` 是 TCP connect 包装器**：只接受 `-sT` 和端口/`-p`，`-sU`、`-sV`、`-sC`、`--script` 会被直接拒绝。服务识别用协议原生客户端（`coap-client`、`mbtget`、`snmpwalk`）而不是 NSE。
- 硬件：BLE 需要蓝牙适配器，Zigbee/802.15.4 需要 KillerBee 类硬件；worker 容器内没有，相关小节只作为「有硬件时」的清单。



# IoT / OT 协议测试速查

Web 之外，IoT/OT 设备暴露大量非 HTTP 协议。本 skill 按协议给出发现、枚举、鉴权与越权判定的做法。MQTT 与车联网单列在 `mqtt-iov`，卫星链路面在 `satcom-recon`。

## 操作纪律（先读，能省一次事故）

- **只读优先**：Modbus/BACnet/DNP3 的写功能码（05/06/0F/10、写优先级、直接控制）会驱动阀门、电机、PLC 输出。默认只做 discover / read coils / read registers；“可未授权写”本身就是要上报的结论，不需要真的写。
- **写权限怎么证明**：在隔离测试 PLC/仿真器上验证一次，生产设备只做到“功能码可达且未被拒”的判定，并在证据里写清没执行写操作。
- **低算力设备**：小字典、低速探测。爆破把嵌入式 broker/HTTP 打挂是常态。
- **被动优先**：SSDP/mDNS/BLE 广播本来就是公开的，先听再看，比主动扫更快也更安静。

## 端口速查

| 协议 | 端口 | 说明 |
|---|---|---|
| CoAP | 5683/udp（5684 DTLS） | 受限设备 REST-like |
| Modbus | 502/tcp | 工控，最常见 |
| BACnet | 47808/udp | 楼宇自控 |
| DNP3 | 20000/tcp | 电力/水务 |
| UPnP/SSDP | 1900/udp | 发现；也是反射放大面 |
| mDNS/DNS-SD | 5353/udp | 局域网服务发现 |
| AMQP | 5672/tcp（RabbitMQ 管理 15672） | 消息队列 |
| BLE | — | 需蓝牙适配器 |
| Zigbee/802.15.4 | — | 需 KillerBee 类硬件 |

一轮基线：

```bash
nmap -sT -p 5683,1900,5353,47808 <HOST>
nmap -sT -p 502,20000,5672,15672 <HOST>
```

## CoAP（5683/udp）

```bash
coap-client -m get coap://<HOST>/.well-known/core      # 资源发现（核心入口）
nmap -sU -p 5683 --script coap-resources <HOST>
```

- 枚举 `/.well-known/core` 的资源，逐个 GET 读值，记录哪些资源不需要认证。
- DTLS（5684）：是否强制、是否接受无证书/自签证书、PSK 是否可猜。
- PUT/POST/DELETE 只做权限判定（看是否 4.01/4.05 被拒），不改设备状态。

## Modbus（502/tcp，只读）

```bash
nmap -p 502 --script modbus-discover <HOST>            # unit id / 设备标识
mbtget -r3 -a 0 -n 10 <HOST>                           # 读 holding registers
mbtget -r1 -a 0 -n 16 <HOST>                           # 读 coils
```

- Modbus 无内建认证：可达即可读，这本身常是暴露面结论。
- 记录 unit id 范围、寄存器里出现的型号/版本/字符串（固件线索）。
- 写功能码只在隔离测试设备上验证。

## BACnet（47808/udp）

```bash
nmap -sU -p 47808 --script bacnet-info <HOST>
```

- 读 device object、object-list、present-value；关注未认证可读的 occupancy/setpoint。
- 写优先级（WriteProperty / priority array）属控制操作，仅在隔离环境验证。

## DNP3（20000/tcp）

```bash
nmap -sT -p 20000 <HOST>
# 用 dnp3 工具做 integrity poll（只读类）
```

- 关注：是否启用 secure authentication（SAv5）、 outstations 是否直接暴露公网。

## BLE（需蓝牙适配器）

```bash
bluetoothctl scan on
gatttool -b <MAC> --primary
gatttool -b <MAC> --characteristics
gatttool -b <MAC> --char-read -a <handle>
```

- 关注 Just-Works 配对（无 MITM 保护）、明文可读写的敏感特征、可重放的开锁/配网指令。
- 进阶：`bettercap` BLE 模块、nRF Connect、btlejack（连接劫持/嗅探）。

## Zigbee / 802.15.4（需 KillerBee）

```bash
zbstumbler                       # 扫信道/网络
zbdump -f 15 -w capture.pcap     # 抓指定信道
```

- 关注默认/泄露的 Trust Center Link Key（经典 `ZigBeeAlliance09`）、明文入网、可重放开关指令。

## UPnP / SSDP（1900/udp）

```bash
nmap -sU -p 1900 --script upnp-info <HOST>
upnpc -l
```

- 关注：未授权添加端口映射（内网穿透）、设备描述 XML 泄露型号/序列号、SSDP 反射放大面。

## mDNS / DNS-SD（5353/udp）

```bash
avahi-browse -a -t
nmap -sU -p 5353 --script dns-service-discovery <HOST>
```

- 一次就能摸清局域网里的打印机、NAS、摄像头、智能家居、Chromecast 及其主机名/端口，作为后续定向测试的地图。

## AMQP（5672 / RabbitMQ 15672）

```bash
nmap -p 5672 --script amqp-info <HOST>
curl -s -u guest:guest http://<HOST>:15672/api/overview | head
```

- 管理台默认口令、未鉴权 `/api/overview`、vhost 权限过宽都是常见问题。

## 固件与硬件（有样机/固件时）

- `binwalk -eM firmware.bin`、firmware-mod-kit，找硬编码凭据、证书、私钥、升级地址、broker/API 地址。
- UART/JTAG/SPI Flash 调试口需物理接触；拿到 shell 后按 `linux-privesc` 走。
- 固件里提取到的 broker 地址/主题规律回喂 `mqtt-iov`，API 回喂 `api-recon`，二进制保护回喂 `reverse-workflow`。

## 交付

- 每个确认问题 `report_finding`：未认证可达、默认/泄露密钥、明文传输、可未授权写（OT）、可未授权改端口映射（UPnP）、管理台默认口令、固件硬编码凭据。
- `insert_assets` 写入服务/设备资产（协议、端口、型号、固件版本）。
- OT 相关发现注明“仅做权限判定、未执行写操作”，并给修复建议（加认证、网络隔离、禁用默认账户/密钥）。

> 端口与协议方法整理自 ARTEX-God 的 iot-protocols 技能，重写为本站格式。
