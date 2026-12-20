---
name: satcom-recon
description: "SATCOM assessment on two paths: IP-reachable VSAT/satellite modem and ground-station management planes (HTTP/SNMP/SSH, default credentials, config leakage, CVEs), and passive SDR capture/demodulation of downlinks (Iridium, Inmarsat, DVB-S2 VSAT, AIS, ADS-B, ACARS). Use when the target is a satellite terminal, teleport, maritime/aviation link, or when RF exposure is part of the assessment."
phase: [recon, surface, vuln]
keywords: [SATCOM, VSAT, iDirect, Hughes, Gilat, Comtech, BGAN, Inmarsat, Iridium, SDR, RTL-SDR, DVB-S2, AIS, ADS-B, ACARS, 卫星, 卫星通信, 地面站, 调制解调器]
---

## 运行环境前提（requires）

- **路径 A（IP 管理面）**：TCP，可在 worker 内执行；`nmap` 只能用 `-sT`，SNMP 是 UDP(161)，需要直连出口。
- **路径 B（SDR 被动接收）**：**host-only**。需要 RTL-SDR/HackRF/USB 直通与天线，worker 容器里没有设备节点，`rtl_sdr` 必然失败。此路径应在宿主机（Kali/Ubuntu + SoapySDR）执行，把 IQ 结果带回面板，不要派给 agent 在容器内跑。
- 工具：路径 A 用 `snmp`、`curl`；路径 B 用 `rtl-sdr`、`gnuradio`、`inspectrum`、`satdump`、`JAERO`。



# 卫星通信（SATCOM）侦察与测试

两条互补路径：**A. IP 可达的地面设备管理面**（最接近常规渗透，收益最高）；**B. 射频下行被动捕获与解调**（需 SDR，偏暴露面/情报分析）。

## 操作纪律

- **只收不发**：卫星频段发射需要许可，上行干扰/重放/GNSS 欺骗会波及真实航空航海与应急系统。本流程不包含 TX；抗欺骗能力验证放在屏蔽室用信号模拟器，由射频专业的人做。
- **只测自己范围内的管理面**：公网上大量 VSAT 终端直接暴露，但“能扫到”不等于“可以打”，范围以任务 scope 为准。
- **内容最小化**：解出的信令用于暴露面结论；第三方私密通信正文不入证据库。
- **先校准再解目标**：用气象卫星（NOAA/METEOR）出图确认天线、增益、采样链路正常，再去解目标系统。

## 路径 A：地面设备管理面（优先）

VSAT/卫星调制解调器与地面站设备（iDirect、Hughes HN/HT、Gilat、Comtech、Newtec、BGAN/Inmarsat 终端）通常带 IP 可达管理面：

```bash
nmap -sT -p 22,23,80,161,443,8080 <MODEM_IP>
snmpwalk -v2c -c public <MODEM_IP> system 2>/dev/null | head
```

重点：

- **默认/弱口令**（admin/admin、admin/iDirect、installer 等）、未鉴权状态页、固件版本对应 CVE。
- 管理 Web 面先用 `api-recon` 摸接口，再按 Web 漏洞方法评估（鉴权绕过、命令注入、配置下载）。
- 配置备份常含卫星参数、路由、SNMP community、下一跳内网 —— 高价值信息泄露。
- 测绘数据里按 favicon/banner 指纹可批量定位暴露终端；命中的每台都要单独确认 scope。

> 链路计划与射频参数（频率、符号率、调制）在管理面就能读到，用它指导路径 B 的被动接收，不用盲扫。

## 路径 B：SDR 被动捕获与解调

硬件：RTL-SDR（L 波段可收 Iridium/Inmarsat/AIS/ADS-B，需合适 LNA/天线）、HackRF/USRP（更宽）、DVB-S/S2 卡（VSAT 下行）。软件在 Kali/Linux 下 apt/pip 可装。

### B1 — 频谱与录制

```bash
rtl_sdr -f 1626000000 -s 2048000 -g 40 iridium.iq      # 录 IQ（示例：L 波段）
# gqrx / SDR++ 可视化定频；inspectrum 看 IQ 星座与突发结构
```

### B2 — 按系统解调（被动）

| 系统 | 频段/载体 | 工具 | 能看到什么 |
|---|---|---|---|
| **Iridium** | 1616–1626 MHz | `gr-iridium` + `iridium-toolkit` | 帧/信令、部分明文页消息 |
| **Inmarsat STD-C / AERO** | L 波段 ~1.5 GHz | `scytale-C`、`JAERO` | EGC 安全网播发、ACARS-over-satellite |
| **VSAT (DVB-S/S2 下行)** | Ku/C 波段（需卫星天线+DVB 卡） | `TSDuck`、GSExtract 类 | 封装的 IP 流，明文即“卫星链路泄露” |
| **AIS** | 161.975/162.025 MHz | `AIS-catcher`、`rtl-ais` | 船舶位置/身份 |
| **ADS-B** | 1090 MHz | `dump1090` | 航空器位置/身份 |
| **ACARS** | VHF 131 MHz / 卫星 | `acarsdec`、`JAERO` | 航空文本报文 |
| **气象卫星** | 137 MHz(APT) / L(HRPT) | `SatDump` | 图像（链路校准靶子） |

### B3 — GNSS（只分析）

- 看设备是否抗欺骗、是否无条件信任 NMEA、有没有完整性监测。
- 不发射欺骗/干扰信号；授权范围内的抗欺骗验证走屏蔽室 + 信号模拟器。

## 交付

- 管理面发现（默认口令、未授权页、CVE、配置泄露）逐条 `report_finding`，`insert_assets` 写入调制解调器/地面站的 IP、服务与管理端点。
- 射频侧产出：接收到的系统清单、可解调的信令类型、是否存在明文 IP/敏感播发，标注接收条件与局限。
- 明确区分“IP 可达管理面漏洞”（可修复的常规问题）与“射频暴露面”（多为设计/加密缺失，修复在链路层）。

> 方法整理自 ARTEX-God 的 satcom-recon 技能，重写为本站格式。
