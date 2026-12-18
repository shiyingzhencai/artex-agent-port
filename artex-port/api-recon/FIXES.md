# ARTEX api-recon 脚本修复清单（移植适配）

从 ARTEX 提取的原始脚本，在本环境独立运行前需修的问题。不改原文件，修复件写进 OUTDIR（符合 skill 门禁 A「复制到 OUTDIR 再改」纪律）。

## 1. harvest_static.py — TLS 校验（默认开启；自签靶场可设 RECON_INSECURE_TLS=1）

**位置**：源码 L22
```python
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
```
**说明**：skill 原文要求"默认保持 TLS 证书校验"；脚本默认校验 TLS，自签/内网靶场可设 `RECON_INSECURE_TLS=1` 跳过。
**修复**：公网 HTTPS 目标改为默认校验：
```python
CTX = ssl.create_default_context()
```
自签证书场景按 skill 要求配置受信任 CA，**不要**关校验。
**说明**：对 http:// 目标无影响；自签证书场景按 skill 要求配置受信任 CA，或显式设 RECON_INSECURE_TLS=1。

## 2. harvest_static.py / spider_mpa.py — 无 --help

**问题**：`usage: xxx <BASE_URL> <OUTDIR>` 直接报错退出，不支持 `-h`。
**修复**：非阻塞，agent 直接按 Usage 传参即可。

## 3. runtime_harvest.js / preload.js — 需 Node 依赖

**位置**：`scripts/package.json`（puppeteer-core ^23.11.1）
**修复**：OUTDIR 下 `npm ci`，并设 `config.chromium` 为本机 Chromium 路径。
**本轮靶场影响**：MPA 目标 + 无浏览器环境时走 Phase 5 coverage 缺口登记，不阻塞静态侦察。

## 4. 写回工具映射（skill → 纯文件）

ARTEX 原 skill 用 `insert_assets` / `record_fact` / `report_finding` 写入 Go 后端图。本移植版改为文件：
```
insert_assets  → <OUTDIR>/assets.jsonl
record_fact    → <OUTDIR>/facts.jsonl
report_finding → <OUTDIR>/findings.jsonl（本 skill 只做侦察，通常不产生）
```
字段沿用 ARTEX site_map.json 结构，附加 `ts` 字段。

## 来源

- ARTEX：https://github.com/Autumn-27/ARTEX（skill 源自 usestrix/strix, Apache-2.0）
- 移植范围：仅 skills/api-recon/ 全套（SKILL.md + reference.md + scripts/）
- 许可：保留上游 NOTICE，本移植仅摘方法+脚本，未包含 Go 编排层
