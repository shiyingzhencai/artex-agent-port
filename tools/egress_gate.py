#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""机械 egress 闸：把「代理池纪律」从提示词约定改成宿主强制 + fail-closed。

本闸是本机 forward 代理（默认 127.0.0.1:18080，只绑回环），客户端把
HTTP_PROXY/HTTPS_PROXY/ALL_PROXY 指过来即可被托管：

  * 非白名单目标：一律经池转发（SOCKS5 / HTTP 代理，凭据从 http_test.json 读），
    每目标最多尝试 N 次（默认 3 次，每次重建上游连接并逐次记结果），耗尽后以
    502/504 拒绝客户端，**绝不回落直连**。
  * 白名单目标（回环/私网 + --allow 追加项）：直连，不消耗池。
  * 池不可用/配置被关：非白名单目标直接拒绝（fail-closed），不是直连。
  * 每请求追加一行 JSONL 自证（tier/mode/proxy/target/status/attempts/ts/逐次尝试）。

自证行格式对齐（不新创）：
  - 出网档位自洽矩阵见包 README 的 EGRESS_GATE 一节；
  - workspace\\tools\\http_test.py 的 egress_attestation_line()（EGRESS_TIERS/EGRESS_MODES/
    EGRESS_TIER_PROXY_MODE，L518-L653）；
  - workspace\\tools\\verify_egress.py 的判据（tier∈B1..B5、mode∈pool/vps/direct、
    proxy=host:port|none 且不得带凭据、B1↔direct / B2,B3↔pool / B4↔vps、B5 不得出现）。

因此 JSONL 里的 `egress_line` 字段是那条**合法**的规范行（可原样喂 verify_egress.py），
`egress` 字段是规范前缀 + target/status/attempts/ts 的扩展形式。被本闸拦下（未发出任何
请求）时没有规范行可言（B1..B5 无「blocked」档，且规则第 9 条要求「未发出请求就没有自证行」），
故 `egress_line` 为空串、`tier=BLOCKED mode=none`，只用扩展形式记录拦截原因；详见 README/报告。

档位映射（由上游 scheme 确定性推导，调用方无法声明）：
  白名单直连 → tier=B1 mode=direct proxy=none
  scheme=socks5/socks5h → tier=B2 mode=pool proxy=<host:port>   （脏池 rotate）
  scheme=http/https     → tier=B4 mode=vps  proxy=<host:port>   （经代理的固定出口）
  拦截/池不可用 → tier=BLOCKED mode=none proxy=none              （不发请求，无规范行）

凭据纪律：user/pass 只在本进程内参与握手；日志、自证行、异常文本一律不含凭据，
代理出口只以 host:port 落盘（proxy_host_port，同 http_test.py L529 口径）。

仅标准库；不 import http_test.py（它依赖 httpx，会破坏「纯标准库」约束），
配置解析/build_proxy_url/proxy_host_port 为等价重写，语义对齐其 L183/L201/L244/L311/L362/L529。
"""

import argparse
import datetime
import errno
import ipaddress
import json
import os
import re
import select
import socket
import socketserver
import sys
import threading
import urllib.parse

import egress_profiles as eprof


DEFAULT_PORT = 18080
DEFAULT_RETRIES = 3
MIN_RETRIES = 3
DEFAULT_TIMEOUT = 15.0
CONNECT_TIMEOUT = 300.0   # 1.51.4：宿主 ICP 桥/真实 Chrome 查询首包可达 1-3 分钟；放宽全局 CONNECT 首包等待
MAX_HEAD_BYTES = 128 * 1024

# 与 http_test.py L526 同源：未显式声明档位时的默认档（B2 脏池 rotate）。
DEFAULT_TIER_SRC = "default"
TIER_DIRECT = "B1"
TIER_POOL = "B2"
TIER_VPS = "B4"
TIER_BLOCKED = "BLOCKED"

SOCKS5_REP = {
    0x00: "succeeded",
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}

HOP_BY_HOP = {
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class GateError(Exception):
    """闸内可预期的失败（配置/上游/协议），消息保证不含凭据。"""


# ==================== 配置解析（对齐 http_test.py L183/L201/L234/L244/L311/L362） ====================


def expand_config_value(value) -> str:
    """展开配置字面量里的环境变量（同 http_test.py L234）。"""
    if value is None:
        return ""
    return os.path.expandvars(str(value)).strip()


def has_url_scheme(value: str) -> bool:
    return "://" in (value or "")


def default_config_path() -> str:
    """单一配置源，同 http_test.py L201（HTTP_TEST_CONFIG 可覆盖）。"""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    return os.environ.get("HTTP_TEST_CONFIG", os.path.join(root, "config", "http_test.json"))


def build_proxy_url(tunnel: str, scheme: str = "http", username: str = "", password: str = "") -> str:
    """拼代理 URL（等价 http_test.py L244）。返回值含凭据，只在本进程内流转。"""
    tunnel = expand_config_value(tunnel)
    if not tunnel:
        return ""
    if has_url_scheme(tunnel):
        return tunnel
    scheme = expand_config_value(scheme) or "http"
    username = expand_config_value(username)
    password = expand_config_value(password)
    auth = ""
    if username:
        auth = urllib.parse.quote(username, safe="")
        if password:
            auth = "%s:%s" % (auth, urllib.parse.quote(password, safe=""))
        auth = "%s@" % auth
    return "%s://%s%s/" % (scheme, auth, tunnel)


def proxy_host_port(proxy_url: str) -> str:
    """代理串 → 无凭据的 host:port（等价 http_test.py L529）。凭据在此处被剥掉。"""
    value = (proxy_url or "").strip()
    if not value:
        return ""
    candidate = value if "://" in value else "//" + value
    try:
        parts = urllib.parse.urlsplit(candidate)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    return "%s:%s" % (host, port) if port else host


def resolve_config_proxy_pool(config, config_path: str):
    """等价 http_test.py L311：仅 mode=pool 时返回 (列表, 策略)。"""
    raw_proxy = config.get("proxy", "")
    if not isinstance(raw_proxy, dict):
        return [], "single"
    if str(raw_proxy.get("enabled", True)).strip().lower() in ("false", "0", "no", "off"):
        return [], "single"
    if str(raw_proxy.get("mode", "")).strip().lower() != "pool":
        return [], "single"

    pool = raw_proxy.get("pool", {})
    if not isinstance(pool, dict):
        pool = {}
    source = pool or raw_proxy
    scheme = expand_config_value(source.get("scheme") or raw_proxy.get("scheme")) or "http"
    username = expand_config_value(
        source.get("username") or source.get("user") or raw_proxy.get("username") or raw_proxy.get("user")
    )
    password = expand_config_value(
        source.get("password") or source.get("pwd") or raw_proxy.get("password") or raw_proxy.get("pwd")
    )
    strategy = (expand_config_value(source.get("strategy")) or "random").lower()
    if strategy not in ("round_robin", "random"):
        strategy = "random"

    items = []
    raw_items = source.get("items") or raw_proxy.get("items") or []
    if isinstance(raw_items, list):
        items.extend(raw_items)
    elif isinstance(raw_items, str):
        items.extend(part.strip() for part in raw_items.split(",") if part.strip())

    file_path = source.get("file") or raw_proxy.get("file")
    if file_path:
        base_dir = os.path.dirname(os.path.abspath(config_path)) if config_path else os.getcwd()
        expanded = os.path.expanduser(os.path.expandvars(expand_config_value(file_path)))
        if not os.path.isabs(expanded) and base_dir:
            expanded = os.path.join(base_dir, expanded)
        if os.path.isfile(expanded):
            with open(expanded, "r", encoding="utf-8-sig") as fh:
                items.extend(ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#"))

    proxies = []
    for item in items:
        if isinstance(item, str):
            value = expand_config_value(item)
            if not value:
                continue
            proxies.append(value if has_url_scheme(value) else build_proxy_url(value, scheme, username, password))
        elif isinstance(item, dict):
            if str(item.get("enabled", True)).strip().lower() in ("false", "0", "no", "off"):
                continue
            url = item.get("url") or item.get("all") or item.get("http") or item.get("https")
            if url:
                proxies.append(expand_config_value(url))
                continue
            item_scheme = expand_config_value(item.get("scheme")) or scheme
            tunnel = expand_config_value(item.get("tunnel") or item.get("host"))
            port = expand_config_value(item.get("port"))
            if tunnel and port and ":" not in tunnel:
                tunnel = "%s:%s" % (tunnel, port)
            proxies.append(
                build_proxy_url(
                    tunnel,
                    item_scheme,
                    expand_config_value(item.get("username") or item.get("user")) or username,
                    expand_config_value(item.get("password") or item.get("pwd")) or password,
                )
            )
    return [p for p in proxies if p], strategy


def resolve_config_proxy(config) -> str:
    """等价 http_test.py L362：单条代理（含凭据）。"""
    raw_proxy = config.get("proxy", "")
    if isinstance(raw_proxy, str):
        return expand_config_value(raw_proxy)
    if isinstance(raw_proxy, dict):
        if str(raw_proxy.get("enabled", True)).strip().lower() in ("false", "0", "no", "off"):
            return ""
        if str(raw_proxy.get("mode", "")).strip().lower() == "pool":
            return ""
        url = raw_proxy.get("url") or raw_proxy.get("all") or raw_proxy.get("http") or raw_proxy.get("https")
        if url:
            return expand_config_value(url)
        tunnel = expand_config_value(raw_proxy.get("tunnel") or raw_proxy.get("host"))
        port = expand_config_value(raw_proxy.get("port"))
        if tunnel and port and ":" not in tunnel:
            tunnel = "%s:%s" % (tunnel, port)
        if not tunnel:
            return ""
        return build_proxy_url(
            tunnel,
            expand_config_value(raw_proxy.get("scheme")) or "http",
            expand_config_value(raw_proxy.get("username") or raw_proxy.get("user")),
            expand_config_value(raw_proxy.get("password") or raw_proxy.get("pwd")),
        )
    return ""


def load_upstream(config_path: str):
    """解析出上游池候选列表；返回 (proxy_urls, strategy, 诊断文本)。"""
    if not config_path:
        return [], "single", "未指定配置路径"
    path = os.path.abspath(os.path.expanduser(config_path))
    if not os.path.isfile(path):
        return [], "single", "配置文件不存在: %s" % path
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            config = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return [], "single", "配置读取失败: %s" % exc
    if not isinstance(config, dict):
        return [], "single", "配置顶层不是 JSON 对象"

    pool, strategy = resolve_config_proxy_pool(config, path)
    if pool:
        return pool, strategy, "pool(%d 条)" % len(pool)
    single = resolve_config_proxy(config)
    if single:
        return [single], "single", "single"
    return [], "single", "配置未启用代理或为空（fail-closed）"


def split_proxy_url(proxy_url: str):
    """代理 URL → (scheme, host, port, username, password)；全部可能为空串。"""
    candidate = proxy_url if has_url_scheme(proxy_url) else "//" + proxy_url
    parts = urllib.parse.urlsplit(candidate)
    scheme = (parts.scheme or "http").lower()
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        port = None
    username = urllib.parse.unquote(parts.username or "")
    password = urllib.parse.unquote(parts.password or "")
    if not port:
        port = 1080 if scheme.startswith("socks") else 8080
    return scheme, host, port, username, password


# ==================== 白名单 ====================


def parse_allow_entry(entry: str) -> str:
    value = (entry or "").strip().lower()
    if value.startswith("."):
        value = value[1:]
    return value


def _ip_is_direct(ip) -> bool:
    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or (ip.version == 6 and ip.ipv4_mapped is not None and _ip_is_direct(ip.ipv4_mapped))
    )


def target_is_direct(host: str, allow_entries) -> bool:
    """目标是否走直连白名单：回环/私网字面量 + localhost + --allow 显式项。

    只对**字面 IP** 与 localhost 判直连；普通域名不在此处做本地解析（避免泄漏 DNS 与
    「域名解析到内网就自动直连」这类静默降级）。
    """
    host = (host or "").strip().lower().strip("[]")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        if _ip_is_direct(ipaddress.ip_address(host)):
            return True
    except ValueError:
        pass
    for entry in allow_entries:
        if not entry:
            continue
        if host == entry or host.endswith("." + entry):
            return True
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        try:
            if ipaddress.ip_address(host) in network:
                return True
        except ValueError:
            continue
    return False


# ==================== 上游连接（每次尝试都重建） ====================


def _recv_exact(sock, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise GateError("上游在握手途中关闭连接（已收 %d/%d 字节）" % (len(data), count))
        data += chunk
    return data


def _socks5_address(host: str, port: int):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna") if any(ord(c) > 127 for c in host) else host.encode("ascii", "replace")
        if len(raw) > 255:
            raise GateError("目标域名过长，SOCKS5 无法承载")
        return b"\x03" + bytes([len(raw)]) + raw, port
    if ip.version == 4:
        return b"\x01" + ip.packed, port
    return b"\x04" + ip.packed, port


def socks5_connect(proxy_url: str, host: str, port: int, timeout: float) -> socket.socket:
    """经 SOCKS5 建到 target 的连接（RFC1928 + RFC1929 用户名口令认证）。"""
    scheme, phost, pport, username, password = split_proxy_url(proxy_url)
    if not phost:
        raise GateError("SOCKS5 代理串缺少 host")
    try:
        sock = socket.create_connection((phost, pport), timeout=timeout)
    except OSError as exc:
        raise GateError("连接 SOCKS5 代理 %s:%d 失败: %s" % (phost, pport, exc.strerror or exc))
    try:
        sock.settimeout(timeout)
        methods = [0x00, 0x02] if username else [0x00]
        sock.sendall(bytes([0x05, len(methods)]) + bytes(methods))
        resp = _recv_exact(sock, 2)
        if resp[0] != 0x05:
            raise GateError("SOCKS5 协商失败：版本字节 = %d" % resp[0])
        method = resp[1]
        if method == 0x02:
            ub = username.encode("utf-8")
            pb = password.encode("utf-8")
            if len(ub) > 255 or len(pb) > 255:
                raise GateError("SOCKS5 凭据过长")
            sock.sendall(bytes([0x01, len(ub)]) + ub + bytes([len(pb)]) + pb)
            auth = _recv_exact(sock, 2)
            if auth[1] != 0x00:
                raise GateError("SOCKS5 用户名口令认证被拒（status=%d）" % auth[1])
        elif method != 0x00:
            raise GateError("SOCKS5 服务端要求无可用的认证方式（method=%d）" % method)

        addr, _ = _socks5_address(host, port)
        sock.sendall(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
        head = _recv_exact(sock, 4)
        if head[1] != 0x00:
            raise GateError(
                "SOCKS5 CONNECT 被拒：REP=%d (%s)" % (head[1], SOCKS5_REP.get(head[1], "unknown"))
            )
        atyp = head[3]
        if atyp == 0x01:
            _recv_exact(sock, 4)
        elif atyp == 0x04:
            _recv_exact(sock, 16)
        elif atyp == 0x03:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        else:
            raise GateError("SOCKS5 应答地址类型非法: %d" % atyp)
        _recv_exact(sock, 2)
        return sock
    except GateError:
        sock.close()
        raise
    except OSError as exc:
        sock.close()
        raise GateError("SOCKS5 握手 I/O 失败: %s" % (exc.strerror or exc))


def http_proxy_connect(proxy_url: str, host: str, port: int, timeout: float) -> socket.socket:
    """经上游 HTTP 代理用 CONNECT 建立到 target 的隧道。"""
    scheme, phost, pport, username, password = split_proxy_url(proxy_url)
    try:
        sock = socket.create_connection((phost, pport), timeout=timeout)
    except OSError as exc:
        raise GateError("连接 HTTP 代理 %s:%d 失败: %s" % (phost, pport, exc.strerror or exc))
    try:
        sock.settimeout(timeout)
        target = "%s:%d" % (host, port)
        head = ["CONNECT %s HTTP/1.1" % target, "Host: %s" % target, "Proxy-Connection: keep-alive"]
        if username:
            import base64

            token = base64.b64encode(("%s:%s" % (username, password)).encode("utf-8")).decode("ascii")
            head.append("Proxy-Authorization: Basic %s" % token)
        sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise GateError("HTTP 代理在建隧道时关闭连接")
            buf += chunk
            if len(buf) > MAX_HEAD_BYTES:
                raise GateError("HTTP 代理应答头超长")
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status_line)
        if not m:
            raise GateError("HTTP 代理应答不是状态行: %r" % status_line[:80])
        code = int(m.group(1))
        if code != 200:
            raise GateError("HTTP 代理 CONNECT 被拒：%d %s" % (code, status_line[:80]))
        return sock
    except GateError:
        sock.close()
        raise
    except OSError as exc:
        sock.close()
        raise GateError("HTTP 代理握手 I/O 失败: %s" % (exc.strerror or exc))


def open_upstream_direct(host: str, port: int, timeout: float) -> socket.socket:
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise GateError("直连 %s:%d 失败: %s" % (host, port, exc.strerror or exc))


def open_upstream(proxy_url: str, host: str, port: int, timeout: float) -> socket.socket:
    scheme = split_proxy_url(proxy_url)[0]
    if scheme.startswith("socks"):
        return socks5_connect(proxy_url, host, port, timeout)
    return http_proxy_connect(proxy_url, host, port, timeout)


def tier_for_proxy(proxy_url: str) -> str:
    """档位由上游 scheme 确定性推导（B2 池 / B4 经代理固定出口），调用方无法声明。"""
    scheme = split_proxy_url(proxy_url)[0]
    return TIER_POOL if scheme.startswith("socks") else TIER_VPS


def mode_for_tier(tier: str) -> str:
    return {TIER_DIRECT: "direct", TIER_POOL: "pool", TIER_VPS: "vps", TIER_BLOCKED: "none"}[tier]


# ==================== 自证行 ====================


def canonical_egress_line(tier: str, src: str, mode: str, proxy: str) -> str:
    """规范 EGRESS 行（verify_egress.py 可直接判定）。拦截档没有规范行，返回空串。"""
    if tier == TIER_BLOCKED:
        return ""
    return "EGRESS tier=%s src=%s mode=%s proxy=%s" % (tier, src, mode, proxy or "none")


def extended_egress_line(tier: str, src: str, mode: str, proxy: str, target: str, status: str,
                         attempts: int, ts: str) -> str:
    """规范前缀 + 扩展字段。拦截档按委派口径记 tier=BLOCKED mode=none。"""
    prefix = "EGRESS tier=%s mode=%s proxy=%s" % (tier, mode, proxy or "none")
    if tier != TIER_BLOCKED:
        prefix = "EGRESS tier=%s src=%s mode=%s proxy=%s" % (tier, src, mode, proxy or "none")
    return "%s target=%s status=%s attempts=%d ts=%s" % (prefix, target, status, attempts, ts)


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


class AuditLog:
    """JSONL 自证落盘（进程内加锁，逐行 flush）。"""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)

    def write(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")


# ==================== 闸本体 ====================


class GateState:
    def __init__(self, args):
        self.args = args
        self.profile = str(getattr(args, "egress_profile", "") or "").strip()
        self.profile_kind = ""
        self.port = int(getattr(args, "port", DEFAULT_PORT))
        self.audit_path = getattr(args, "audit", "")
        self.allow = [parse_allow_entry(item) for item in (args.allow or []) if parse_allow_entry(item)]
        self.audit = AuditLog(args.audit)
        self.proxies, self.strategy, self.diag = load_upstream(args.config)
        if self.profile:
            try:
                config = eprof.load_json_config(args.config)
                info = eprof.resolve_profile(config, args.config, self.profile)
            except eprof.ProfileError as exc:
                raise GateError("egress profile %s 不可用: %s" % (self.profile, exc))
            self.profile_kind = info["kind"]
            if self.profile_kind == "direct":
                self.proxies = []
                self.strategy = "direct"
                self.diag = "profile direct"
            elif self.profile_kind == "proxy":
                self.proxies = [info["proxy"]]
                self.strategy = "single"
                self.diag = "profile proxy"
            else:
                self.diag = "profile pool(%d)" % len(self.proxies)
        self.retries = max(MIN_RETRIES, int(args.retries))
        self.timeout = float(args.timeout)
        self.tier_src = DEFAULT_TIER_SRC
        self._pool_lock = threading.Lock()
        self._pool_index = 0

    def next_proxy(self):
        """轮换取一条池代理；返回 (proxy_url, 序号)；池空返回 ("", 0)。"""
        if not self.proxies:
            return "", 0
        with self._pool_lock:
            index = self._pool_index % len(self.proxies)
            self._pool_index += 1
        return self.proxies[index], index

    def proxy_label(self, proxy_url: str) -> str:
        return proxy_host_port(proxy_url) or "none"

    def record(self, kind, target, tier, mode, proxy, status, attempts, attempt_log, note="") -> None:
        # 防御性剥凭据：调用方若误传完整代理 URL（shape: scheme://user:pass@host:port），
        # 在这里被削成 host:port。自证行**绝不能**出现 user:pass —— 这是唯一的落盘出口。
        proxy_value = self.proxy_label(proxy) if proxy else "none"
        ts = now_iso()
        self.audit.write(
            {
                "ts": ts,
                "kind": kind,
                "target": target,
                "tier": tier,
                "src": self.tier_src,
                "mode": mode,
                "proxy": proxy_value,
                "status": str(status),
                "attempts": attempts,
                "attempt_log": attempt_log,
                "egress_line": canonical_egress_line(tier, self.tier_src, mode, proxy_value),
                "egress": extended_egress_line(
                    tier, self.tier_src, mode, proxy_value, target, str(status), attempts, ts
                ),
                "note": note,
            }
        )


class GateHandler(socketserver.BaseRequestHandler):
    state: GateState = None  # 由 serve() 注入

    def setup(self):
        self.buf = b""
        self.conn = self.request
        self.conn.settimeout(self.state.timeout)

    # ---------- 读取 ----------

    def _read_line(self) -> str:
        while b"\n" not in self.buf:
            if len(self.buf) > MAX_HEAD_BYTES:
                raise GateError("请求头超长")
            chunk = self.conn.recv(65536)
            if not chunk:
                return ""
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line.rstrip(b"\r").decode("latin-1")

    def _read_head(self):
        request_line = self._read_line()
        if not request_line:
            return "", []
        headers = []
        while True:
            line = self._read_line()
            if not line:
                break
            if ":" not in line:
                raise GateError("请求头不是 key: value 形态: %r" % line[:80])
            key, value = line.split(":", 1)
            headers.append((key.strip(), value.strip()))
        return request_line, headers

    # ---------- 主流程 ----------

    def handle(self):
        try:
            request_line, headers = self._read_head()
            if not request_line:
                return
            parts = request_line.split()
            if len(parts) < 3:
                raise GateError("请求行不是 METHOD TARGET VERSION 形态: %r" % request_line[:80])
            method, raw_target, version = parts[0].upper(), parts[1], parts[2]
            if method == "GET" and eprof.GATE_INFO_PATH in raw_target:
                # 身份探针：供 http_test / egress_gate_run 确认端口上跑的是哪个 profile 的闸（不含凭据）。
                info = {"ok": True, "purpose": "egress_gate", "profile": self.state.profile,
                        "port": self.state.port, "audit": os.path.abspath(self.state.audit_path)}
                body = json.dumps(info, ensure_ascii=False).encode("utf-8")
                head = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body))
                self.conn.sendall(head.encode("latin-1") + body)
                return
            if method == "CONNECT":
                self.handle_connect(raw_target)
            else:
                self.handle_forward(method, raw_target, version, headers)
        except GateError as exc:
            self.safe_reply(502, "gate error: %s" % exc)
        except OSError:
            pass
        except Exception as exc:  # noqa: BLE001 - 闸必须永不因单请求崩溃
            self.safe_reply(502, "gate internal error: %s" % type(exc).__name__)

    def parse_host_port(self, raw: str, default_port: int):
        value = raw.strip()
        if value.startswith("["):
            end = value.find("]")
            host = value[1:end]
            rest = value[end + 1:]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
            return host, port
        if ":" in value:
            host, _, port_text = value.rpartition(":")
            if port_text.isdigit():
                return host, int(port_text)
        return value, default_port

    def route(self, host: str, port: int):
        """返回 (tier, mode, proxy_url)；proxy_url 为空即直连。

        命名出口（profile）模式下**不走私网自动直连**（内网 IP 段会重复，出口由名字定，
        不能按目标 IP 判）：direct 全直连；proxy/pool 全走上游。无 profile 时保持旧行为。
        """
        if self.state.profile:
            if self.state.profile_kind == "direct":
                return TIER_DIRECT, "direct", ""
            if not self.state.proxies:
                return TIER_BLOCKED, "none", ""
            proxy_url, _ = self.state.next_proxy()
            tier = tier_for_proxy(proxy_url)
            return tier, mode_for_tier(tier), proxy_url
        if target_is_direct(host, self.state.allow):
            return TIER_DIRECT, "direct", ""
        if not self.state.proxies:
            return TIER_BLOCKED, "none", ""
        proxy_url, _ = self.state.next_proxy()
        return tier_for_proxy(proxy_url), mode_for_tier(tier_for_proxy(proxy_url)), proxy_url

    def handle_connect(self, raw_target: str):
        host, port = self.parse_host_port(raw_target, 443)
        target = "%s:%d" % (host, port)
        tier, mode, proxy_url = self.route(host, port)

        if tier == TIER_BLOCKED:
            self.state.record(
                "CONNECT", target, tier, mode, "none", "blocked", 0, [],
                note="池不可用（%s），非白名单目标 fail-closed 拒绝，未发出请求" % self.state.diag,
            )
            self.safe_reply(502, "egress gate: 上游池不可用，拒绝直连（fail-closed）")
            return

        upstream, attempts, log, failure = self.dial(tier, proxy_url, host, port)
        if upstream is None:
            status = "504" if "超时" in failure else "502"
            self.state.record("CONNECT", target, tier, mode, proxy_url, "fail", attempts, log, note=failure)
            self.safe_reply(int(status), "egress gate: %s（已尝试 %d 次，不回落直连）" % (failure, attempts))
            return

        self.state.record("CONNECT", target, tier, mode, proxy_url, "200", attempts, log)
        try:
            self.conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            upstream.close()
            return
        if self.buf:
            try:
                upstream.sendall(self.buf)
            except OSError:
                pass
            self.buf = b""
        self.relay(upstream)

    def dial(self, tier: str, proxy_url: str, host: str, port: int):
        """按档位建上游连接；失败重试到耗尽。返回 (socket|None, attempts, log, 失败原因)。"""
        log = []
        attempts = 0
        failure = ""
        if tier == TIER_DIRECT:
            attempts = 1
            try:
                sock = open_upstream_direct(host, port, self.state.timeout)
                log.append({"n": 1, "result": "ok", "route": "direct"})
                return sock, attempts, log, ""
            except GateError as exc:
                failure = str(exc)
                log.append({"n": 1, "result": "fail", "route": "direct", "reason": failure})
                return None, attempts, log, failure

        for index in range(self.state.retries):
            attempts = index + 1
            used = proxy_url
            if self.state.proxies and len(self.state.proxies) > 1:
                used, pool_index = self.state.next_proxy()
            label = self.state.proxy_label(used)
            try:
                sock = open_upstream(used, host, port, self.state.timeout)
                log.append({"n": attempts, "result": "ok", "route": mode_for_tier(tier), "proxy": label})
                return sock, attempts, log, ""
            except GateError as exc:
                failure = str(exc)
                log.append({"n": attempts, "result": "fail", "route": mode_for_tier(tier),
                            "proxy": label, "reason": failure})
        return None, attempts, log, failure

    def handle_forward(self, method: str, raw_target: str, version: str, headers):
        if raw_target.lower().startswith("http://") or raw_target.lower().startswith("https://"):
            parts = urllib.parse.urlsplit(raw_target)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
        else:
            host_header = ""
            for key, value in headers:
                if key.lower() == "host":
                    host_header = value
                    break
            if not host_header:
                raise GateError("既非绝对 URI 又没有 Host 头，无法定位目标")
            host, port = self.parse_host_port(host_header, 80)
            path = raw_target
        if not host:
            raise GateError("目标 host 为空")

        target = "%s:%d" % (host, port)
        tier, mode, proxy_url = self.route(host, port)

        if tier == TIER_BLOCKED:
            self.state.record("HTTP", target, tier, mode, "none", "blocked", 0, [],
                              note="池不可用（%s），非白名单目标 fail-closed 拒绝" % self.state.diag)
            self.safe_reply(502, "egress gate: 上游池不可用，拒绝直连（fail-closed）")
            return

        upstream, attempts, log, failure = self.dial(tier, proxy_url, host, port)
        if upstream is None:
            status = 504 if "超时" in failure else 502
            self.state.record("HTTP", target, tier, mode, proxy_url, "fail", attempts, log, note=failure)
            self.safe_reply(status, "egress gate: %s（已尝试 %d 次，不回落直连）" % (failure, attempts))
            return

        forwarded = ["%s %s %s" % (method, path, version)]
        has_host = False
        for key, value in headers:
            lowered = key.lower()
            if lowered in HOP_BY_HOP:
                continue
            if lowered == "host":
                has_host = True
            forwarded.append("%s: %s" % (key, value))
        if not has_host:
            forwarded.append("Host: %s" % (host if port in (80, 443) else target))
        forwarded.append("Connection: close")
        try:
            upstream.sendall(("\r\n".join(forwarded) + "\r\n\r\n").encode("latin-1"))
            if self.buf:
                upstream.sendall(self.buf)
                self.buf = b""
        except OSError as exc:
            upstream.close()
            self.state.record("HTTP", target, tier, mode, proxy_url, "fail", attempts, log,
                              note="转发请求失败: %s" % (exc.strerror or exc))
            self.safe_reply(502, "egress gate: 转发请求失败")
            return

        status = "200"
        try:
            upstream.settimeout(CONNECT_TIMEOUT)
            head = b""
            while b"\r\n\r\n" not in head and b"\n\n" not in head:
                chunk = upstream.recv(4096)
                if not chunk:
                    break
                head += chunk
                if len(head) > MAX_HEAD_BYTES:
                    break
            first = head.split(b"\r\n", 1)[0].split(b"\n", 1)[0].decode("latin-1", "replace")
            m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", first)
            status = m.group(1) if m else "unknown"
            self.state.record("HTTP", target, tier, mode, proxy_url, status, attempts, log)
            self.conn.sendall(head)
        except OSError as exc:
            upstream.close()
            self.state.record("HTTP", target, tier, mode, proxy_url, "fail", attempts, log,
                              note="读取上游应答失败: %s" % (exc.strerror or exc))
            self.safe_reply(502, "egress gate: 读取上游应答失败")
            return
        upstream.settimeout(None)
        self.relay(upstream)

    # ---------- 收发 ----------

    def relay(self, upstream: socket.socket):
        """双向搬运直到任一方向 EOF；单线程 select，避免线程泄漏。"""
        peers = {self.conn: upstream, upstream: self.conn}
        try:
            self.conn.setblocking(False)
            upstream.setblocking(False)
            while True:
                readable, _, _ = select.select([self.conn, upstream], [], [], 300)
                if not readable:
                    continue
                for source in readable:
                    try:
                        data = source.recv(65536)
                    except (BlockingIOError, OSError):
                        continue
                    if not data:
                        return
                    try:
                        peers[source].sendall(data)
                    except OSError:
                        return
        except OSError:
            return
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def safe_reply(self, status: int, message: str):
        reason = {200: "OK", 400: "Bad Request", 502: "Bad Gateway", 504: "Gateway Timeout"}.get(status, "Error")
        body = message.encode("utf-8", "replace")
        head = (
            "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: %d\r\nConnection: close\r\n\r\n" % (status, reason, len(body))
        )
        try:
            self.conn.sendall(head.encode("latin-1") + body)
        except OSError:
            pass


class ThreadingGateServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def serve(args) -> int:
    try:
        state = GateState(args)
    except GateError as exc:
        print("egress gate: 启动失败: %s" % exc, file=sys.stderr, flush=True)
        return 2
    GateHandler.state = state

    banner = "egress gate: 监听 127.0.0.1:%d | 上游=%s | 重试=%d | 超时=%.1fs | 审计=%s%s" % (
        args.port, state.diag, state.retries, state.timeout, os.path.abspath(args.audit),
        (" | profile=%s(%s)" % (state.profile, state.profile_kind)) if state.profile else "")
    print(banner, flush=True)
    if state.profile:
        print("egress gate: 命名出口 profile=%s kind=%s → %s" % (
            state.profile, state.profile_kind,
            "直连（忽略目标 IP）" if state.profile_kind == "direct" else "全走上游（忽略私网自动直连）"),
            flush=True)
    else:
        print("egress gate: 白名单直连 = 回环/私网 + %s" % (state.allow or "（无追加项）"), flush=True)
    print("egress gate: 上游出口 = %s" % (
        ", ".join(state.proxy_label(p) for p in state.proxies) if state.proxies else "无（非白名单目标将被拒绝）"),
        flush=True)
    if not state.proxies:
        print("[EGRESS_WARN] 未解析到任何上游池：非白名单目标一律 fail-closed 拒绝。", file=sys.stderr, flush=True)

    state.audit.write(
        {
            "ts": now_iso(),
            "kind": "gate_start",
            "port": args.port,
            "config": os.path.abspath(args.config),
            "upstream": state.diag,
            "upstream_count": len(state.proxies),
            "upstream_proxies": sorted({state.proxy_label(p) for p in state.proxies}),
            "retries": state.retries,
            "timeout": state.timeout,
            "allow": state.allow,
            "egress_profile": state.profile,
            "audit": os.path.abspath(args.audit),
        }
    )

    server = ThreadingGateServer(("127.0.0.1", args.port), GateHandler)
    # 绑定成功后才写 pid：pid 文件存在 ⟺ 端口确实被本进程持有。
    if args.pidfile:
        pid_path = os.path.abspath(args.pidfile)
        directory = os.path.dirname(pid_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(pid_path, "w", encoding="ascii", newline="\n") as fh:
            fh.write("%d\n" % os.getpid())
        print("egress gate: PID %d → %s" % (os.getpid(), pid_path), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if args.pidfile:
            try:
                os.remove(os.path.abspath(args.pidfile))
            except OSError:
                pass
    return 0


def self_test() -> int:
    """内置负控：路由判定、凭据剥离、档位映射、自证行生成，逐条断言。"""
    cases = []

    def case(name, got, want):
        cases.append((name, got, want, got == want))

    case("proxy_host_port 剥 user:pass（socks5）",
         proxy_host_port("socks5://user:pass@1.2.3.4:1080/"), "1.2.3.4:1080")
    case("proxy_host_port 剥 user:pass（http）",
         proxy_host_port("http://u:p@host.example:8080"), "host.example:8080")
    case("proxy_host_port 无凭据残留",
         "@" in proxy_host_port("socks5://a:b@h:1/"), False)
    case("build_proxy_url 拼装", build_proxy_url("proxy.example.com:1080", "socks5", "u", "p"),
         "socks5://u:p@proxy.example.com:1080/")

    for host, want, why in (
        ("127.0.0.1", True, "回环"),
        ("10.1.2.3", True, "私网 10/8"),
        ("172.20.0.9", True, "私网 172.16/12"),
        ("192.168.1.1", True, "私网 192.168/16"),
        ("169.254.1.1", True, "链路本地"),
        ("::1", True, "IPv6 回环"),
        ("localhost", True, "localhost"),
        ("localhost.", False, "带尾点的 localhost 不在白名单（负控用靶）"),
        ("www.baidu.com", False, "普通外网域名"),
        ("8.8.8.8", False, "公网 IP"),
    ):
        case("target_is_direct(%s) %s" % (host, why), target_is_direct(host, []), want)
    case("target_is_direct 后缀白名单", target_is_direct("x.corp.example", ["corp.example"]), True)
    case("target_is_direct CIDR 白名单", target_is_direct("203.0.113.7", ["203.0.113.0/24"]), True)
    case("target_is_direct 后缀不越界", target_is_direct("notcorp.example", ["corp.example"]), False)

    case("tier_for_proxy(socks5) = B2", tier_for_proxy("socks5://u:p@h:1/"), TIER_POOL)
    case("tier_for_proxy(socks5h) = B2", tier_for_proxy("socks5h://u:p@h:1/"), TIER_POOL)
    case("tier_for_proxy(http) = B4", tier_for_proxy("http://u:p@h:1/"), TIER_VPS)
    case("mode_for_tier(B2)", mode_for_tier(TIER_POOL), "pool")
    case("mode_for_tier(B4)", mode_for_tier(TIER_VPS), "vps")
    case("mode_for_tier(B1)", mode_for_tier(TIER_DIRECT), "direct")

    case("规范行(B2/pool)",
         canonical_egress_line(TIER_POOL, "default", "pool", "h:1"),
         "EGRESS tier=B2 src=default mode=pool proxy=h:1")
    case("规范行(B1/direct)",
         canonical_egress_line(TIER_DIRECT, "default", "direct", "none"),
         "EGRESS tier=B1 src=default mode=direct proxy=none")
    case("拦截档无规范行（未发出请求）",
         canonical_egress_line(TIER_BLOCKED, "default", "none", "none"), "")
    case("拦截档扩展行",
         extended_egress_line(TIER_BLOCKED, "default", "none", "none", "t:1", "blocked", 0, "TS"),
         "EGRESS tier=BLOCKED mode=none proxy=none target=t:1 status=blocked attempts=0 ts=TS")
    case("自证行不含凭据",
         "@" in extended_egress_line(TIER_POOL, "default", "pool",
                                     proxy_host_port("socks5://u:p@h:1/"), "t:1", "200", 1, "TS"),
         False)

    passed = 0
    total = len(cases)
    for index, (name, got, want, ok) in enumerate(cases, start=1):
        passed += 1 if ok else 0
        print("[%02d/%d] %s %s" % (index, total, "ok  " if ok else "BAD ", name))
        if not ok:
            print("         got=%r want=%r" % (got, want))
    print("%d/%d" % (passed, total))
    return 0 if passed == total else 1


def build_parser():
    default_audit = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "egress.jsonl"
    )
    parser = argparse.ArgumentParser(
        description="机械 egress 闸：本机 forward 代理，非白名单目标一律经池且绝不回落直连")
    parser.add_argument("--config", default=default_config_path(), help="池配置（单一源，默认同 http_test.py）")
    parser.add_argument("--egress-profile", default="",
                        help="命名出口（egress profile）名：按该 profile 选上游；direct 全直连 / proxy·pool 全走上游（忽略私网自动直连）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="监听端口（只绑 127.0.0.1）")
    parser.add_argument("--allow", action="append", default=[],
                        help="追加直连白名单（域名后缀 / IP / CIDR），可重复")
    parser.add_argument("--audit", default=default_audit, help="JSONL 自证落盘路径")
    parser.add_argument("--pidfile", default="",
                        help="启动后把本进程 PID 写入该文件（供宿主 start/stop 精确托管）")
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES, help="每目标最大尝试次数（下限 3）")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="单次上游连接超时秒")
    parser.add_argument("--self-test", action="store_true", help="跑内置负控（路由/凭据剥离/档位/自证行）")
    return parser


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.retries < MIN_RETRIES:
        print("[EGRESS_WARN] --retries=%d 低于下限，按 %d 执行" % (args.retries, MIN_RETRIES),
              file=sys.stderr)
    try:
        return serve(args)
    except OSError as exc:
        if exc.errno in (errno.EADDRINUSE, 10048):
            print("错误: 端口 %d 已被占用" % args.port, file=sys.stderr)
            return 3
        raise


if __name__ == "__main__":
    sys.exit(main())
