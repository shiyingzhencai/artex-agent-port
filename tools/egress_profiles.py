# -*- coding: utf-8 -*-
"""egress_profiles.py — 命名出口（egress profile）共享 helper。

供 http_test.py / egress_gate.py / egress_gate_run.py 共用，纯标准库（不 import httpx）。
设计：多个内网 IP 段会重复，所以出口不能按目标 IP 自动判；改为"请求显式选一个出口名字"。

配置（http_test.json，同文件，单一配置源）加顶层：
    "egress_profiles": {
        "intranetA": {"proxy": "socks5://user:pass@tunA:1080"},
        "intranetB": {"proxy": "socks5://user:pass@tunB:1080"},
        "vps":       {"proxy": "http://user:pass@vps:8080"},
        "direct":    {"mode": "direct"},
        "pool":      {"mode": "pool"}
    }

约定：
  · 每个命名出口一个独立闸：端口 = 18080 + crc32(sanitize(name)) % 1000；
    审计文件 logs/gate_audit_<safe>_<port>.jsonl（匹配 verify_egress 的 gate_audit*.jsonl 扫描）。
  · 派生 tier：proxy 按 scheme（socks*→B2，其它→B4）；direct→B1；pool→按池内代理推断。
  · 名字错误 → ProfileError(code="unknown_profile")；定义/配置错误 → ProfileError(code="bad_profile")。
"""
import json
import os
import socket
import urllib.parse
import zlib

PROFILES_KEY = "egress_profiles"
GATE_BASE_PORT = 18080
GATE_PORT_SPAN = 1000
GATE_INFO_PATH = "/__egress_gate/info"


class ProfileError(Exception):
    def __init__(self, message, code="bad_profile"):
        super().__init__(message)
        self.code = code


def sanitize_profile(name):
    """profile 名安全化（文件名/标识）：只留字母数字与 -_.；空 → ''。"""
    return "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in (name or ""))[:48]


def profile_port(name):
    """命名出口的闸端口：18080 + crc32(safe) % 1000（与 egress_gate_run --tag 同算法）。"""
    safe = sanitize_profile(name) or "default"
    return GATE_BASE_PORT + (zlib.crc32(safe.encode("utf-8")) % GATE_PORT_SPAN)


def default_config_path():
    """与 http_test.default_config_path 同口径的回退链（HTTP_TEST_CONFIG 优先）。"""
    env = os.environ.get("HTTP_TEST_CONFIG")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    candidates = [
        os.path.join(root, "config", "http_test.json"),
        os.path.join(here, "config", "http_test.json"),
    ]
    for cand in candidates:
        if os.path.isfile(cand):
            return cand
    return candidates[0]


def profile_audit_path(config_path, name, port=None):
    """命名出口的闸审计路径：<config 上两级>/logs/gate_audit_<safe>_<port>.jsonl。"""
    safe = sanitize_profile(name) or "default"
    if port is None:
        port = profile_port(name)
    base = os.path.dirname(os.path.dirname(os.path.abspath(config_path)))
    return os.path.join(base, "logs", "gate_audit_%s_%d.jsonl" % (safe, int(port)))


def load_json_config(config_path):
    """读 JSON 配置（不打印内容）。返回 dict；失败抛 ProfileError(code='bad_profile')。"""
    path = os.path.abspath(os.path.expanduser(config_path or ""))
    if not os.path.isfile(path):
        raise ProfileError("配置文件不存在: %s" % path, "bad_profile")
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ProfileError("配置读取失败: %s (%s)" % (path, exc), "bad_profile")
    if not isinstance(data, dict):
        raise ProfileError("配置顶层不是 JSON 对象: %s" % path, "bad_profile")
    return data


def _tier_for_proxy_url(proxy_url):
    value = (proxy_url or "").strip()
    if not value:
        return ""
    candidate = value if "://" in value else "//" + value
    scheme = (urllib.parse.urlsplit(candidate).scheme or "").lower()
    if scheme.startswith("socks"):
        return "B2"
    if scheme in ("http", "https"):
        return "B4"
    return ""


def _pool_tier(config):
    """从 config 顶层 proxy 段推断 pool 的 tier（socks→B2 / http→B4 / 混合→''）。"""
    proxy = config.get("proxy")
    if not isinstance(proxy, dict):
        return ""
    if str(proxy.get("mode", "")).strip().lower() != "pool":
        return ""
    pool = proxy.get("pool")
    items = []
    if isinstance(pool, dict):
        for key in ("proxies", "items", "list", "entries", "members"):
            if isinstance(pool.get(key), list):
                items = pool[key]
                break
    elif isinstance(pool, list):
        items = pool
    tiers = set()
    for item in items:
        if isinstance(item, dict):
            url = item.get("proxy") or item.get("url") or ""
            if not url:
                scheme = str(item.get("scheme", "")).lower()
                tiers.add("B2" if scheme.startswith("socks") else ("B4" if scheme else ""))
            else:
                tiers.add(_tier_for_proxy_url(url))
        elif isinstance(item, str):
            tiers.add(_tier_for_proxy_url(item))
    tiers.discard("")
    if len(tiers) == 1:
        return next(iter(tiers))
    return ""


def resolve_profile(config, config_path, name):
    """解析一个命名出口。返回 dict；错误抛 ProfileError（unknown_profile / bad_profile）。"""
    name = (name or "").strip()
    if not name:
        raise ProfileError("profile 名为空", "unknown_profile")
    profiles = config.get(PROFILES_KEY) if isinstance(config, dict) else None
    if not isinstance(profiles, dict) or name not in profiles:
        avail = sorted(profiles.keys()) if isinstance(profiles, dict) else []
        raise ProfileError("未知 egress profile %r（配置里可用: %s）"
                           % (name, ", ".join(avail) if avail else "无"), "unknown_profile")
    defn = profiles.get(name)
    if not isinstance(defn, dict):
        raise ProfileError("profile %r 定义不是 JSON 对象" % name, "bad_profile")
    port = profile_port(name)
    audit = profile_audit_path(config_path, name, port)
    proxy = str(defn.get("proxy") or "").strip()
    mode = str(defn.get("mode") or "").strip().lower()
    if proxy:
        tier = _tier_for_proxy_url(proxy)
        if not tier:
            raise ProfileError("profile %r 的 proxy 协议不支持（需 socks*/http/https）" % name, "bad_profile")
        kind = "proxy"
    elif mode == "direct":
        kind, tier = "direct", "B1"
    elif mode == "pool":
        kind, tier = "pool", _pool_tier(config)
    else:
        raise ProfileError("profile %r 定义不合法（需要 proxy 或 mode=direct|pool）" % name, "bad_profile")
    declared = str(defn.get("tier") or "").strip().upper()
    if declared:
        allowed = {"direct": ("B1",), "proxy": (tier,), "pool": (tier,) if tier else ("B2", "B3", "B4")}.get(kind, ())
        if declared not in allowed:
            raise ProfileError("profile %r 的 tier=%s 与推导(%s)不符" % (name, declared, tier or "?"), "bad_profile")
        tier = declared
    return {"name": name, "safe": sanitize_profile(name), "port": port, "audit": audit,
            "kind": kind, "tier": tier, "proxy": proxy}


def probe_gate_info(port, timeout=1.0):
    """向本地闸发身份探针；返回 dict（含 profile/port/audit）或 None（不是闸/无应答）。"""
    payload = ("GET http://127.0.0.1%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
               % GATE_INFO_PATH).encode("latin-1")
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as conn:
            conn.settimeout(timeout)
            conn.sendall(payload)
            chunks = []
            while True:
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
    except OSError:
        return None
    raw = b"".join(chunks)
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return None
    try:
        info = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(info, dict) or not info.get("ok") or info.get("purpose") != "egress_gate":
        return None
    return info
