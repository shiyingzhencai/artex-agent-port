"""http_test.py — 单目标 HTTP 测试助手（pure Python / httpx）。

批量说明：本工具一次只测一个 --url，**没有 --file 参数**。批量降级（多路径/词表逐个
探测）走 dir_probe.py --paths-file <路径文件>，由它逐条调用本工具；详见 --help 末尾。

出口档位：B1=本地直连白名单，**不得带代理/隧道**（带代理在发包前 exit 2）；
B2/B3=池、B4=VPS 主 IP 牺牲出口、B5=封存档（不调用）。
--i-know-direct 越闸横幅要求 agent 层先 ask_user 并记录；子代理继承主代理预授权的
机制：objective.md 已有 allow 行显式预授权直连越闸时，子代理视为已获继承授权、无需
逐次 ask_user；无该 allow 行则每次越闸前必须 ask_user。
"""
import argparse
import hashlib
import inspect
import json
import os
import re
import shlex
import socket
import ssl
import subprocess
import sys
import random
import time
import urllib.parse

try:
    import egress_profiles as eprof
except ImportError:  # 被非脚本方式 import 时退回同目录加载
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import egress_profiles as eprof

from typing import Dict, List, Optional, Tuple

try:
    import httpx
except ImportError:
    print("Missing dependency: httpx. Install it with `pip install httpx`.", file=sys.stderr)
    sys.exit(1)

try:
    from charset_normalizer import from_bytes as charset_from_bytes
except ImportError:
    charset_from_bytes = None

try:
    import chardet
except ImportError:
    chardet = None

METRIC_KEYS = [
    "dns_lookup",
    "tcp_connect",
    "tls_handshake",
    "pretransfer",
    "ttfb",
    "total",
    "speed_download",
    "size_download",
    "http_code",
    "redirects",
]


def parse_headers(raw: str) -> List[Tuple[str, str]]:
    if not raw:
        return []
    raw = raw.strip()
    if not raw:
        return []
    headers: List[Tuple[str, str]] = []
    parsed = None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        for key, value in parsed.items():
            headers.append((str(key).strip(), str(value).strip()))
        return headers
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, str) and ":" in item:
                key, value = item.split(":", 1)
                headers.append((key.strip(), value.strip()))
        if headers:
            return headers

    # PowerShell may strip quotes from JSON-like arguments, turning
    # {"Content-Type":"application/json"} into {Content-Type:application/json}.
    text = raw[1:-1].strip() if raw.startswith("{") and raw.endswith("}") else raw
    # 分隔符只在"分隔不同头部"的语境有效，且必须带守卫：`;` 与 `,` 都是合法头部值
    # 内在字符（RFC 9110 field-value）。无守卫地按 `;` 切分会把标准 Chrome UA
    # `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` 削成
    # `Mozilla/5.0 (Windows NT 10.0`——实时请求与 --save-request 存档一并失真。
    # 守卫形式：分隔符后紧跟 `token:` 才认定为新头部的开始（与既有 `,` 规则同构）。
    parts = re.split(
        r"[\r\n]+"
        r"|;\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*:)"
        r"|,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*:)",
        text,
    )
    for line in parts:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().strip("\"'")
        value = value.strip().strip("\"'")
        if key:
            headers.append((key, value))
    return headers


def parse_form_fields(raw: str) -> List[Tuple[str, str]]:
    if not raw or not raw.strip():
        raise ValueError("--form requires a JSON object")

    text = raw.strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None

    if parsed is None and text.startswith("{") and text.endswith("}"):
        # PowerShell may strip quotes from JSON-like native command arguments.
        parsed = {}
        inner = text[1:-1].strip()
        parts = re.split(
            r",\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*:)",
            inner,
        )
        for part in parts:
            if ":" not in part:
                raise ValueError("--form must be a JSON object")
            key, value = part.split(":", 1)
            key = key.strip().strip("\"'")
            value = value.strip().strip("\"'")
            if not key:
                raise ValueError("--form contains an empty field name")
            parsed[key] = value

    if not isinstance(parsed, dict):
        raise ValueError("--form must be a JSON object")

    fields: List[Tuple[str, str]] = []
    for key, value in parsed.items():
        values = value if isinstance(value, list) else [value]
        for item in values:
            if isinstance(item, (dict, list)):
                raise ValueError(f"--form field {key!r} must contain scalar values")
            if item is None:
                item_text = ""
            elif isinstance(item, bool):
                item_text = "true" if item else "false"
            else:
                item_text = str(item)
            fields.append((str(key), item_text))
    return fields


def parse_cookies(raw: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    if not raw:
        return cookies
    for part in raw.split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if not name:
            continue
        cookies[name] = value.strip()
    return cookies


def parse_additional_options(raw: str) -> Dict[str, str]:
    options: Dict[str, str] = {}
    if not raw:
        return options
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            options[key.strip()] = value.strip()
        else:
            options[token.strip()] = "true"
    return options


def str_to_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def load_http_test_config(config_path: str) -> Dict[str, object]:
    if not config_path:
        return {}
    path = os.path.expanduser(config_path)
    if not os.path.isabs(path):
        path = os.path.abspath(path)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            loaded = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to load config {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"Config {path} must contain a JSON object")
    return loaded


def default_config_path() -> str:
    # 配置解析顺序：环境变量 HTTP_TEST_CONFIG → <workspace>/config/http_test.json
    # → <tools>/config/http_test.json；取第一个存在者；全不存在返回首选路径让下游报 CONFIG_MISSING。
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


def config_path_problem(config_path: str) -> str:
    """返回配置路径不可用的原因；路径可用时返回空串（不抛异常，由调用方决定退出码）。"""
    if not config_path:
        return "配置路径为空"
    path = os.path.expanduser(config_path)
    if not os.path.isabs(path):
        path = os.path.abspath(path)
    if not os.path.isfile(path):
        return "文件不存在: %s" % path
    if not os.access(path, os.R_OK):
        return "文件不可读: %s" % path
    return ""


def argv_option_passed(option: str, argv=None) -> bool:
    """argv 里是否显式传入了 option（`--opt` 或 `--opt=值` 都算）。

    argparse 的 default 填了值以后，args.<dest> 无法区分「显式传入」与「取默认值」，
    只能回看 argv；`--config` 与 `--egress-tier` 的来源判定都走这里。
    """
    tokens = list(sys.argv[1:] if argv is None else argv)
    return any(tok == option or tok.startswith(option + "=") for tok in tokens)


def config_path_explicitly_passed(argv=None) -> bool:
    """--config 是否由调用方显式传入（判定细节见 argv_option_passed）。"""
    return argv_option_passed("--config", argv)


def expand_config_value(value) -> str:
    if value is None:
        return ""
    return os.path.expandvars(str(value)).strip()


def has_url_scheme(value: str) -> bool:
    return "://" in (value or "")


def build_proxy_url(
    tunnel: str,
    scheme: str = "http",
    username: str = "",
    password: str = "",
) -> str:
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
            auth = f"{auth}:{urllib.parse.quote(password, safe='')}"
        auth = f"{auth}@"
    return f"{scheme}://{auth}{tunnel}/"


def read_proxy_pool_file(path: str, base_dir: str = "") -> List[str]:
    if not path:
        return []
    expanded = os.path.expanduser(os.path.expandvars(path))
    if not os.path.isabs(expanded) and base_dir:
        expanded = os.path.join(base_dir, expanded)
    if not os.path.isfile(expanded):
        raise FileNotFoundError(f"Proxy pool file not found: {expanded}")
    items = []
    with open(expanded, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            item = line.strip()
            if not item or item.startswith("#"):
                continue
            items.append(item)
    return items


def normalize_proxy_pool_item(item, scheme: str, username: str, password: str) -> str:
    if isinstance(item, str):
        value = expand_config_value(item)
        if not value:
            return ""
        if has_url_scheme(value):
            return value
        return build_proxy_url(value, scheme, username, password)
    if isinstance(item, dict):
        enabled = item.get("enabled", True)
        if not str_to_bool(enabled):
            return ""
        url = item.get("url") or item.get("all") or item.get("http") or item.get("https")
        if url:
            return expand_config_value(url)
        item_scheme = expand_config_value(item.get("scheme")) or scheme
        tunnel = expand_config_value(item.get("tunnel") or item.get("host"))
        port = expand_config_value(item.get("port"))
        if tunnel and port and ":" not in tunnel:
            tunnel = f"{tunnel}:{port}"
        item_username = expand_config_value(item.get("username") or item.get("user")) or username
        item_password = expand_config_value(item.get("password") or item.get("pwd")) or password
        return build_proxy_url(tunnel, item_scheme, item_username, item_password)
    return ""


def resolve_config_proxy_pool(config: Dict[str, object], config_path: str = "") -> Tuple[List[str], str]:
    raw_proxy = config.get("proxy", "")
    if not isinstance(raw_proxy, dict):
        return [], "single"
    if not str_to_bool(raw_proxy.get("enabled", True)):
        return [], "single"
    if str(raw_proxy.get("mode", "")).strip().lower() != "pool":
        return [], "single"

    pool = raw_proxy.get("pool", {})
    if not isinstance(pool, dict):
        pool = {}
    source = pool or raw_proxy
    scheme = expand_config_value(source.get("scheme") or raw_proxy.get("scheme")) or "http"
    username = expand_config_value(source.get("username") or source.get("user") or raw_proxy.get("username") or raw_proxy.get("user"))
    password = expand_config_value(source.get("password") or source.get("pwd") or raw_proxy.get("password") or raw_proxy.get("pwd"))
    strategy = expand_config_value(source.get("strategy")) or "random"
    strategy = strategy.lower()
    if strategy not in {"round_robin", "random"}:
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
        items.extend(read_proxy_pool_file(expand_config_value(file_path), base_dir))

    proxies = []
    for item in items:
        proxy_url = normalize_proxy_pool_item(item, scheme, username, password)
        if proxy_url:
            proxies.append(proxy_url)
    return proxies, strategy


def choose_proxy_from_pool(proxies: List[str], strategy: str, run_index: int) -> Tuple[str, int]:
    if not proxies:
        return "", 0
    if strategy == "random":
        selected_index = random.randrange(len(proxies))
    else:
        selected_index = run_index % len(proxies)
    return proxies[selected_index], selected_index


def resolve_config_proxy(config: Dict[str, object]) -> str:
    raw_proxy = config.get("proxy", "")
    if isinstance(raw_proxy, str):
        return expand_config_value(raw_proxy)
    if isinstance(raw_proxy, dict):
        enabled = raw_proxy.get("enabled", True)
        if not str_to_bool(enabled):
            return ""
        if str(raw_proxy.get("mode", "")).strip().lower() == "pool":
            return ""
        url = raw_proxy.get("url") or raw_proxy.get("all") or raw_proxy.get("http") or raw_proxy.get("https")
        if url:
            return expand_config_value(url)

        tunnel = expand_config_value(raw_proxy.get("tunnel") or raw_proxy.get("host"))
        port = expand_config_value(raw_proxy.get("port"))
        if tunnel and port and ":" not in tunnel:
            tunnel = f"{tunnel}:{port}"
        if not tunnel:
            return ""

        return build_proxy_url(
            tunnel,
            expand_config_value(raw_proxy.get("scheme")) or "http",
            expand_config_value(raw_proxy.get("username") or raw_proxy.get("user")),
            expand_config_value(raw_proxy.get("password") or raw_proxy.get("pwd")),
        )
    return ""


def resolve_effective_proxy_from_config(
    config_path: str = "",
    cli_proxy: str = "",
    no_proxy: bool = False,
    pool_index: int = 0,
) -> Tuple[str, str]:
    """Resolve the same effective proxy behavior used by http_test.py.

    Returns (proxy_url, mode), where mode is one of: disabled, none, single, pool.
    """
    if not config_path:
        config_path = default_config_path()
    config = load_http_test_config(config_path)
    proxy_pool, proxy_pool_strategy = resolve_config_proxy_pool(config, config_path)
    config_proxy = "" if proxy_pool else resolve_config_proxy(config)

    if no_proxy:
        return "", "disabled"

    cli_proxy = (cli_proxy or "").strip()
    if cli_proxy:
        return cli_proxy, "single"
    if proxy_pool:
        proxy_url, _ = choose_proxy_from_pool(
            proxy_pool,
            proxy_pool_strategy,
            max(0, pool_index),
        )
        return proxy_url, "pool"
    if config_proxy:
        return config_proxy, "single"
    if (
        isinstance(config.get("proxy"), dict)
        and str(config["proxy"].get("mode", "")).strip().lower() == "pool"
        and str_to_bool(config["proxy"].get("enabled", True))
    ):
        raise ValueError("proxy pool is enabled but empty")
    return "", "none"


def resolve_proxy_settings_from_config(
    config_path: str = "",
    cli_proxy: str = "",
    no_proxy: bool = False,
) -> Dict[str, object]:
    """Resolve proxy settings for tools that can consume a whole proxy pool."""
    if not config_path:
        config_path = default_config_path()
    config = load_http_test_config(config_path)

    if no_proxy:
        return {
            "mode": "disabled",
            "proxy": "",
            "pool": [],
            "strategy": "single",
        }

    cli_proxy = (cli_proxy or "").strip()
    if cli_proxy:
        return {
            "mode": "single",
            "proxy": cli_proxy,
            "pool": [],
            "strategy": "single",
        }

    proxy_pool, proxy_pool_strategy = resolve_config_proxy_pool(config, config_path)
    if proxy_pool:
        return {
            "mode": "pool",
            "proxy": "",
            "pool": proxy_pool,
            "strategy": proxy_pool_strategy,
        }

    config_proxy = resolve_config_proxy(config)
    if config_proxy:
        return {
            "mode": "single",
            "proxy": config_proxy,
            "pool": [],
            "strategy": "single",
        }

    if (
        isinstance(config.get("proxy"), dict)
        and str(config["proxy"].get("mode", "")).strip().lower() == "pool"
        and str_to_bool(config["proxy"].get("enabled", True))
    ):
        raise ValueError("proxy pool is enabled but empty")

    return {
        "mode": "none",
        "proxy": "",
        "pool": [],
        "strategy": "single",
    }


def mask_url_credentials(url: str) -> str:
    if not url:
        return url
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    if not parts.username:
        return url
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    netloc = f"{parts.username}:***@{host}"
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


# ==================== 出口自证（EGRESS 元数据行） ====================
# 背景：改版后代理不再由 dsh-proxy 在传输层强制，靠提示词让模型给工具加参数——漏参数即
# 静默直连（真实出口 IP 暴露），而既有门禁全是文本/结构判据，没有一条核「这一发请求实际
# 走了什么出口」。本段把实际出口变成工具自己生成的 ground truth：每条落盘的 raw 请求/响应
# 证据追加一行 `EGRESS tier=<B1..B5> src=<default|cli> mode=<pool|vps|direct> proxy=<host:port|none>`，
# 由同目录 verify_egress.py 逐文件机器判定（缺行/重复/取值非法/带凭据/档位与出口不自洽 ⇒ FAIL）。
#
# mode 的判定口径：由【档位 + 本次是否真的经代理/隧道】确定性推导，不采信调用方对 mode 的
# 声明，也**不**再按「端点是否属于 config 声明的端点集」归类——那套启发式随部署漂移（VPS
# 隧道写进 config 单条会被误记 pool，env 注入的池会被误记 vps），不该作为判据。
EGRESS_TIERS = ("B1", "B2", "B3", "B4", "B5")
EGRESS_MODES = ("pool", "vps", "direct")
# 自证行 src 取值的唯一字面量来源（js_recon.py 复用同一对常量，勿另建第二套）：
# 调用方显式传了档位 = cli；未传而取显式默认档位 = default。取值集合与 verify_egress.py
# 的 SRC_VALUES 同源。
EGRESS_SRC_CLI = "cli"
EGRESS_SRC_DEFAULT = "default"
# 档位 → 「本次确实经代理/隧道」时对应的出口档：B2 脏池 rotate / B3 粘性池 = 池出口，
# B4 = VPS 主 IP 牺牲出口。B1 是本地直连白名单档（带代理即冲突），B5 是封存档（不调用，
# 工具在任何请求发出前 fail loud）。与 verify_egress.py 的自洽矩阵同源（src-tool-routing.md §三）。
EGRESS_TIER_PROXY_MODE = {"B2": "pool", "B3": "pool", "B4": "vps"}
# 调用方未传 --egress-tier 时的显式默认档位（src=default）：src-tool-routing.md §三 把
# http_test.py 批量探测列在 B2 脏池 rotate。禁止按目标名推断档位。
DEFAULT_EGRESS_TIER = "B2"


def proxy_host_port(proxy_url: str) -> str:
    """代理串 → 无凭据的 host:port（取不到 host 时返回空串）。

    凭据只在此处剥掉：`scheme://user:pass@host:port` 与 `user:pass@host:port` 都只留
    host:port，user:pass 一律不进证据行。
    """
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
    return f"{host}:{port}" if port else host


def client_egress_proxy(client, url: str) -> str:
    """读取该 URL 在给定 httpx 客户端上实际选中的代理出口（ground truth）。

    实现：httpx 按 URL 选传输（client._transport_for_url），代理出口挂在传输连接池的
    _proxy_url 上——这是本次请求真正会用的代理，已包含 trust_env 从 HTTP_PROXY/HTTPS_PROXY/
    ALL_PROXY 注入的 env 代理与 NO_PROXY 的排除结果。读不到（无代理挂载、httpx 内部结构
    变动、URL 无法解析）返回空串＝无代理。读失败只降级为「无代理」，不抛异常、不改变请求。
    """
    if client is None:
        return ""
    try:
        transport = client._transport_for_url(httpx.URL(url))
    except Exception:
        return ""
    proxy_url = getattr(getattr(transport, "_pool", None), "_proxy_url", None)
    if not proxy_url:
        return ""
    # 首选直接读池对象上的 host/port：httpcore.URL 的 host 是 bytes，且 str(URL) 对
    # socks5 等非标准 scheme 会给出 repr（`URL(scheme=b'socks5', host=b'...'`），
    # 直接 str() 会写出带引号的伪 host。
    host = getattr(proxy_url, "host", None)
    if isinstance(host, bytes):
        host = host.decode("utf-8", "replace")
    if host:
        port = getattr(proxy_url, "port", None)
        if isinstance(port, bytes):
            port = port.decode("ascii", "replace")
        return f"{host}:{port}" if port else str(host)
    return proxy_host_port(str(proxy_url))


def egress_tier_refusal_reason(tier: str, proxy_in_use: bool) -> str:
    """档位在当前出口下不可执行时返回中文拒绝原因；可执行返回空串（只判定，不退出）。

    两条不可执行形态（src-tool-routing.md §三）：
      - B5 封存档（不调用）：本档不得发出任何请求，与出口无关；
      - B1 本地直连白名单档：本档不得经任何代理/隧道出口（回环/内网目标的合法直连由 B1 表达）。
    """
    if tier == "B5":
        return ("B5 是封存档（不调用），本档不得发出任何请求——封存目标按纪律放弃测试，"
                "或按战术价值改派合规档位（B1 直连白名单 / B2 脏池 rotate / B3 粘性池 / B4 牺牲出口）")
    if tier == "B1" and proxy_in_use:
        return ("B1 是本地直连白名单档，本档不得经代理/隧道出口——回环/内网目标走直连时，"
                "委派档位本身就是 B1（src-tool-routing.md §三/§四.7），带代理即档位写错")
    return ""


def egress_tier_refuse(tier: str, proxy_in_use: bool, detail: str = "") -> None:
    """档位与出口冲突 → fail loud（stderr 中文报错 + 退出码 2），不发出任何请求。

    选择「发包前拒绝」而不是「照发一条并记 mode=conflict」：违规流量一旦发出即不可撤回
    （B1 带代理＝档位禁止的出口已用过一次），而冲突在发包前就是确定的。退出码 2 与
    --egress-tier 取值非法、--url 入口校验同码，调用方据此判定为「委派声明/参数问题」。
    """
    print("错误: --egress-tier %s 不可执行，拒绝执行：%s"
          % (tier, egress_tier_refusal_reason(tier, proxy_in_use)), file=sys.stderr)
    if detail:
        print("错误: %s" % detail, file=sys.stderr)
    print("错误: 未发出任何请求；退出码 2 = 参数/委派声明校验失败"
          "（档位定义见 src-tool-routing.md §三/§五）。", file=sys.stderr)
    sys.exit(2)


def format_egress_line(tier: str, src: str, mode: str, proxy: str) -> str:
    """EGRESS 自证行的**唯一模板**（本工具与 js_recon.py 共用，不要再维护第二套）。

    proxy 传空串即写 none（本次无出口代理）。字段集固定为 tier/src/mode/proxy，
    与 verify_egress.py 的必填字段集一致——少一个字段就是校验器判 FAIL 的形态。
    """
    return "EGRESS tier=%s src=%s mode=%s proxy=%s" % (tier, src, mode, proxy or "none")


def egress_attestation_line(
    tier: str,
    tier_source: str,
    run_client,
    url: str,
    run_proxy: str,
    configured_endpoints,
) -> str:
    """生成本次请求的 EGRESS 元数据行；mode 由【档位 + 实测出口】确定性推导。

    判定链（不采信任何调用方对 mode 的声明，调用方只能给档位）：
      - 实测出口：先从 run_client 实际选中的传输读代理（含 trust_env 从 HTTP_PROXY/HTTPS_PROXY/
        ALL_PROXY 注入的 env 代理）；传输读取失败时退回构造客户端时用的代理串 run_proxy
        （仍是工具侧实际配置，不是调用方对出口的声明）。
      - 档位不可执行（B5 封存、B1 带代理）→ 在请求发出前 fail loud（退出码 2），不产生自证行。
      - 经代理：B2/B3 → mode=pool，B4 → mode=vps（由 EGRESS_TIER_PROXY_MODE 推导）。
      - 未经代理：一律 mode=direct/proxy=none。B2/B3/B4 下出现 direct 也照实落盘（工具只记
        实测出口，不粉饰），由 verify_egress.py 的自洽矩阵判 FAIL，并在 stderr 报警。
      - configured_endpoints 只用于冲突诊断输出，**不参与** mode 判定。
    """
    hostport = client_egress_proxy(run_client, url)
    if not hostport:
        hostport = proxy_host_port(run_proxy)
    proxy_in_use = bool(hostport)
    if egress_tier_refusal_reason(tier, proxy_in_use):
        declared = "、".join(sorted(configured_endpoints)) if configured_endpoints else "无"
        egress_tier_refuse(
            tier,
            proxy_in_use,
            "本次实际出口: %s；config 声明的代理端点集: %s（仅作诊断，不参与 mode 判定）"
            % (hostport or "none", declared),
        )
    if not proxy_in_use:
        if tier != "B1":
            print("[EGRESS_WARN] tier=%s 是经池/VPS 的档位，但本次请求未挂任何代理出口"
                  "（记 mode=direct）：漏参数、配置被关或 env 未注入都会落到这里。"
                  "该记录会被 verify_egress.py 判 FAIL；确需直连（回环/内网目标）请按 B1 委派。"
                  % tier, file=sys.stderr)
        return format_egress_line(tier, tier_source, "direct", "")
    mode = EGRESS_TIER_PROXY_MODE[tier]
    return format_egress_line(tier, tier_source, mode, hostport)


def append_egress_line(path: str, line: str) -> None:
    """把 EGRESS 行追加为证据文件的最后一行（幂等：文件已有 EGRESS 行则跳过）。

    这是本工具对既有证据产物唯一的额外写入：正文/请求体字节在最后一个 EGRESS 行之前
    逐字节保持原样（读取方若做字节级判据，须先剥掉末尾的 `^EGRESS ` 行）。
    失败只告警 stderr，不改变请求主流程与既有退出码。
    """
    if not path or not line:
        return
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if size > 4096:
                fh.seek(size - 4096)
            tail = fh.read()
        if re.search(rb"(?m)^EGRESS[ \t]", tail):
            return
        suffix = b"" if (not tail or tail.endswith(b"\n")) else b"\r\n"
        with open(path, "ab") as fh:
            fh.write(suffix + line.encode("utf-8") + b"\r\n")
    except OSError as exc:
        print(f"[failed to append EGRESS line to {path}: {exc}]", file=sys.stderr)


# ==================== EGRESS_GATE 进程级环境变量开关 ====================
# 一个进程级 env 开关决定本次请求是否经本地 egress gate（egress_gate.py，127.0.0.1:<port>）出网：
#   EGRESS_GATE 未设/空/0/off/false/no -> 关（原有行为，一字不变）
#   EGRESS_GATE 1/on/true/yes           -> 开：proxy 指到闸；闸未监听则自起；
#                                          EGRESS 自证行从闸日志真实记录回填（四元组与闸一致）
#   其它值                              -> 非法，退出码 2（fail loud）
# 可选：EGRESS_GATE_PORT（默认 18080）、EGRESS_GATE_AUDIT（闸日志路径，egress_gate_run 会注入）。
# 这是会话/进程级开关，不要写进系统/用户环境变量（不 setx / 不写注册表）。
GATE_ENV = "EGRESS_GATE"
GATE_PORT_ENV = "EGRESS_GATE_PORT"
GATE_AUDIT_ENV = "EGRESS_GATE_AUDIT"
GATE_DEFAULT_PORT = 18080
_GATE_ON_VALUES = ("1", "on", "true", "yes")
_GATE_OFF_VALUES = ("", "0", "off", "false", "no")


def egress_gate_env_state():
    """读 EGRESS_GATE 开关：返回 (enabled, error)。非法值 error 非空。"""
    raw = os.environ.get(GATE_ENV, "")
    value = raw.strip().lower()
    if value in _GATE_OFF_VALUES:
        return False, ""
    if value in _GATE_ON_VALUES:
        return True, ""
    return False, ("EGRESS_GATE 取值非法: %r（只接受 1/on/true/yes 或 0/off/false/no，留空=关）"
                   % raw)


def egress_gate_port():
    """读 EGRESS_GATE_PORT（可选）：返回 (port, error)。"""
    raw = (os.environ.get(GATE_PORT_ENV) or "").strip()
    if not raw:
        return GATE_DEFAULT_PORT, ""
    try:
        port = int(raw)
    except ValueError:
        return 0, "EGRESS_GATE_PORT 取值非法: %r（需为 1..65535 的整数）" % raw
    if not 1 <= port <= 65535:
        return 0, "EGRESS_GATE_PORT 越界: %r（需为 1..65535 的整数）" % raw
    return port, ""


def egress_gate_url(port):
    return "http://127.0.0.1:%d" % int(port)


def egress_gate_conflict_reason(args, gate_url):
    """EGRESS_GATE=1 时检查显式直连/代理参数冲突；返回冲突原因或空串。"""
    if getattr(args, "no_proxy", False):
        return "--no-proxy 与 EGRESS_GATE=1 冲突（闸模式不接直连声明）"
    if getattr(args, "i_know_direct", False):
        return "--i-know-direct 与 EGRESS_GATE=1 冲突（闸模式不接直连声明）"
    explicit = (getattr(args, "proxy", "") or "").strip().rstrip("/")
    if explicit and explicit != gate_url.rstrip("/"):
        return "--proxy %s 与 EGRESS_GATE=1 的闸地址 %s 冲突" % (explicit, gate_url)
    return ""


def egress_gate_audit_path(args):
    """闸日志路径：优先 EGRESS_GATE_AUDIT；否则落在证据目录 gate_audit_http_test.jsonl。"""
    env = (os.environ.get(GATE_AUDIT_ENV) or "").strip()
    if env:
        return env
    for cand in (getattr(args, "json_log", None), getattr(args, "save_response", None),
                 getattr(args, "save_request", None)):
        if cand:
            d = os.path.dirname(os.path.abspath(cand))
            if os.path.isdir(d):
                return os.path.join(d, "gate_audit_http_test.jsonl")
    return os.path.join(os.getcwd(), "gate_audit_http_test.jsonl")


def _tcp_port_open(host, port, timeout=0.4):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def egress_gate_ensure(port, config_path, audit_path, profile=""):
    """确保本地闸在 127.0.0.1:<port> 监听；未监听则自起 egress_gate.py。
    端口已开时先做身份探针（/__egress_gate/info），确认是本 profile 的闸才复用。
    返回 (ok, detail)；失败由调用方 fail loud（退出码 5），不回落直连。"""
    if _tcp_port_open("127.0.0.1", port):
        info = eprof.probe_gate_info(port)
        if info is None:
            return False, ("端口 %d 已被占用但无闸身份应答（非 egress_gate 或旧版）；"
                           "请释放端口或改 EGRESS_GATE_PORT" % port)
        got = str(info.get("profile") or "")
        if got != (profile or ""):
            return False, ("端口 %d 属于 profile=%r 的闸，与本次 profile=%r 不符（拒绝误复用）"
                           % (port, got, profile or ""))
        return True, "reuse"
    gate_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "egress_gate.py")
    if not os.path.isfile(gate_script):
        return False, "egress_gate.py 不存在: %s" % gate_script
    try:
        os.makedirs(os.path.dirname(os.path.abspath(audit_path)), exist_ok=True)
    except OSError as exc:
        return False, "闸日志目录不可建: %s" % exc
    stem = os.path.splitext(os.path.abspath(audit_path))[0]
    log_path = stem + ".gate.log"
    pidfile = stem + ".gate.pid"
    cmd = [sys.executable, gate_script, "--port", str(port), "--config", config_path,
           "--audit", audit_path, "--pidfile", pidfile]
    if profile:
        cmd += ["--egress-profile", profile]
    try:
        log_fh = open(log_path, "ab")
        kwargs = {"stdout": log_fh, "stderr": subprocess.STDOUT, "cwd": os.getcwd()}
        if os.name == "nt":
            kwargs["creationflags"] = (getattr(subprocess, "DETACHED_PROCESS", 0)
                                       | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError as exc:
        return False, "启动 egress_gate.py 失败: %s" % exc
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if _tcp_port_open("127.0.0.1", port):
            info = eprof.probe_gate_info(port)
            if info is not None and str(info.get("profile") or "") == (profile or ""):
                return True, "started pid=%d" % proc.pid
            return False, ("端口 %d 被其他进程占用或 profile 身份不符（期望 %r）"
                           % (port, profile or ""))
        if proc.poll() is not None:
            break
        time.sleep(0.15)
    return False, "闸启动失败（端口 %d 未就绪）；日志: %s" % (port, log_path)


def _read_new_gate_records(audit_path, offset):
    """读闸日志 offset 之后的新行（JSON）；坏行跳过。"""
    try:
        size = os.path.getsize(audit_path)
    except OSError:
        return []
    if size < offset:
        offset = 0
    try:
        with open(audit_path, "rb") as fh:
            fh.seek(offset)
            data = fh.read()
    except OSError:
        return []
    records = []
    for raw in data.decode("utf-8", errors="replace").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def egress_gate_backfill_line(audit_path, offset, target, wait_seconds=3.0):
    """从闸日志回填本次请求的真实 EGRESS 行（闸是事实源）。
    取 offset 之后记录的 egress_line 中 target 匹配的最后一条非空行；等不到返回空串。"""
    deadline = time.time() + wait_seconds
    host = (target or "").split(":")[0].lower()
    while True:
        records = _read_new_gate_records(audit_path, offset)
        matched = ""
        for rec in records:
            line = rec.get("egress_line")
            if not line:
                continue
            rec_target = str(rec.get("target") or "").strip().lower()
            if rec_target and rec_target not in (target.lower(), host):
                continue
            matched = line
        if matched:
            return matched
        if time.time() >= deadline:
            return ""
        time.sleep(0.05)


def request_target_hostport(url):
    """url -> host:port（缺省端口按 scheme 补 443/80），与闸日志 target 对齐。"""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    host = parts.hostname or ""
    if not host:
        return ""
    port = parts.port
    if not port:
        port = 443 if (parts.scheme or "").lower() == "https" else 80
    return "%s:%d" % (host, port)


def smart_encode_url(url: str, safe_path="/:@&=%+,$-~", safe_query="/:@&=%+,$-~"):
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    path = urllib.parse.quote(parts.path or "/", safe=safe_path)
    query = urllib.parse.quote(parts.query, safe=safe_query)
    fragment = urllib.parse.quote(parts.fragment, safe=safe_query)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, query, fragment))


# --url 入口校验：词表首行 BOM/零宽字符会让 URL 静默变形——前缀 BOM 令 httpx 直接拒绝，
# 而路径内的 BOM 会被 percent-encode 成一个"看着正常、实际指向另一个路径"的请求照发到目标。
# 两者都必须在发包前明确报错，不得静默变形、也不得自动 strip（自动修正会把畸形输入
# 伪装成成功，调用方永远发现不了词表有问题）。
_URL_REJECT_CHARS = {
    "\ufeff": "UTF-8 BOM (U+FEFF)",
    "\u200b": "零宽空格 (U+200B)",
    "\u200c": "零宽不连字 (U+200C)",
    "\u200d": "零宽连字 (U+200D)",
    "\u200e": "从左至右标记 (U+200E)",
    "\u200f": "从右至左标记 (U+200F)",
    "\u2060": "词连接符 (U+2060)",
    "\u00a0": "不换行空格 (U+00A0)",
    "\u2028": "行分隔符 (U+2028)",
    "\u2029": "段分隔符 (U+2029)",
}


def url_entry_problem(url: str) -> str:
    """返回 --url 的入口校验错误描述；合法返回空串（不修改 URL，只判定）。

    只拦会让 URL 静默变形的字符：词表 BOM/零宽/不可见空白、控制字符、首尾空白。
    非 ASCII 的正常路径字符（中文等）不放行拦截——它们由 --auto-encode-url 显式处理。
    """
    if not url:
        return "--url 为空"
    if url != url.strip():
        return ("--url 首尾存在空白字符；词表/变量请先 strip() 再传，"
                "否则请求路径与预期不符（收到: %r）" % url[:120])
    for index, ch in enumerate(url):
        name = _URL_REJECT_CHARS.get(ch)
        if name:
            return ("--url 第 %d 个字符是不可见字符 %s；这是词表 BOM/零宽字符的典型残留，"
                    "请按 utf-8-sig 去 BOM（或清洗零宽字符）后重传" % (index + 1, name))
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            return "--url 第 %d 个字符是控制字符 U+%04X" % (index + 1, ord(ch))
    return ""


def encode_form_data(data: str) -> str:
    if not data:
        return data

    def find_key_value_pairs(text):
        pairs = []
        i = 0
        text_len = len(text)

        while i < text_len:
            while i < text_len and text[i] in " \t\n\r":
                i += 1
            if i >= text_len:
                break

            key_start = i
            while i < text_len and text[i] != "=":
                i += 1

            if i >= text_len:
                remaining = text[key_start:].strip()
                if remaining:
                    pairs.append((None, remaining))
                break

            key = text[key_start:i].strip()
            i += 1

            if not key:
                continue

            value_start = i
            value_end = text_len

            j = value_start
            while j < text_len:
                if text[j] == "&":
                    k = j + 1
                    while k < text_len and text[k] in " \t\n\r":
                        k += 1
                    m = k
                    while m < text_len and text[m] not in "=&":
                        m += 1
                    if m < text_len and text[m] == "=":
                        value_end = j
                        i = j + 1
                        break
                j += 1

            value = text[value_start:value_end]
            pairs.append((key, value))

            if value_end < text_len:
                i = value_end + 1
            else:
                break

        return pairs

    pairs = find_key_value_pairs(data)
    parts = []

    for key, value in pairs:
        if key is None:
            parts.append(urllib.parse.quote_plus(value, safe=""))
        else:
            encoded_value = urllib.parse.quote_plus(value, safe="")
            parts.append(f"{key}={encoded_value}")

    return "&".join(parts)


def should_encode_form(headers: httpx.Headers, data: str) -> bool:
    if not data:
        return False
    if not headers:
        return False
    content_type = headers.get("Content-Type")
    if not content_type:
        return False
    return "application/x-www-form-urlencoded" in content_type.lower()


def extract_charset_from_content_type(content_type: str) -> str:
    if not content_type:
        return ""
    parts = content_type.split(";")
    for part in parts[1:]:
        lowered = part.strip().lower()
        if lowered.startswith("charset="):
            return part.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def extract_declared_charset_from_body(data: bytes) -> str:
    if not data:
        return ""
    sample = data[:16384]
    try:
        sample_text = sample.decode("iso-8859-1", errors="ignore")
    except UnicodeDecodeError:
        return ""
    for line in sample_text.splitlines():
        lowered = line.lower()
        if "content-type:" in lowered and "charset=" in lowered:
            charset_index = lowered.index("charset=") + len("charset=")
            remainder = line[charset_index:]
            for separator in [";", " ", "\t"]:
                remainder = remainder.split(separator)[0]
            return remainder.strip().strip('"').strip("'")
    meta_match = re.search(r'charset=["\']?([a-zA-Z0-9_\-.:]+)', sample_text, re.IGNORECASE)
    if meta_match:
        return meta_match.group(1)
    return ""


def decode_body_bytes(data: bytes, headers: httpx.Headers, user_encoding: str = ""):
    attempts = []
    if user_encoding:
        attempts.append(("user", user_encoding))
    header_declared = extract_charset_from_content_type(headers.get("Content-Type", "")) if headers else ""
    if header_declared:
        attempts.append(("header", header_declared))
    body_declared = extract_declared_charset_from_body(data) if not header_declared else ""
    if body_declared:
        attempts.append(("body", body_declared))
    for source, encoding in attempts:
        enc = (encoding or "").strip()
        if not enc:
            continue
        try:
            return data.decode(enc), enc, source
        except (LookupError, UnicodeDecodeError):
            continue
    if charset_from_bytes is not None and data:
        best = charset_from_bytes(data).best()
        if best and best.encoding:
            try:
                return data.decode(best.encoding), best.encoding, "detected"
            except (LookupError, UnicodeDecodeError):
                pass
    if chardet is not None and data:
        detection = chardet.detect(data)
        encoding = detection.get("encoding")
        if encoding:
            try:
                return data.decode(encoding), encoding, "detected"
            except (LookupError, UnicodeDecodeError):
                pass
    try:
        return data.decode("utf-8"), "utf-8", "fallback"
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), "utf-8", "fallback"


def body_decoded_exactly(text: str, encoding: str, data: bytes) -> bool:
    """正文文本是否可无损回编码为原始字节（判定"文本落盘"会不会篡改证据）。

    解码走了 errors=replace 兜底（含非该字符集字节的二进制响应）时回编码必然不等，
    此时正文只能按原始字节落盘——否则存档里的响应本体被 U+FFFD 替换，不再是目标返回的字节。
    """
    if not encoding:
        return not data
    try:
        return text.encode(encoding) == data
    except (LookupError, UnicodeEncodeError):
        return False


def generate_multipart_boundary() -> str:
    return "----dshhttptest" + os.urandom(8).hex()


def escape_multipart_quoted(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def parse_upload_spec(spec: str) -> Tuple[str, str, str, str]:
    """Parse one --upload value: FIELD=@FILE[;filename=NAME][;type=MIME].

    The file path ends at the first ";", so file paths containing ";" are not
    supported (in PowerShell wrap the whole value in single quotes). filename
    defaults to the path basename and mime_type to "" (the caller falls back
    to application/octet-stream).
    """
    text = (spec or "").strip()
    if "=" not in text:
        raise ValueError(f"--upload expects FIELD=@FILE[;filename=NAME][;type=MIME], got: {spec!r}")
    field, remainder = text.split("=", 1)
    field = field.strip()
    if not field:
        raise ValueError("--upload contains an empty field name")
    if "\r" in field or "\n" in field:
        raise ValueError("--upload field name must not contain line breaks")
    if not remainder.startswith("@"):
        raise ValueError(
            f"--upload field {field!r} must reference a local file with '@' (FIELD=@FILE), got: {spec!r}"
        )
    remainder = remainder[1:]
    modifiers = ""
    if ";" in remainder:
        remainder, modifiers = remainder.split(";", 1)
    path = os.path.expanduser(remainder.strip())
    if not path:
        raise ValueError(f"--upload field {field!r} has an empty file path")
    filename = ""
    mime_type = ""
    for modifier in modifiers.split(";"):
        modifier = modifier.strip()
        if not modifier:
            continue
        if "=" not in modifier:
            raise ValueError(f"--upload modifiers must look like filename=NAME or type=MIME, got: {modifier!r}")
        key, value = modifier.split("=", 1)
        key = key.strip().lower()
        value = value.strip().strip("\"'")
        if key == "filename":
            filename = value
        elif key == "type":
            mime_type = value
        else:
            raise ValueError(f"--upload supports only filename= and type= modifiers, got: {key!r}")
    if not filename:
        filename = path.replace("\\", "/").rsplit("/", 1)[-1]
    if "\r" in filename or "\n" in filename:
        raise ValueError("--upload filename must not contain line breaks")
    if "\r" in mime_type or "\n" in mime_type:
        raise ValueError("--upload type must not contain line breaks")
    return field, path, filename, mime_type


def build_multipart_payload(data: str, uploads: List[str], headers: httpx.Headers):
    """Build a multipart/form-data payload from --data k=v fields plus --upload file parts.

    Sets Content-Type (with the boundary) on headers unless one is already
    present: an explicit multipart/form-data Content-Type is kept as-is when
    it carries a boundary, or gets the generated boundary appended; any other
    explicit Content-Type is rejected. Returns (payload, meta).
    """
    if data and data.strip().startswith("@"):
        raise ValueError("--upload cannot be combined with --data @file (raw body mode); pass k=v pairs instead")

    fields: List[Tuple[str, str]] = []
    if data and data.strip():
        if "=" not in data:
            raise ValueError(f"--upload requires --data as k=v[&k=v...] pairs, got: {data!r}")
        # Reuse the shared k=v pair parser (encode_form_data) and undo its
        # URL-encoding instead of duplicating find_key_value_pairs; multipart
        # field values are sent raw, not urlencoded.
        for pair in encode_form_data(data).split("&"):
            if not pair:
                continue
            if "=" in pair:
                key, value = pair.split("=", 1)
            else:
                key, value = pair, ""
            fields.append((urllib.parse.unquote_plus(key), urllib.parse.unquote_plus(value)))

    file_parts: List[Tuple[str, str, str, bytes]] = []
    for spec in uploads:
        name, path, filename, mime_type = parse_upload_spec(spec)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Upload file not found: {path}")
        with open(path, "rb") as fh:
            file_parts.append((name, filename, mime_type or "application/octet-stream", fh.read()))

    blobs = [name.encode("utf-8") for name, _ in fields]
    blobs += [value.encode("utf-8") for _, value in fields]
    blobs += [part[1].encode("utf-8") for part in file_parts]
    blobs += [part[3] for part in file_parts]

    explicit_type = (headers.get("Content-Type") or "").strip()
    user_boundary = ""
    if explicit_type:
        if not explicit_type.lower().startswith("multipart/form-data"):
            raise ValueError(
                "--upload builds a multipart/form-data body but --headers already sets "
                f"Content-Type: {explicit_type!r}; drop that header (the boundary is generated "
                "automatically) or set Content-Type: multipart/form-data"
            )
        for segment in explicit_type.split(";")[1:]:
            candidate = segment.strip()
            if candidate.lower().startswith("boundary="):
                user_boundary = candidate.split("=", 1)[1].strip().strip('"')
                if not user_boundary:
                    raise ValueError(f"explicit Content-Type declares an empty multipart boundary: {explicit_type!r}")
                break

    if user_boundary:
        boundary = user_boundary
    else:
        boundary = ""
        for _ in range(8):
            candidate = generate_multipart_boundary()
            if not any(f"--{candidate}".encode("utf-8") in blob for blob in blobs):
                boundary = candidate
                break
        if not boundary:
            raise ValueError("failed to generate a multipart boundary that does not collide with the upload content")
    marker = f"--{boundary}".encode("utf-8")
    if any(marker in blob for blob in blobs):
        raise ValueError(
            "the multipart boundary collides with field or file content; "
            "drop the explicit boundary so a unique one is generated"
        )

    if not explicit_type:
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif not user_boundary:
        headers["Content-Type"] = f"{explicit_type}; boundary={boundary}"

    boundary_line = f"--{boundary}\r\n".encode("ascii")
    payload = bytearray()
    for name, value in fields:
        payload.extend(boundary_line)
        payload.extend(
            f'Content-Disposition: form-data; name="{escape_multipart_quoted(name)}"\r\n\r\n'.encode("utf-8")
        )
        payload.extend(value.encode("utf-8"))
        payload.extend(b"\r\n")
    for name, filename, mime_type, content in file_parts:
        payload.extend(boundary_line)
        payload.extend(
            (
                f'Content-Disposition: form-data; name="{escape_multipart_quoted(name)}"; '
                f'filename="{escape_multipart_quoted(filename)}"\r\n'
                f"Content-Type: {mime_type}\r\n\r\n"
            ).encode("utf-8")
        )
        payload.extend(content)
        payload.extend(b"\r\n")
    payload.extend(f"--{boundary}--\r\n".encode("ascii"))

    meta = {
        "source": "multipart",
        "mode": "multipart",
        "length": len(payload),
        "charset": None,
        "encoded": False,
    }
    return bytes(payload), meta


def prepare_body(
    data: str,
    headers: httpx.Headers,
    debug: bool = False,
    data_file: str = "",
    form: str = "",
    uploads: Optional[List[str]] = None,
    raw_data: str = "",
):
    meta = {
        "source": "inline",
        "mode": "none",
        "length": 0,
        "charset": None,
        "encoded": False,
    }
    uploads = uploads or []
    if uploads and form:
        raise ValueError("--upload cannot be combined with --form (urlencoded mode); use --data \"k=v\" for extra plain fields")
    if uploads and data_file:
        raise ValueError("--upload cannot be combined with --data-file (raw body mode); choose one of the two")
    if uploads and raw_data:
        raise ValueError("--upload cannot be combined with --raw-data (raw body mode); choose one of the two")
    if raw_data:
        # --raw-data 原始字节直发：文件内容（或 @- stdin）逐字节作为请求体，
        # 不做 URL 编码、不剥引号、不自动设置 Content-Type（显式 -H 才带上）。
        path = raw_data[1:] if raw_data.startswith("@") else raw_data
        if path == "-":
            payload = sys.stdin.buffer.read()
            meta["source"] = "stdin"
        else:
            path = os.path.expanduser(path)
            if not os.path.isfile(path):
                raise FileNotFoundError(f"Raw body file not found: {path}")
            with open(path, "rb") as fh:
                payload = fh.read()
            meta["source"] = path
        meta["mode"] = "raw-bytes"
        meta["length"] = len(payload)
        meta["encoded"] = False
        return payload, meta
    if form:
        content_type = headers.get("Content-Type")
        if content_type and "application/x-www-form-urlencoded" not in content_type.lower():
            raise ValueError("--form requires Content-Type: application/x-www-form-urlencoded")
        fields = parse_form_fields(form)
        processed = urllib.parse.urlencode(fields, doseq=True)
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        payload = processed.encode("utf-8")
        meta["source"] = "form"
        meta["mode"] = "form-urlencoded"
        meta["charset"] = "utf-8"
        meta["encoded"] = True
        meta["length"] = len(payload)
        return payload, meta
    if data_file:
        path = os.path.expanduser(data_file)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Body file not found: {path}")
        with open(path, "rb") as fh:
            payload = fh.read()
        meta["source"] = path
        meta["mode"] = "binary"
        meta["length"] = len(payload)
        return payload, meta
    if uploads:
        return build_multipart_payload(data, uploads, headers)
    if not data:
        return None, meta
    if data.startswith("@"):
        path = data[1:]
        if path == "-":
            payload = sys.stdin.buffer.read()
            meta["source"] = "stdin"
        else:
            path = os.path.expanduser(path)
            if not os.path.isfile(path):
                raise FileNotFoundError(f"Body file not found: {path}")
            with open(path, "rb") as fh:
                payload = fh.read()
            meta["source"] = path
        meta["mode"] = "binary"
        meta["length"] = len(payload)
        return payload, meta
    stripped = data.strip()
    content_type = headers.get("Content-Type")
    if not content_type:
        guessed = ""
        if stripped.startswith("{") or stripped.startswith("["):
            guessed = "application/json"
        elif re.match(r"^[^\s=&]+=", stripped):
            # 单个 k=v（无 &）也算表单体：旧判据要求同时含 = 与 &，导致 `--data "a=1"`
            # 这类单字段 form POST 不自动设 Content-Type，服务端按 raw body 收、字段解析失败。
            guessed = "application/x-www-form-urlencoded"
        elif stripped.startswith("<"):
            guessed = "application/xml"
        if guessed:
            headers["Content-Type"] = guessed
            content_type = guessed
    processed = data
    if should_encode_form(headers, data):
        processed = encode_form_data(data)
        meta["mode"] = "form-urlencoded"
        meta["encoded"] = True
    else:
        normalized = (headers.get("Content-Type") or "").lower()
        if normalized.startswith("application/json"):
            meta["mode"] = "json"
        elif normalized.startswith("multipart/form-data"):
            meta["mode"] = "multipart"
        elif normalized.startswith("text/") or "xml" in normalized:
            meta["mode"] = "text"
        else:
            meta["mode"] = "raw"
    content_type = headers.get("Content-Type")
    charset = extract_charset_from_content_type(content_type) if content_type else ""
    if not charset and meta["mode"] in ("json", "text", "form-urlencoded"):
        charset = "utf-8"
        base = (content_type or "text/plain").split(";")[0].strip()
        headers["Content-Type"] = f"{base}; charset={charset}"
    elif not charset:
        charset = "utf-8"
    body_bytes = processed.encode(charset, errors="surrogatepass")
    meta["charset"] = charset
    meta["length"] = len(body_bytes)
    if debug:
        print("\n===== Debug: Body Encoding =====")
        print(f"Mode: {meta['mode']}")
        print(f"Charset: {charset}")
        print(f"Length: {meta['length']} bytes")
        print(f"Source: {meta['source']}")
        if meta["encoded"]:
            print("Form data was URL-encoded prior to sending.")
    return body_bytes, meta


def probe_connection(url: str, timeout: float, verify_tls: bool, skip: bool):
    metrics = {}
    if skip:
        return metrics
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        return metrics
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    dns_start = time.perf_counter()
    try:
        addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return metrics
    dns_time = time.perf_counter() - dns_start
    family, socktype, proto, _, sockaddr = addr_info[0]
    sock = socket.socket(family, socktype, proto)
    sock.settimeout(timeout or 30.0)
    try:
        connect_start = time.perf_counter()
        sock.connect(sockaddr)
        connect_time = time.perf_counter() - connect_start
        tls_time = 0.0
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            if not verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            try:
                tls_start = time.perf_counter()
                tls_sock = ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
                try:
                    tls_sock.do_handshake()
                    tls_time = time.perf_counter() - tls_start
                finally:
                    tls_sock.close()
            except ssl.SSLError:
                tls_time = 0.0
        else:
            sock.close()
    except OSError:
        sock.close()
        return {"dns_lookup": dns_time}
    metrics["dns_lookup"] = dns_time
    metrics["tcp_connect"] = connect_time
    metrics["tls_handshake"] = tls_time
    metrics["pretransfer"] = dns_time + connect_time + tls_time
    return metrics


def format_metric_value(key: str, value):
    if value is None:
        return "n/a"
    if key in {"http_code", "redirects", "size_download"}:
        return str(int(value))
    if key == "speed_download":
        return f"{value:.2f} B/s"
    return f"{value:.6f}s"


def summarize(values):
    if not values:
        return None
    count = len(values)
    total = sum(values)
    return min(values), total / count, max(values)


def render_request_overview(
    method: str,
    url: str,
    headers: httpx.Headers,
    body_meta: Dict[str, str],
    proxy: str = "",
    trust_env: bool = False,
):
    items = list(headers.items())
    print("\n===== Prepared Request =====")
    print(f"Method: {method}")
    print(f"URL: {url}")
    print(f"Proxy: {mask_url_credentials(proxy) if proxy else '<disabled>'}")
    print(f"Trust Env Proxy: {'true' if trust_env else 'false'}")
    print(f"Headers ({len(items)} total):")
    for key, value in items:
        print(f"  {key}: {value}")
    if body_meta["length"]:
        charset = body_meta.get("charset") or "n/a"
        print(f"Body: {body_meta['length']} bytes ({body_meta['mode']}, charset={charset}, source={body_meta['source']})")
    else:
        print("Body: <empty>")


def compile_response_filter(pattern: str, ignore_case: bool):
    flags = 0
    if ignore_case:
        flags |= re.IGNORECASE
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        print(f"Invalid response_filter regex: {exc}", file=sys.stderr)
        sys.exit(2)


def load_response_filter(pattern: str, pattern_file: str) -> str:
    if not pattern_file:
        return (pattern or "").strip()
    path = os.path.expanduser(pattern_file)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Response filter file not found: {path}")
    with open(path, "r", encoding="utf-8-sig") as fh:
        return fh.read().strip()


def truncate_utf8(text: str, max_bytes: int) -> Tuple[str, bool]:
    if max_bytes <= 0 or not text:
        return text, False
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return truncated, True


def cap_line_entries(entries: List[Tuple[int, str]], max_lines: int) -> Tuple[List[Tuple[int, str]], bool]:
    if max_lines <= 0 or len(entries) <= max_lines:
        return entries, False
    return entries[:max_lines], True


def expand_line_context(line_numbers: List[int], total_lines: int, context: int) -> List[int]:
    if context <= 0:
        return sorted(set(line_numbers))
    included = set()
    for num in line_numbers:
        start = max(1, num - context)
        end = min(total_lines, num + context)
        for i in range(start, end + 1):
            included.add(i)
    return sorted(included)


def format_line_entries(lines: List[str], indices: List[int], ellipsis_gaps: bool = True) -> str:
    if not indices:
        return ""
    chunks = []
    prev = None
    for num in indices:
        if ellipsis_gaps and prev is not None and num > prev + 1:
            chunks.append("  ...")
        chunks.append(f"  L{num}: {lines[num - 1]}")
        prev = num
    return "\n".join(chunks)


def filter_body_by_lines(
    lines: List[str],
    compiled: "re.Pattern",
    invert: bool,
    context_lines: int,
    max_lines: int,
) -> Tuple[str, Dict[str, object]]:
    matched_nums = []
    for idx, line in enumerate(lines, start=1):
        hit = compiled.search(line) is not None
        if invert:
            hit = not hit
        if hit:
            matched_nums.append(idx)
    total = len(lines)
    meta = {
        "mode": "line",
        "total_lines": total,
        "matched_lines": len(matched_nums),
        "invert": invert,
        "truncated": False,
        "byte_truncated": False,
    }
    if not matched_nums:
        return "", meta
    display_nums = expand_line_context(matched_nums, total, context_lines)
    entries = [(n, lines[n - 1]) for n in display_nums]
    entries, line_capped = cap_line_entries(entries, max_lines)
    meta["truncated"] = line_capped
    meta["display_lines"] = len(entries)
    return format_line_entries(lines, [n for n, _ in entries], ellipsis_gaps=context_lines > 0), meta


def filter_body_multiline(
    text: str,
    compiled: "re.Pattern",
    invert: bool,
    max_lines: int,
    dotall: bool,
) -> Tuple[str, Dict[str, object]]:
    flags = compiled.flags
    if dotall:
        pattern = re.compile(compiled.pattern, flags | re.DOTALL | re.MULTILINE)
    else:
        pattern = re.compile(compiled.pattern, flags | re.MULTILINE)
    matches = list(pattern.finditer(text))
    if invert:
        if matches:
            return "", {"mode": "multiline" if not dotall else "full", "total_lines": text.count("\n") + (1 if text else 0), "matched_lines": 0, "invert": True, "truncated": False, "byte_truncated": False}
        output = text
        meta = {"mode": "multiline" if not dotall else "full", "matched_lines": 1, "invert": True, "truncated": False, "byte_truncated": False}
        lines = text.splitlines()
        if max_lines > 0 and len(lines) > max_lines:
            output = "\n".join(lines[:max_lines])
            meta["truncated"] = True
        meta["total_lines"] = len(lines)
        meta["display_lines"] = min(len(lines), max_lines) if max_lines > 0 else len(lines)
        return output, meta
    chunks = []
    for match in matches:
        snippet = match.group(0)
        if "\n" in snippet:
            snippet = snippet.replace("\n", "\\n")
        start_line = text.count("\n", 0, match.start()) + 1
        chunks.append((start_line, f"  @{start_line}: {snippet}"))
    entries, line_capped = cap_line_entries(chunks, max_lines if max_lines > 0 else len(chunks))
    meta = {
        "mode": "multiline" if not dotall else "full",
        "total_lines": text.count("\n") + (1 if text else 0),
        "matched_lines": len(matches),
        "invert": False,
        "truncated": line_capped,
        "byte_truncated": False,
        "display_lines": len(entries),
    }
    return "\n".join(line for _, line in entries), meta


def apply_body_limits_plain(text: str, max_lines: int) -> Tuple[str, Dict[str, object]]:
    lines = text.splitlines()
    meta = {
        "mode": "plain",
        "total_lines": len(lines),
        "matched_lines": len(lines),
        "invert": False,
        "truncated": False,
        "byte_truncated": False,
        "display_lines": len(lines),
    }
    output = text
    if max_lines > 0 and len(lines) > max_lines:
        output = "\n".join(lines[:max_lines])
        meta["truncated"] = True
        meta["display_lines"] = max_lines
    return output, meta


def format_response_body_output(
    decoded_body: str,
    filter_pattern: str,
    filter_mode: str,
    filter_invert: bool,
    filter_ignore_case: bool,
    max_lines: int,
    max_bytes: int,
    preview_lines: int,
    context_lines: int,
    compiled_filter=None,
) -> Tuple[str, Dict[str, object]]:
    text = decoded_body.rstrip("\r\n")
    if not text:
        return "", {"mode": "empty", "total_lines": 0, "matched_lines": 0, "invert": filter_invert, "truncated": False, "byte_truncated": False, "display_lines": 0}

    lines = text.splitlines()
    mode = (filter_mode or "line").strip().lower()
    if mode not in {"line", "multiline", "full"}:
        mode = "line"

    if filter_pattern:
        compiled = compiled_filter or compile_response_filter(filter_pattern, filter_ignore_case)
        if mode == "line":
            output, meta = filter_body_by_lines(lines, compiled, filter_invert, context_lines, max_lines)
        else:
            output, meta = filter_body_multiline(text, compiled, filter_invert, max_lines, dotall=(mode == "full"))
        meta["filter_pattern"] = filter_pattern
        if not output and not filter_invert:
            preview = min(max(preview_lines, 0), len(lines))
            if preview > 0:
                preview_text = format_line_entries(lines, list(range(1, preview + 1)), ellipsis_gaps=False)
                preview_text, byte_truncated = truncate_utf8(preview_text, max_bytes)
                return preview_text, {
                    **meta,
                    "preview": True,
                    "matched_lines": 0,
                    "display_lines": preview,
                    "byte_truncated": byte_truncated,
                }
            return "", {**meta, "preview": False, "matched_lines": 0, "display_lines": 0}
    else:
        output, meta = apply_body_limits_plain(text, max_lines)

    output, byte_truncated = truncate_utf8(output, max_bytes)
    if byte_truncated:
        meta["byte_truncated"] = True
    return output, meta


def print_response_body_summary(meta: Dict[str, object]):
    mode = meta.get("mode")
    if mode == "empty":
        return
    parts = [f"mode={mode}"]
    if meta.get("filter_pattern"):
        parts.append(f"pattern={meta['filter_pattern']!r}")
    if meta.get("invert"):
        parts.append("invert=true")
    total = meta.get("total_lines")
    matched = meta.get("matched_lines")
    displayed = meta.get("display_lines")
    if total is not None and matched is not None:
        parts.append(f"matched {matched}/{total} lines")
    if displayed is not None:
        parts.append(f"showing {displayed}")
    if meta.get("preview"):
        parts.append("preview on zero match")
    if meta.get("truncated"):
        parts.append("line cap applied")
    if meta.get("byte_truncated"):
        parts.append("byte cap applied")
    print(f"[body] {' | '.join(parts)}")


HOSTCTL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hostctl.py")


def _ledger_integer_rps(value) -> int:
    """把 --max-rps 小数折成共享账本可接受的整数 rps（向下取整，最低 1）。

    为什么不在 http_test 侧直接透传小数：账本 hostctl.py 的 CLI 只接受整数
    （`--max-rps` type=int），透传小数会令 tick 子进程直接报错退出，而 tick 是
    best-effort 静默跳过 → 速率账本被无声停用（比限速偏慢更危险）。故统一在此
    取整转发（取慢不取快），并在 main() 一次性提示调用方。
    """
    try:
        rps = float(value)
    except (TypeError, ValueError):
        return 450
    if not (rps > 0):  # NaN / 0 / 负数一律按最慢档处理
        return 1
    return max(1, int(rps))


def _rate_ledger_tick(host, args, direct=False):
    """Best-effort cross-process shared rate limit tick via hostctl.py.

    Fails silently (never blocks or alters the HTTP request): if hostctl.py is
    missing or the subprocess errors/times out, we just skip the tick.

    direct=True（直连模式）时给 hostctl tick 传 --direct，令账本记录追加
    direct_no_proxy: true 字段，供直连累计闸（enforce_proxy_gate b 闸）统计。
    """
    if not host or not os.path.isfile(HOSTCTL_PATH):
        return
    try:
        cmd = [
            sys.executable,
            HOSTCTL_PATH,
            "tick",
            host,
            "--max-rps",
            str(_ledger_integer_rps(getattr(args, "max_rps", None))),
            "--dir",
            args.ledger_dir,
        ]
        if direct:
            cmd.append("--direct")
        cmd.append("--sleep")
        subprocess.run(cmd, capture_output=True, timeout=10)
    except Exception:
        # rate limiting is best-effort; never break the HTTP request
        pass


# ==================== 直连硬闸（机械闸，脚本级强制） ====================
# 背景：2026-09 夜间任务 3406 请求全部直连单出口触发目标聚合限流 → oracle 漂移。
# 本闸在 main() 参数解析后、任何网络请求前调用，代理模式不设请求量闸
# （速率由既有 --rate-ledger 450pps 账本 + 池熔断 500rps 管理），
# 直连模式（proxy.enabled=false）强制：单次预算 300 / 单目标累计 1000 / 内置速率上限由 src-tool-routing §五 WAF 分级决定（WAF③≤100rps/WAF②≤30/WAF①≤3req/s），默认取 WAF③。

DIRECT_GATE_MAX_SINGLE = 300            # 单次调用直连请求预算上限（>即拒绝）
DIRECT_GATE_MAX_CUMULATIVE = 1000       # 单目标直连请求累计上限（>即拒绝）
DIRECT_GATE_MIN_INTERVAL = 1.0 / 100.0  # 直连内置限速：默认 ≤100 rps（WAF③），实际按 --max-rps 传入值收紧

# 直连落账稳定目录：{WORKSPACE_DIR}/.hostctl（不随 cwd 漂移，保证累计闸可跨调用统计）
WORKSPACE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(HOSTCTL_PATH)))
DIRECT_GATE_LEDGER_DIR = os.path.join(WORKSPACE_DIR, ".hostctl")


def _gate_normalize_host(raw):
    """与 hostctl.py normalize_host 同口径：剥掉 scheme/路径/查询/片段，只留 host[:port]。"""
    h = (raw or "").strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    h = h.split("?", 1)[0]
    h = h.split("#", 1)[0]
    return h


def _gate_safe_key(host):
    """与 hostctl.py safe_key 同口径：文件系统安全的账本文件名 key。"""
    return re.sub(r"[^A-Za-z0-9._-]", "_", host)


def _gate_ledger_dirs(args):
    """直连累计闸的统计目录集合：显式 --ledger-dir（含默认值）+ 稳定 workspace 账本目录。"""
    dirs = []
    ledger_dir = (getattr(args, "ledger_dir", "") or "").strip()
    if ledger_dir:
        dirs.append(os.path.abspath(os.path.expanduser(ledger_dir)))
    if DIRECT_GATE_LEDGER_DIR not in dirs:
        dirs.append(DIRECT_GATE_LEDGER_DIR)
    return dirs


def _gate_count_direct_entries(host, dirs):
    """统计各账本目录中 host 的直连请求累计数：direct_no_proxy=true 且 host 匹配的记录。

    覆盖 <safe_key(host)>.jsonl（tick 落账）与 register.jsonl（事件登记，任务口径提及），
    两条来源相加即该 host 的直连累计；读不到/解析失败按 0 计（失败安全，只放行不误杀）。
    """
    total = 0
    key = _gate_safe_key(host)
    # 账本文件名即 safe_key(host[:port])；写入方常按 "host:port" 落账（tick 的常态入参），
    # 按 host(不带端口) 统计时 key 与 "1.2.3.4_8080.jsonl" 不等 ⇒ 同目录下以 key 开头的
    # *.jsonl 一并纳入（逐条仍按 host 字段二次校验）。
    for data_dir in dirs:
        # 账本目录缺失/不可读时跳过该目录，绝不让清单读取失败中断闸判断。
        if not os.path.isdir(data_dir):
            continue
        try:
            names = sorted(
                name for name in os.listdir(data_dir)
                if name == "register.jsonl"
                or (name.endswith(".jsonl") and name.startswith(key))
            )
        except OSError:
            continue
        for name in names:
            path = os.path.join(data_dir, name)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            entry = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(entry, dict):
                            continue
                        if not entry.get("direct_no_proxy"):
                            continue
                        # host 规范化后既可为 host 也可为 host:port（hostctl.py 的 tick 常写入
                        # "1.2.3.4:8080"）；按 host 部分匹配，否则带端口的账本记录永不计入累计闸。
                        if (_gate_normalize_host(str(entry.get("host", ""))).split(":", 1)[0]
                                != host.split(":", 1)[0]):
                            continue
                        total += 1
            except OSError:
                continue
    return total


def _direct_gate_tick(host, ledger_dir):
    """直连模式强制落账：每条直连请求写一条 tick 记录（direct_no_proxy=true，不 --sleep）。

    hostctl.py 可用则经其 tick 落账（格式单一来源）；缺失时按同一 JSONL 格式直写文件。
    任何失败静默跳过（绝不阻断 HTTP 请求），但直连累计闸因此只能统计到历史记录。
    """
    if not host:
        return
    if os.path.isfile(HOSTCTL_PATH):
        cmd = [
            sys.executable,
            HOSTCTL_PATH,
            "tick",
            host,
            "--max-rps",
            "100",  # TODO: 应由调用方按 WAF 档传入（WAF③≤100/WAF②≤30/WAF①≤3 req/s）；_direct_gate_tick 当前无 max_rps 形参，暂取默认 WAF③
            "--dir",
            ledger_dir,
            "--direct",
        ]
        try:
            subprocess.run(cmd, capture_output=True, timeout=10)
        except Exception:
            pass
        return
    try:
        os.makedirs(ledger_dir, exist_ok=True)
        entry = {"t": time.time(), "host": host, "direct_no_proxy": True}
        with open(os.path.join(ledger_dir, _gate_safe_key(host) + ".jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def enforce_proxy_gate(args, config):
    """直连硬闸：在参数解析后、发出任何网络请求前调用。

    判定口径与 main() 的生效代理解析完全一致（CLI --proxy > config pool > config single；
    --no-proxy 一票否决强制按直连闸处理）：
      - 代理模式（CLI --proxy / config proxy enabled 且能解析出代理 URL）→ 直接返回 None，
        不设请求量闸（速率由 --rate-ledger 450pps 账本 + 池熔断 500rps 管理）。
      - 直连模式（proxy.enabled=false、配置缺失或代理解析为空）→ 依次执行：
        a. 单次调用请求预算：--repeat 估算（本脚本无 --count/--file，批量参数即 --repeat；
           单请求调用=1），>300 → 打印 [GATE_BLOCKED] 机读标记并 sys.exit(3)（与 argparse
           的 exit 2 明确区分，消除 Q-G2 陷阱）；
        b. 单目标直连累计闸：统计账本目录中该 host 的 direct_no_proxy=true 记录数，
           >1000 → 打印 [GATE_BLOCKED] 机读标记并 sys.exit(3)；
        c. 直连内置限速：返回非 None 由 main() 把请求间隔抬到 ≥1/3s（≤3 req/s）；
        d. --i-know-direct 显式越闸：跳过 a/b，打印醒目警告（agent 层必须先 ask_user
           请示用户并记录），不退出但逐条强制落账。
    失败安全：读不到 proxy 配置段 → 按直连模式执行（单请求天然放行）并打印提示；
    账本读取失败按 0 计；本函数自身不产生除两条拒绝退出外的任何副作用。
    返回 None=代理模式（无闸）；非 None dict=直连闸上下文（host/ledger_dir/estimate 等）。
    """
    # ---- 代理模式判定（镜像 main() 的解析链，闸与实际路由必须同源）----
    cli_proxy = (getattr(args, "proxy", "") or "").strip()
    no_proxy_flag = bool(getattr(args, "no_proxy", False))
    proxy_pool = []
    try:
        proxy_pool, _pool_strategy = resolve_config_proxy_pool(
            config, (getattr(args, "config", "") or "")
        )
    except Exception:
        # 池文件缺失等：main() 随后会自行报错退出；闸侧按无池处理不误杀
        proxy_pool = []
    config_proxy = ""
    if not proxy_pool:
        try:
            config_proxy = resolve_config_proxy(config)
        except Exception:
            config_proxy = ""

    proxy_mode_active = (not no_proxy_flag) and bool(cli_proxy or proxy_pool or config_proxy)
    if proxy_mode_active:
        return None

    # ---- 直连模式：失败安全提示（读不到 proxy 配置段时按直连闸执行）----
    if not isinstance(config, dict) or not config.get("proxy"):
        config_ref = (getattr(args, "config", "") or "") or default_config_path()
        if not os.path.isfile(config_ref):
            # Q-G3：配置缺失必须每次显式告警，不静默降级。
            print("[GATE_WARN] proxy config not found at %s — running DIRECT with gate; "
                  "enable proxy in config for pool routing" % config_ref)
        else:
            print("[直连闸] 提示：读不到 proxy 配置（文件存在但无 proxy 段），按直连模式执行预算闸"
                  "（单请求默认放行）。")

    estimate = max(1, int(getattr(args, "repeat", 1) or 1))
    parts = urllib.parse.urlsplit(getattr(args, "url", "") or "")
    gate_host = _gate_normalize_host(parts.netloc or "")
    dirs = _gate_ledger_dirs(args)
    cumulative = _gate_count_direct_entries(gate_host, dirs) if gate_host else 0
    override = bool(getattr(args, "i_know_direct", False))

    guidance = (
        "两种合规路径：\n"
        "  1) 在 config/http_test.json 将 proxy.enabled 置 true（走代理池/隧道，"
        "速率由 --rate-ledger 450pps 账本 + 池熔断 500rps 管理，不设请求量闸）；\n"
        "  2) 加 --i-know-direct 显式越闸（不退出但强制落账；\n"
        "     ★越闸后 agent 层必须先 ask_user 请示用户并记录★）。"
    )

    if estimate > DIRECT_GATE_MAX_SINGLE and not override:
        print("[GATE_BLOCKED] reason=单次超预算 estimate=%d cumulative=%d"
              % (estimate, cumulative), file=sys.stderr)
        print("=" * 64, file=sys.stderr)
        print("[直连闸·拒绝] 本次调用预估请求量 %d 超过直连单次预算上限 %d"
              % (estimate, DIRECT_GATE_MAX_SINGLE), file=sys.stderr)
        print("  目标: %s  模式: 直连（config/http_test.json proxy.enabled=false）" % (gate_host or "<无 host>"),
              file=sys.stderr)
        print("  预算口径: 批量参数 --repeat（本脚本无 --count/--file；单请求调用=1）", file=sys.stderr)
        print(guidance, file=sys.stderr)
        print("=" * 64, file=sys.stderr)
        sys.exit(3)

    if gate_host and cumulative > DIRECT_GATE_MAX_CUMULATIVE and not override:
        print("[GATE_BLOCKED] reason=累计超限 estimate=%d cumulative=%d"
              % (estimate, cumulative), file=sys.stderr)
        print("=" * 64, file=sys.stderr)
        print("[直连闸·拒绝] 目标 %s 的直连请求累计 %d 已超过单目标直连累计上限 %d"
              % (gate_host, cumulative, DIRECT_GATE_MAX_CUMULATIVE), file=sys.stderr)
        print("  统计来源: %s 中 direct_no_proxy=true 且 host 匹配的账本记录" % ("; ".join(dirs),),
              file=sys.stderr)
        print(guidance, file=sys.stderr)
        print("=" * 64, file=sys.stderr)
        sys.exit(3)

    if override:
        print("#" * 64)
        print("# ★★★ 直连越闸已生效（--i-know-direct）★★★")
        print("#   agent 层必须先 ask_user 请示用户并记录！")
        print("#   本次仍走直连：单次预算 %d / 单目标累计 %d 两闸已越过；" % (estimate, cumulative))
        print("#   请求仍强制直连内置限速 ≤3 req/s，且逐条强制落账（direct_no_proxy）。")
        print("#" * 64)
    else:
        print("[直连闸] 直连模式：预估 %d/%d（单次），host %s 累计 %d/%d，内置限速 ≤3 req/s"
              % (estimate, DIRECT_GATE_MAX_SINGLE, gate_host or "-", cumulative,
                 DIRECT_GATE_MAX_CUMULATIVE))

    return {
        "mode": "direct",
        "host": gate_host,
        "estimate": estimate,
        "cumulative": cumulative,
        "ledger_dir": DIRECT_GATE_LEDGER_DIR,
        "override": override,
    }


# ==================== 直连硬闸结束 ====================


def record_evidence_to_db(args, evidence_type: str, saved_path: str, workspace: str) -> None:
    """--evidence-db 开启时，把已保存的证据文件同步写入知识库（evidence 表 + 全文索引）。

    通过子进程调用同目录 knowledge_db.py put-evidence，不直接 import：
    本脚本被大量复用，直接 import 会在未安装 psycopg2 的环境下炸掉所有
    不发知识库的调用场景；子进程方式只有 --evidence-db 开启才触发，且
    任何失败（脚本缺失/超时/非 0 退出）只打印警告，不中断 HTTP 测试主流程。
    """
    if not args.evidence_db or not saved_path:
        return
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge_db.py")
    if not os.path.isfile(script):
        print(f"[!] 证据入库失败（不影响主流程）：未找到知识库脚本 {script}", file=sys.stderr)
        return
    cmd = [
        sys.executable, script, "put-evidence",
        "--finding", (args.finding_id or "").strip(),
        "--target", (args.target or "").strip(),
        "--workspace", workspace,
        "--type", evidence_type,
        "--path", saved_path,
        "--desc", args.evidence_desc or "",
        "--content-file", saved_path,
    ]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace",
        )
    except Exception as exc:  # 拉起失败/超时等任何异常都只降级为告警
        print(f"[!] 证据入库失败（不影响主流程）：{exc}", file=sys.stderr)
        return
    if result.returncode == 0:
        match = re.search(r"evidence_id=(\d+)", result.stdout or "")
        evidence_id = match.group(1) if match else "unknown"
        print(f"[+] 证据已入库: evidence_id={evidence_id} ({evidence_type}: {saved_path})")
    else:
        detail = (result.stderr or result.stdout or "").strip()
        print(f"[!] 证据入库失败（不影响主流程）：{detail}", file=sys.stderr)


def append_json_log(fh, entry: Dict[str, object]) -> None:
    """--json-log：每完成一次请求（含失败）追加一行 JSON 到已打开的句柄。

    字段口径：body_len 仅 body 字节数（与 metrics["size_download"] 同源，
    均取 len(body_buffer)，不含响应头）；body_sha1_8 为 body 原始字节的
    SHA1 前 8 位。写失败只告警 stderr，绝不改变请求主流程与既有输出。
    """
    if fh is None:
        return
    try:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()
    except OSError as exc:
        print(f"[failed to append json log: {exc}]", file=sys.stderr)


def _reconfigure_stdio():
    """把 stdout/stderr 兜底为 utf-8 + errors=replace。

    为什么必须做：GBK 控制台下，真实 URL/响应正文/落盘路径里的非 GBK 字符（emoji、其它
    非 GBK 码位）会让 print 抛 UnicodeEncodeError，进程在发请求前就以 exit 1 崩掉。
    这里只改流的编码策略，不改任何输出文本；不可编码字符按 replace 呈现而非中断。
    """
    for stream in (sys.stdout, sys.stderr):
        if not hasattr(stream, "reconfigure"):
            continue  # 被替换成自定义/包装流时无 reconfigure
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass  # 重定向/管道等不可重配的流：编码仍由 PYTHONIOENCODING 或默认策略决定


def main():
    _reconfigure_stdio()  # 必须早于任何打印（含 argparse 的 usage/error 输出）
    parser = argparse.ArgumentParser(
        description="Pure Python HTTP testing helper powered by httpx",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "批量/多路径说明：本工具一次只测一个 --url，**没有 --file 参数**；"
            "批量降级（多路径/词表逐个探测）请走 dir_probe.py --paths-file <路径文件>，"
            "由它逐条调用本工具，不要在本工具上找不存在的 --file。\n"
            "出口档位：B1=本地直连白名单，不得带代理/隧道；B1 带 --proxy/config 代理在发包前"
            "以 exit 2 拒绝（正确做法是按 B1 委派且不带代理；或改用 B2/B3 池、B4 VPS 档）。\n"
            "--i-know-direct 越闸横幅要求 agent 层先 ask_user 并记录；子代理继承主代理预授权："
            "若 objective.md 已有 allow 行显式预授权直连越闸，子代理视为已获继承授权、无需逐次"
            " ask_user；无该 allow 行则每次越闸前必须 ask_user。"
        ),
    )
    parser.add_argument("--url", required=True)
    parser.add_argument("--method", default="GET")
    body_group = parser.add_mutually_exclusive_group()
    body_group.add_argument("--data", default="",
                            help="请求体原始值：按 Content-Type 语义做单次处理（form 类型做一次 URL 编码："
                                 "原始值进、编码值出；传预编码值会被二次编码；经 shell 层传参时引号会被剥）")
    body_group.add_argument("--data-file", dest="data_file", default="")
    body_group.add_argument("--form", default="")
    body_group.add_argument("--raw-data", dest="raw_data", default="",
                            help="原始字节直发：读取指定文件（支持 @file 与 @-stdin 语义）的内容作为请求体"
                                 "逐字节发送——不做任何 URL 编码、不剥引号、不自动设置 Content-Type"
                                 "（需要时用 --headers 显式指定）；配合 --save-request 落盘时请求体与源文件"
                                 "逐字节一致。编码语义对照：--data=原始值单次 URL 编码（shell 层引号会被剥，"
                                 "预编码值二次编码）；--raw-data=原始字节直发")
    parser.add_argument("--upload", dest="upload", action="append", default=[],
                        metavar="FIELD=@FILE[;filename=NAME][;type=MIME]",
                        help="原生 multipart/form-data 文件上传，可重复多次；自动生成 boundary 并自动设置"
                             "Content-Type: multipart/form-data; boundary=...（无需手动传 Content-Type）。"
                             "可与 --data \"k=v\" 普通字段同用；与 --data-file/--form 互斥。"
                             "PowerShell 传含分号的值必须整体用单引号包裹，如："
                             " --upload 'file=@C:\\evidence\\shell.aspx;filename=shell.aspx;type=application/x-aspx'")
    # -H/--headers 可重复多次：每次一个值，全部累积进请求头（第二次 -H 不再覆盖第一次）。
    # 每个值仍走 parse_headers 既有解析（JSON 对象/数组、"K: V" 分行、PowerShell 去引号兜底），
    # 同名头按命令行顺序全部进 httpx.Headers，多值合并语义交给 httpx。
    parser.add_argument("--headers", "-H", dest="headers", action="append", default=[],
                        type=str, metavar="HEADERS",
                        help="请求头，可重复多次（如 -H 'A: 1' -H 'B: 2'）；每次一个值全部累积，"
                             "第二次 -H 不再覆盖第一次；支持 'K: V'、多行、JSON 对象/数组")
    parser.add_argument("--cookies", default="")
    parser.add_argument("--user-agent", dest="user_agent", default="")
    parser.add_argument("--egress-tier", dest="egress_tier", default="",
                        help="本次委派的出口档位 B1/B2/B3/B4/B5（定义见 src-tool-routing.md §三/§五）；"
                             "只影响证据里的 EGRESS 自证行（tier=<值> src=cli）。不传则用显式默认 "
                             "B2 (src=default)：工具不按目标名推断档位。mode 由【档位 + 本次实测出口】"
                             "确定性推导（B2/B3 经代理=pool、B4 经代理=vps、未经代理一律 direct），"
                             "与调用方声明无关；B1（直连白名单档）带代理、B5（封存档）发请求均在发包前"
                             "以退出码 2 拒绝")
    parser.add_argument("--proxy", default="")
    parser.add_argument("--egress", default="",
                        help="命名出口（egress profile）名：本次请求走该 profile 的闸（端口/上游/审计按名字派生，"
                             "与目标 IP 无关）；缺省读 env EGRESS_PROFILE；都没有则走旧逻辑。"
                             "传 --egress 等价于对该 profile 开 EGRESS_GATE=1")
    parser.add_argument("--no-proxy", dest="no_proxy", action="store_true")
    parser.add_argument("--config", default=default_config_path())
    parser.add_argument("--timeout", default="")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--delay", default="0")
    parser.add_argument("--additional-args", dest="additional_args", default="")
    parser.add_argument("--action", default="")
    parser.add_argument("--include-headers", dest="include_headers", action="store_true")
    parser.add_argument("--no-include-headers", dest="include_headers", action="store_false")
    parser.add_argument("--auto-encode-url", dest="auto_encode_url", action="store_true")
    parser.add_argument("--no-auto-encode-url", dest="auto_encode_url", action="store_false")
    parser.add_argument("--follow-redirects", dest="follow_redirects", action="store_true")
    parser.add_argument("--allow-insecure", dest="allow_insecure", action="store_true")
    parser.add_argument("--verbose-output", dest="verbose_output", action="store_true")
    parser.add_argument("--show-command", dest="show_command", action="store_true")
    parser.add_argument("--no-show-command", dest="show_command", action="store_false")
    parser.add_argument("--show-summary", dest="show_summary", action="store_true")
    parser.add_argument("--no-show-summary", dest="show_summary", action="store_false")
    parser.add_argument("--debug", dest="debug", action="store_true")
    parser.add_argument("--response-encoding", dest="response_encoding", default="")
    parser.add_argument("--download", dest="download", default="")
    parser.add_argument("--save-request", dest="save_request", default="",
                        help="Save the exact HTTP raw request (request line + all headers + body) to this file, "
                             "replayable as-is in Burp Repeater or any raw HTTP sender. "
                             "末尾追加一行 EGRESS 出口自证（tier/src/mode/proxy，由本次请求实际使用的连接判定；"
                             "校验器 tools/verify_egress.py）")
    parser.add_argument("--save-response", dest="save_response", default="",
                        help="Save the exact HTTP raw response (status line + headers + blank line + body) to this file; "
                             "with --repeat N use {i} for per-run filenames, otherwise only run #1 is saved. "
                             "末尾追加一行 EGRESS 出口自证（tier/src/mode/proxy，由本次请求实际使用的连接判定；"
                             "字节级判据须先剥掉末尾的 EGRESS 行）")
    parser.add_argument("--json-log", dest="json_log", default="",
                        help="每次请求追加一行 JSON 到该文件（append 模式，与 --save-request/--save-response 可同用）："
                             "{\"t\":epoch,\"method\",\"url\",\"status\",\"body_len\"(仅 body 字节数，与 size_download 同口径),"
                             "\"body_sha1_8\"(body 字节 SHA1 前 8 位),\"ts\"(响应 Date 头或空),\"content_type\"}；"
                             "请求失败（连接/超时）也落一行：status=0 并附 error 字段，保证账面无缺口")
    parser.add_argument("--evidence-db", dest="evidence_db", action="store_true",
                        help="保存证据文件的同时写入 PostgreSQL 知识库（同目录 knowledge_db.py put-evidence）；"
                             "需要同时提供 --finding-id 与 --target，入库失败只告警不中断主流程")
    parser.add_argument("--finding-id", dest="finding_id", default="",
                        help="证据关联的漏洞编号（如 INJ-001），--evidence-db 开启时必填")
    parser.add_argument("--target", default="",
                        help="证据关联的目标域名（如 example.com），--evidence-db 开启时必填；"
                             "注意这会覆盖请求头里的 Host 语义，仅用于知识库归属，不影响实际请求")
    parser.add_argument("--evidence-desc", dest="evidence_desc", default="",
                        help="证据描述，写入知识库 description 字段并参与全文检索")
    response_filter_group = parser.add_mutually_exclusive_group()
    response_filter_group.add_argument("--response-filter", dest="response_filter", default="")
    response_filter_group.add_argument("--response-filter-file", dest="response_filter_file", default="")
    parser.add_argument("--response-filter-mode", dest="response_filter_mode", default="line")
    parser.add_argument("--response-filter-invert", dest="response_filter_invert", action="store_true")
    parser.add_argument("--no-response-filter-invert", dest="response_filter_invert", action="store_false")
    parser.add_argument("--response-filter-ignore-case", dest="response_filter_ignore_case", action="store_true")
    parser.add_argument("--no-response-filter-ignore-case", dest="response_filter_ignore_case", action="store_false")
    parser.add_argument("--response-max-lines", dest="response_max_lines", type=int, default=0)
    parser.add_argument("--response-max-bytes", dest="response_max_bytes", type=int, default=0)
    parser.add_argument("--response-preview-lines", dest="response_preview_lines", type=int, default=5)
    parser.add_argument("--response-context-lines", dest="response_context_lines", type=int, default=0)
    parser.add_argument("--rate-ledger", dest="rate_ledger", default="",
                        help="Shared rate ledger key for this target, host:port (e.g. 1.2.3.4:8080). "
                             "Default: derived from --url (host[:port] of the target), so concurrent "
                             "processes against the same target share one ledger instead of each "
                             "counting on its own. Use --no-rate-ledger to turn it off.")
    parser.add_argument("--no-rate-ledger", dest="no_rate_ledger", action="store_true",
                        help="禁用 --rate-ledger 的默认行为（默认会用 --url 的 host[:port] 自动分账）")
    parser.add_argument("--max-rps", dest="max_rps", type=float, default=450,
                        help="Max requests per second for the shared rate ledger (default 450). "
                             "接受小数（如 0.5）；共享账本 hostctl 只支持整数 rps，小数按向下取整"
                             "（最低 1，取慢不取快）转发并在 stdout 提示")
    # 默认取稳定 workspace 账本目录（绝对路径，与直连累计闸同一常量 DIRECT_GATE_LEDGER_DIR）：
    # cwd 相对默认会让不同 cwd 的子代理各建一本 .hostctl，跨进程并发计账随之失效。
    parser.add_argument("--ledger-dir", dest="ledger_dir",
                        default=DIRECT_GATE_LEDGER_DIR,
                        help=f"Directory for the shared rate ledger (default {DIRECT_GATE_LEDGER_DIR}"
                             "，绝对路径，不随 cwd 漂移；与直连累计闸统计目录一致)")
    parser.add_argument("--i-know-direct", dest="i_know_direct", action="store_true",
                        help="直连越闸：显式跳过直连模式两道闸（单次预算 300 / 单目标累计 1000），"
                             "不退出但逐条强制落账（direct_no_proxy）；仍受直连内置限速 ≤3 req/s 约束。"
                             "★越闸后 agent 层必须先 ask_user 请示用户并记录★；例外：子代理继承主代理"
                             "预授权——objective.md 已有 allow 行预授权直连时免逐次 ask_user（详见 --help 末尾）")
    parser.set_defaults(
        include_headers=True,
        auto_encode_url=False,
        follow_redirects=False,
        allow_insecure=False,
        verbose_output=False,
        show_command=True,
        show_summary=True,
        debug=False,
        response_filter_invert=False,
        response_filter_ignore_case=False,
        i_know_direct=False,
    )
    args = parser.parse_args()

    # 命名出口（egress profile）：--egress 显式优先，其次 env EGRESS_PROFILE（窗口默认）。
    egress_profile = ((getattr(args, "egress", "") or "").strip()
                      or (os.environ.get("EGRESS_PROFILE") or "").strip())
    # EGRESS_GATE 进程级开关（默认关；非法值 fail loud 退出码 2；与直连声明冲突同样退出码 2）。
    gate_on, gate_env_error = egress_gate_env_state()
    if gate_env_error:
        print("错误: " + gate_env_error, file=sys.stderr)
        sys.exit(2)
    if egress_profile:
        if os.environ.get("EGRESS_GATE", "").strip().lower() in ("0", "off", "false", "no"):
            print("错误: 指定了 egress profile %r 但 EGRESS_GATE 被显式关闭（EGRESS_GATE=0）——冲突（退出码 2）。"
                  % egress_profile, file=sys.stderr)
            sys.exit(2)
        gate_on = True
    gate_port = 0
    gate_url = ""
    gate_audit_path = ""
    gate_audit_offset = 0
    if gate_on:
        if egress_profile:
            gate_port = eprof.profile_port(egress_profile)
        else:
            gate_port, gate_port_error = egress_gate_port()
            if gate_port_error:
                print("错误: " + gate_port_error, file=sys.stderr)
                sys.exit(2)
        gate_url = egress_gate_url(gate_port)
        conflict = egress_gate_conflict_reason(args, gate_url)
        if conflict:
            print("错误: " + conflict + ("（egress profile=%s）" % egress_profile
                                         if egress_profile else "（EGRESS_GATE=1）"),
                  file=sys.stderr)
            sys.exit(2)
        args.proxy = gate_url
        args.no_proxy = False
        args.i_know_direct = False

    # --url 入口校验 fail loud：畸形 URL（词表 BOM/零宽字符残留）必须在发包前拦下。
    url_problem = url_entry_problem(args.url)
    if url_problem:
        print(f"错误: {url_problem}", file=sys.stderr)
        print("错误: 拒绝发出畸形请求（既不静默变形也不自动修正）；退出码 2 = 参数校验失败。",
              file=sys.stderr)
        sys.exit(2)

    # 出口档位（EGRESS 自证行用）：显式默认值 + 记录来源；非法取值 fail loud（退出码 2 = 参数校验失败）。
    egress_tier = (args.egress_tier or "").strip().upper()
    if egress_tier:
        if egress_tier not in EGRESS_TIERS:
            print("错误: --egress-tier 只接受 %s，收到 %r（档位定义见 src-tool-routing.md §三/§五）。"
                  % ("/".join(EGRESS_TIERS), args.egress_tier), file=sys.stderr)
            sys.exit(2)
        egress_tier_source = EGRESS_SRC_CLI
    else:
        egress_tier = DEFAULT_EGRESS_TIER
        egress_tier_source = EGRESS_SRC_DEFAULT

    # B5 是封存档（不调用）：取值合法但档位不可执行 → 参数解析阶段即拒绝（退出码 2），
    # 早于配置加载与任何网络/落盘副作用。B1 带代理的冲突需先解析出口，在下方预检里拦。
    if egress_tier == "B5":
        egress_tier_refuse("B5", False)

    # 小数 --max-rps 一次性提示：共享账本只认整数 rps，此处已向下取整（取慢不取快）。
    if float(args.max_rps) != int(_ledger_integer_rps(args.max_rps)):
        print("[--max-rps] %.6g 是小数，而共享速率账本 hostctl 只支持整数 rps → 按 %d 转发"
              "（向下取整，取慢不取快）；需要精确节流请用 --delay。"
              % (args.max_rps, _ledger_integer_rps(args.max_rps)))

    # --evidence-db 参数校验 fail loud：缺关联字段直接退出，避免证据入库后无法检索。
    evidence_workspace = ""
    if args.evidence_db:
        if not (args.finding_id or "").strip():
            print("错误: --evidence-db 需要同时提供 --finding-id <漏洞编号>（如 INJ-001），"
                  "证据记录必须关联漏洞编号才能在知识库中检索。", file=sys.stderr)
            sys.exit(2)
        if not (args.target or "").strip():
            print("错误: --evidence-db 需要同时提供 --target <目标域名>（如 example.com），"
                  "证据记录必须归属靶标才能在知识库中检索。", file=sys.stderr)
            sys.exit(2)
        evidence_workspace = "{}_{}".format(
            (args.target or "").strip().lower(), time.strftime("%Y%m%d_%H%M%S"))

    # 配置缺失 fail loud：缺失配置会让 proxy_mode 落回 none 并静默直连目标（绕过代理池），
    # 调用方无感。退出码 4 = 配置缺失（2 已被 argparse 占用，3 已被直连闸 [GATE_BLOCKED] 占用）。
    config_problem = config_path_problem(args.config)
    if config_problem:
        if gate_on:
            print("[CONFIG_MISSING] EGRESS_GATE=1 需要配置 %s: %s；闸模式缺配置拒绝执行（退出码 4）。"
                  % (args.config, config_problem), file=sys.stderr)
            sys.exit(4)
        direct_path_declared = bool(args.no_proxy or args.i_know_direct)
        cli_proxy_declared = bool((args.proxy or "").strip())
        if config_path_explicitly_passed():
            print("[CONFIG_MISSING] --config %s: %s" % (args.config, config_problem),
                  file=sys.stderr)
            print("[CONFIG_MISSING] 显式指定的配置文件不可用，拒绝以无配置状态继续执行。",
                  file=sys.stderr)
            sys.exit(4)
        if direct_path_declared:
            print("[CONFIG_MISSING] 默认配置 %s: %s — 调用方已显式声明直连路径"
                  "（--no-proxy/--i-know-direct），本次不依赖配置，继续执行。"
                  % (args.config, config_problem), file=sys.stderr)
        elif cli_proxy_declared:
            print("[CONFIG_MISSING] 默认配置 %s: %s — 调用方已用 --proxy 指定出口，"
                  "本次不依赖配置，继续执行。" % (args.config, config_problem),
                  file=sys.stderr)
        else:
            print("[CONFIG_MISSING] 默认配置 %s: %s" % (args.config, config_problem),
                  file=sys.stderr)
            print("[CONFIG_MISSING] 无配置且未声明代理/直连路径 → 本次会静默退化为直连，"
                  "拒绝继续执行。", file=sys.stderr)
            sys.exit(4)

    try:
        config = load_http_test_config(args.config)
    except ValueError as exc:
        print(f"Config preparation failed: {exc}", file=sys.stderr)
        sys.exit(1)

    if gate_on:
        if egress_profile:
            try:
                prof = eprof.resolve_profile(config, args.config, egress_profile)
            except eprof.ProfileError as exc:
                code = 2 if exc.code == "unknown_profile" else 4
                print("错误: %s（egress profile=%s）" % (exc, egress_profile), file=sys.stderr)
                sys.exit(code)
            if (egress_tier_source == EGRESS_SRC_CLI and prof["tier"]
                    and egress_tier != prof["tier"]):
                print("错误: --egress-tier %s 与 profile %r 推导档位 %s 不符（退出码 2）。"
                      % (egress_tier, egress_profile, prof["tier"]), file=sys.stderr)
                sys.exit(2)
            env_audit = (os.environ.get("EGRESS_GATE_AUDIT") or "").strip()
            if env_audit and os.path.abspath(env_audit) != os.path.abspath(prof["audit"]):
                print("错误: EGRESS_GATE_AUDIT=%s 与 profile %r 的审计路径 %s 冲突（退出码 2）。"
                      % (env_audit, egress_profile, prof["audit"]), file=sys.stderr)
                sys.exit(2)
            gate_audit_path = prof["audit"]
            ensure_profile = egress_profile
        else:
            gate_audit_path = egress_gate_audit_path(args)
            ensure_profile = ""
        ok_gate, gate_detail = egress_gate_ensure(gate_port, args.config, gate_audit_path,
                                                  profile=ensure_profile)
        if not ok_gate:
            print("[EGRESS_GATE] 闸不可用（退出码 5）：%s" % gate_detail, file=sys.stderr)
            sys.exit(5)
        try:
            gate_audit_offset = os.path.getsize(gate_audit_path)
        except OSError:
            gate_audit_offset = 0
        print("[EGRESS_GATE] 闸模式已启用: %s（%s）；闸日志=%s%s"
              % (gate_url, gate_detail, gate_audit_path,
                 ("；profile=%s" % egress_profile) if egress_profile else ""), file=sys.stderr)

    # 直连硬闸：代理模式直接放行；直连模式执行预算/累计/内置限速（--i-know-direct 可越闸）。
    # 必须在发出任何网络请求前调用。
    direct_gate = enforce_proxy_gate(args, config)

    try:
        proxy_pool, proxy_pool_strategy = resolve_config_proxy_pool(config, args.config)
    except FileNotFoundError as exc:
        print(f"Config preparation failed: {exc}", file=sys.stderr)
        sys.exit(1)
    config_proxy = "" if proxy_pool else resolve_config_proxy(config)
    # 配置声明过的出口端点集合：**只**用于 EGRESS 冲突诊断输出（见 egress_tier_refuse 的 detail），
    # 不参与 mode 判定——mode 由档位 + 实测出口推导（config 端点集归类会随部署漂移）。
    configured_egress_endpoints = set()
    if proxy_pool:
        configured_egress_endpoints = {
            endpoint for endpoint in (proxy_host_port(item) for item in proxy_pool) if endpoint
        }
    elif config_proxy:
        endpoint = proxy_host_port(config_proxy)
        if endpoint:
            configured_egress_endpoints = {endpoint}
    configured_egress_endpoints = {endpoint.lower() for endpoint in configured_egress_endpoints}
    effective_proxy = ""
    proxy_mode = "none"
    cli_proxy_arg = (args.proxy or "").strip()
    if not args.no_proxy:
        cli_proxy = cli_proxy_arg
        if cli_proxy:
            effective_proxy = cli_proxy
            proxy_mode = "single"
            proxy_pool = []
        elif proxy_pool:
            proxy_mode = "pool"
        elif config_proxy:
            effective_proxy = config_proxy
            proxy_mode = "single"
        elif isinstance(config.get("proxy"), dict) and str(config["proxy"].get("mode", "")).strip().lower() == "pool" and str_to_bool(config["proxy"].get("enabled", True)):
            print("Config preparation failed: proxy pool is enabled but empty", file=sys.stderr)
            sys.exit(1)

    # 档位↔出口自洽预检：在任何网络请求、任何证据落盘之前 fail loud（退出码 2）。
    #   B5 封存档（不调用）⇒ 本档不得发出任何请求；
    #   B1 直连白名单档 ⇒ 不允许经代理/隧道出口。
    # 提前到 --save-request 落盘之前：否则 --save-request 会留下一个没有 EGRESS 行的半成品存档。
    # trust_env 注入的 env 代理在此读不到（httpx 构造客户端时才解析 HTTP(S)_PROXY），
    # 由 egress_attestation_line 在每发请求前再拦一次（同一失败口径与退出码）。
    proxy_will_be_used = (not args.no_proxy) and bool(cli_proxy_arg or proxy_pool or config_proxy)
    if egress_tier_refusal_reason(egress_tier, proxy_will_be_used):
        egress_tier_refuse(
            egress_tier,
            proxy_will_be_used,
            "预检解析出的出口路径: --proxy=%s / config 代理池=%d 条 / config 单条隧道=%s / --no-proxy=%s"
            % ("有" if cli_proxy_arg else "无", len(proxy_pool),
               "有" if config_proxy else "无", bool(args.no_proxy)),
        )

    try:
        response_filter = load_response_filter(args.response_filter, args.response_filter_file)
    except FileNotFoundError as exc:
        print(f"Response filter preparation failed: {exc}", file=sys.stderr)
        sys.exit(1)
    response_max_lines = max(0, args.response_max_lines or 0)
    response_max_bytes = max(0, args.response_max_bytes or 0)
    response_preview_lines = max(0, args.response_preview_lines if args.response_preview_lines is not None else 5)
    response_context_lines = max(0, args.response_context_lines or 0)
    compiled_response_filter = None
    if response_filter:
        compiled_response_filter = compile_response_filter(
            response_filter, args.response_filter_ignore_case
        )

    repeat = max(1, args.repeat)
    # --rate-ledger 默认取 --url 的 host[:port]（不是默认关闭）：多子代理/多进程并发打同一目标时
    # 自动共享同一本账，防止各自独立计数导致对该目标的总速率超限。取值口径与 hostctl.py
    # normalize_host / _gate_normalize_host 一致（剥 scheme/路径/凭据，保留端口）。
    rate_ledger_host = (args.rate_ledger or "").strip()
    if getattr(args, "no_rate_ledger", False):
        rate_ledger_host = ""
    elif not rate_ledger_host:
        try:
            _ledger_parts = urllib.parse.urlsplit(args.url if isinstance(args.url, str) else "")
            rate_ledger_host = _ledger_parts.hostname or ""
            # IPv6 字面量：hostname 会剥掉方括号，拼回去以与人工传参格式一致
            if rate_ledger_host and ":" in rate_ledger_host and not rate_ledger_host.startswith("["):
                rate_ledger_host = f"[{rate_ledger_host}]"
            if rate_ledger_host and _ledger_parts.port:
                rate_ledger_host = f"{rate_ledger_host}:{_ledger_parts.port}"
        except ValueError:
            # 畸形端口等 urlsplit 异常：不启用账本，绝不影响发包路径（URL 本身另有入口校验）
            rate_ledger_host = ""
    try:
        delay_between = float(args.delay or "0")
        if delay_between < 0:
            delay_between = 0.0
    except ValueError:
        delay_between = 0.0
    if direct_gate and delay_between < DIRECT_GATE_MIN_INTERVAL:
        # 直连内置限速（闸 c）：下限取 DIRECT_GATE_MIN_INTERVAL（默认 ≤100 rps / WAF③，见 src-tool-routing §五）。
        # 不破坏既有 --rate-ledger 逻辑：代理模式走账本（此处不生效），直连模式在此强制。
        delay_between = DIRECT_GATE_MIN_INTERVAL

    prepared_url = smart_encode_url(args.url) if args.auto_encode_url else args.url
    method = (args.method or "GET").upper()

    # 多次 -H 累积：逐段解析后按命令行顺序合并（parse_headers 保持单值语义不变，便于其它复用方）。
    headers_list = []
    for raw_header in args.headers:
        headers_list.extend(parse_headers(raw_header))
    headers = httpx.Headers(headers_list)
    if args.user_agent:
        headers["User-Agent"] = args.user_agent

    body_bytes = None
    body_meta = {
        "source": "inline",
        "mode": "none",
        "length": 0,
        "charset": None,
        "encoded": False,
    }
    try:
        body_bytes, body_meta = prepare_body(
            args.data,
            headers,
            args.debug,
            args.data_file,
            args.form,
            args.upload,
            raw_data=args.raw_data,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Body preparation failed: {exc}", file=sys.stderr)
        sys.exit(1)

    cookie_dict = parse_cookies(args.cookies)
    cookie_jar = httpx.Cookies()
    for name, value in cookie_dict.items():
        cookie_jar.set(name, value)

    additional_options = parse_additional_options(args.additional_args)

    # --save-request 存档的 EGRESS 自证行在循环内（run #1 实际出口确定后）追加：
    # 池模式下 run #1 选中的代理到那时才定，提前写只能是猜测。
    save_request_target = ""
    if args.save_request:
        save_target = os.path.expanduser(args.save_request)
        raw_lines = [f"{method} {urllib.parse.urlsplit(prepared_url).path or '/'}"
                     + (f"?{urllib.parse.urlsplit(prepared_url).query}" if urllib.parse.urlsplit(prepared_url).query else "")
                     + f" HTTP/1.1"]
        host_header = None
        has_cookie_header = False
        for key, value in headers.items():
            if key.lower() == "host":
                host_header = value
            has_cookie_header = has_cookie_header or key.lower() == "cookie"
            raw_lines.append(f"{key}: {value}")
        if host_header is None:
            parts = urllib.parse.urlsplit(prepared_url)
            netloc = parts.netloc or ""
            raw_lines.append(f"Host: {netloc}")
        if cookie_dict and not has_cookie_header:
            raw_lines.append("Cookie: " + "; ".join(f"{name}={value}" for name, value in cookie_dict.items()))
        if body_bytes is not None:
            raw_lines.append(f"Content-Length: {len(body_bytes)}")
        raw_lines.append("")
        if body_bytes is not None:
            raw_lines.append(body_bytes.decode("latin-1", errors="replace"))
        try:
            if os.path.dirname(save_target):
                os.makedirs(os.path.dirname(save_target), exist_ok=True)
            if body_meta.get("mode") in ("multipart", "raw-bytes") and body_bytes is not None:
                # Multipart bodies carry binary file content, and --raw-data
                # promises a byte-exact body (source file == sent bytes ==
                # saved request body). Write the saved request byte-exact
                # instead of the latin-1 decode + utf-8 write used for text
                # bodies, so Burp Repeater replay is exact.
                raw_bytes = "\r\n".join(raw_lines[:-1]).encode("utf-8") + b"\r\n" + body_bytes
                with open(save_target, "wb") as fh:
                    fh.write(raw_bytes)
            else:
                raw_text = "\r\n".join(raw_lines)
                if not raw_text.endswith("\r\n"):
                    raw_text += "\r\n"
                with open(save_target, "w", encoding="utf-8", newline="") as fh:
                    fh.write(raw_text)
            print(f"[saved raw request to file: {save_target}]")
            save_request_target = save_target
            record_evidence_to_db(args, "request", save_target, evidence_workspace)
        except OSError as exc:
            print(f"[failed to save raw request to {save_target}: {exc}]", file=sys.stderr)

    timeout_value = None
    if args.timeout:
        try:
            timeout_value = float(args.timeout)
        except ValueError:
            timeout_value = None
    timeout = httpx.Timeout(timeout_value or 60.0)

    client_kwargs = {
        "timeout": timeout,
        "verify": not args.allow_insecure,
        "follow_redirects": args.follow_redirects,
        "cookies": cookie_jar,
        # Honor HTTP_PROXY/HTTPS_PROXY/ALL_PROXY env vars (the dsh-proxy
        # master switch publishes them) unless --no-proxy or an explicit
        # --proxy/config proxy is supplied below.
        "trust_env": True,
    }
    proxy_arg = "proxy" if "proxy" in inspect.signature(httpx.Client).parameters else "proxies"
    if effective_proxy:
        client_kwargs[proxy_arg] = effective_proxy
    if "http2" in additional_options:
        client_kwargs["http2"] = str_to_bool(additional_options["http2"])
    if "cert" in additional_options:
        client_kwargs["cert"] = additional_options["cert"]
    if "verify" in additional_options:
        value = additional_options["verify"]
        lowered = value.strip().lower()
        client_kwargs["verify"] = str_to_bool(value) if lowered in {"true", "false", "1", "0", "yes", "no", "on", "off"} else value
    if "max_redirects" in additional_options:
        try:
            client_kwargs["max_redirects"] = int(additional_options["max_redirects"])
        except ValueError:
            pass
    if "trust_env" in additional_options:
        client_kwargs["trust_env"] = str_to_bool(additional_options["trust_env"])
    if args.no_proxy or gate_on:
        client_kwargs["trust_env"] = False

    overview_proxy = effective_proxy
    overview_pool_index = 0
    if proxy_mode == "pool":
        overview_proxy, overview_pool_index = choose_proxy_from_pool(
            proxy_pool, proxy_pool_strategy, 0
        )
    if args.show_command:
        render_request_overview(
            method,
            prepared_url,
            headers,
            body_meta,
            overview_proxy,
            bool(client_kwargs.get("trust_env", False)),
        )
        if proxy_mode == "pool":
            print(
                f"Proxy Pool: {proxy_pool_strategy} "
                f"{overview_pool_index + 1}/{len(proxy_pool)}"
            )

    aggregate = None
    if args.show_summary:
        aggregate = {key: [] for key in METRIC_KEYS}
        aggregate["wall_time"] = []

    exit_code = 0
    verify_option = client_kwargs.get("verify", True)
    verify_tls = verify_option if isinstance(verify_option, bool) else True
    skip_probe = bool(effective_proxy or proxy_mode == "pool")

    client = httpx.Client(**client_kwargs) if proxy_mode != "pool" else None

    # --json-log：请求循环开始前打开追加模式句柄，循环内每请求 append 一行。
    json_log_handle = None
    if args.json_log:
        try:
            json_log_target = os.path.expanduser(args.json_log)
            if os.path.dirname(json_log_target):
                os.makedirs(os.path.dirname(json_log_target), exist_ok=True)
            json_log_handle = open(json_log_target, "a", encoding="utf-8", newline="\n")
            print(f"[json log: {json_log_target}]")
        except OSError as exc:
            print(f"[failed to open json log {args.json_log}: {exc}]", file=sys.stderr)
            sys.exit(1)

    try:
        for run_index in range(repeat):
            if run_index > 0 and delay_between > 0:
                time.sleep(delay_between)

            if direct_gate:
                # 直连模式：每条直连请求强制落账（--i-know-direct 越闸后同样落账）。
                if rate_ledger_host:
                    _rate_ledger_tick(rate_ledger_host, args, direct=True)
                else:
                    _direct_gate_tick(direct_gate["host"], direct_gate["ledger_dir"])
            elif rate_ledger_host:
                _rate_ledger_tick(rate_ledger_host, args)

            run_client = client
            run_proxy = effective_proxy
            run_proxy_index = 0
            if proxy_mode == "pool":
                run_proxy, run_proxy_index = choose_proxy_from_pool(
                    proxy_pool, proxy_pool_strategy, run_index
                )
                run_client_kwargs = dict(client_kwargs)
                run_client_kwargs[proxy_arg] = run_proxy
                run_client = httpx.Client(**run_client_kwargs)

            # 本 run 的 EGRESS 自证行：从 run_client 实际选中的传输判定出口；
            # 闸模式（EGRESS_GATE=1）下闸日志是事实源 —— 请求完成后再从闸日志回填（见响应段落）。
            if gate_on:
                run_egress_line = ""
            else:
                run_egress_line = egress_attestation_line(
                    egress_tier, egress_tier_source, run_client, prepared_url, run_proxy,
                    configured_egress_endpoints,
                )
                if run_index == 0 and save_request_target:
                    append_egress_line(save_request_target, run_egress_line)

            metrics = {key: None for key in METRIC_KEYS}
            probe_metrics = probe_connection(prepared_url, timeout_value or 60.0, verify_tls, skip_probe)
            metrics.update(probe_metrics)

            start = time.perf_counter()
            first_byte_time = None
            body_buffer = bytearray()

            try:
                stream_kwargs = {
                    "method": method,
                    "url": prepared_url,
                    "headers": headers,
                }
                if body_bytes is not None:
                    stream_kwargs["content"] = body_bytes

                if proxy_mode == "pool":
                    print(
                        f"\n----- Proxy #{run_index + 1}: "
                        f"{mask_url_credentials(run_proxy)} "
                        f"({run_proxy_index + 1}/{len(proxy_pool)}, {proxy_pool_strategy}) -----"
                    )

                with run_client.stream(**stream_kwargs) as response:
                    status_code = response.status_code
                    metrics["http_code"] = status_code
                    metrics["redirects"] = len(response.history)
                    http_version = response.http_version or "HTTP/1.1"

                    for chunk in response.iter_bytes():
                        if first_byte_time is None:
                            first_byte_time = time.perf_counter()
                        body_buffer.extend(chunk)

                    total_elapsed = time.perf_counter() - start
                    metrics["total"] = total_elapsed
                    metrics["ttfb"] = (first_byte_time - start) if first_byte_time else total_elapsed
                    metrics["size_download"] = len(body_buffer)
                    metrics["speed_download"] = (len(body_buffer) / total_elapsed) if total_elapsed > 0 else 0.0
                    if metrics.get("pretransfer") is None:
                        metrics["pretransfer"] = (metrics.get("dns_lookup") or 0.0) + (metrics.get("tcp_connect") or 0.0) + (metrics.get("tls_handshake") or 0.0)

                    decoded_body, used_encoding, encoding_source = decode_body_bytes(bytes(body_buffer), response.headers, args.response_encoding)

                    if json_log_handle is not None:
                        append_json_log(json_log_handle, {
                            "t": time.time(),
                            "method": method,
                            "url": prepared_url,
                            "status": status_code,
                            "body_len": len(body_buffer),
                            "body_sha1_8": hashlib.sha1(bytes(body_buffer)).hexdigest()[:8],
                            "ts": (response.headers.get("Date") or "").strip(),
                            "content_type": (response.headers.get("Content-Type") or "").strip(),
                        })

                    if gate_on:
                        gate_target = request_target_hostport(prepared_url)
                        run_egress_line = egress_gate_backfill_line(
                            gate_audit_path, gate_audit_offset, gate_target)
                        if not run_egress_line:
                            print("[EGRESS_GATE] 未能从闸日志回填 EGRESS 行（target=%s）；"
                                  "闸日志=%s —— 证据缺失，按 fail loud 退出（退出码 6）。"
                                  % (gate_target, gate_audit_path), file=sys.stderr)
                            sys.exit(6)
                        if run_index == 0 and save_request_target:
                            append_egress_line(save_request_target, run_egress_line)

                    print(f"\n===== Response #{run_index + 1} =====")
                    download_target = (args.download or "").strip()
                    if download_target:
                        if repeat > 1 and "{i}" in download_target:
                            filename = download_target.format(i=run_index + 1)
                        else:
                            filename = download_target
                        try:
                            if os.path.dirname(filename):
                                os.makedirs(os.path.dirname(filename), exist_ok=True)
                            with open(filename, "wb") as fh:
                                fh.write(body_buffer)
                            print(f"[saved response body to file: {filename}]")
                        except OSError as exc:
                            print(f"[failed to save response body to {filename}: {exc}]", file=sys.stderr)
                    save_response_target = (args.save_response or "").strip()
                    if save_response_target:
                        if repeat > 1 and "{i}" in save_response_target:
                            resp_filename = save_response_target.format(i=run_index + 1)
                        else:
                            resp_filename = save_response_target
                        resp_head = [f"{http_version} {status_code} {response.reason_phrase}"]
                        for key, value in response.headers.items():
                            resp_head.append(f"{key}: {value}")
                        resp_head.append("")
                        # 证据保真：正文可无损回编码时按既有文本路径落盘（逐字节不变）；
                        # 二进制正文（解码用了 errors=replace，回编码必然不等）改按原始字节落盘，
                        # 使存档 == 目标返回的字节，而不是被替换字符膨胀后的转写文本。
                        # 落盘后追加的一行 EGRESS 自证是本文件对上述字节的唯一增补（在末行）。
                        resp_body_bytes = bytes(body_buffer)
                        byte_exact_body = body_decoded_exactly(decoded_body, used_encoding, resp_body_bytes)
                        if byte_exact_body:
                            resp_payload = "\r\n".join(resp_head + [decoded_body or ""]).encode("utf-8")
                        else:
                            resp_payload = "\r\n".join(resp_head).encode("utf-8") + b"\r\n" + resp_body_bytes
                        try:
                            if os.path.dirname(resp_filename):
                                os.makedirs(os.path.dirname(resp_filename), exist_ok=True)
                            with open(resp_filename, "wb") as fh:
                                fh.write(resp_payload)
                            fidelity_note = (
                                "" if byte_exact_body
                                else "（二进制正文按原始字节落盘：%d bytes，未做字符集转写）" % len(resp_body_bytes)
                            )
                            print(f"[saved raw response to file: {resp_filename}]{fidelity_note}")
                            append_egress_line(resp_filename, run_egress_line)
                            record_evidence_to_db(args, "response", resp_filename, evidence_workspace)
                        except OSError as exc:
                            print(f"[failed to save raw response to {resp_filename}: {exc}]", file=sys.stderr)
                    if args.include_headers:
                        status_line = f"{http_version} {status_code} {response.reason_phrase}"
                        print(status_line)
                        for key, value in response.headers.items():
                            print(f"{key}: {value}")
                        print("")
                    output_body, body_output_meta = format_response_body_output(
                        decoded_body,
                        response_filter,
                        args.response_filter_mode,
                        args.response_filter_invert,
                        args.response_filter_ignore_case,
                        response_max_lines,
                        response_max_bytes,
                        response_preview_lines,
                        response_context_lines,
                        compiled_filter=compiled_response_filter,
                    )
                    has_filter_or_cap = bool(
                        response_filter or response_max_lines > 0 or response_max_bytes > 0
                    )
                    if has_filter_or_cap and body_output_meta.get("mode") != "empty":
                        print_response_body_summary(body_output_meta)
                        if body_output_meta.get("preview") and not body_output_meta.get("matched_lines"):
                            print("[body] no regex match; showing preview:")
                    if output_body:
                        print(output_body)
                        if body_output_meta.get("truncated") or body_output_meta.get("byte_truncated"):
                            omitted = (body_output_meta.get("total_lines") or 0) - (
                                body_output_meta.get("display_lines") or 0
                            )
                            if omitted > 0:
                                print(f"[body] ... {omitted} more line(s) omitted (use --download for full body)")
                    elif body_output_meta.get("mode") == "empty":
                        print("[no body]")
                    elif response_filter and not body_output_meta.get("preview"):
                        print("[body] no lines matched filter")
                    else:
                        print("[no body]")

                    print(f"\n----- Meta #{run_index + 1} -----")
                    if args.show_summary:
                        for key in METRIC_KEYS:
                            label = key.replace("_", " ").title()
                            print(f"{label}: {format_metric_value(key, metrics.get(key))}")
                            value = metrics.get(key)
                            if aggregate is not None and isinstance(value, (int, float)):
                                aggregate[key].append(float(value))
                        print(f"Wall Time (client): {total_elapsed:.6f}s")
                        if aggregate is not None:
                            aggregate["wall_time"].append(total_elapsed)
                    else:
                        print("Summary disabled (--no-show-summary).")
                        print(f"Wall Time (client): {total_elapsed:.6f}s")

                    print(f"Encoding Used: {used_encoding} ({encoding_source})")

                    if args.verbose_output:
                        sent_bytes = len(body_bytes) if body_bytes else 0
                        print("\nVerbose diagnostics:")
                        print(f"  Sent body bytes: {sent_bytes}")
                        if probe_metrics:
                            for key, value in probe_metrics.items():
                                print(f"  Probe {key}: {value:.6f}s")
                        print(f"  History length: {len(response.history)}")

            except httpx.HTTPError as exc:
                exit_code = 1
                elapsed = time.perf_counter() - start
                print(f"\n===== Response #{run_index + 1} =====")
                print(f"Request failed after {elapsed:.6f}s: {exc}")
                if json_log_handle is not None:
                    append_json_log(json_log_handle, {
                        "t": time.time(),
                        "method": method,
                        "url": prepared_url,
                        "status": 0,
                        "body_len": 0,
                        "body_sha1_8": "",
                        "ts": "",
                        "content_type": "",
                        "error": str(exc),
                    })
                continue
            finally:
                if proxy_mode == "pool" and run_client is not None:
                    run_client.close()

        if aggregate and repeat > 1:
            print("\n===== Aggregate Timing =====")
            for key, values in aggregate.items():
                summary = summarize(values)
                if not summary:
                    continue
                label = key.replace("_", " ").title()
                min_v, avg_v, max_v = summary
                if key == "speed_download":
                    print(f"{label}: min {min_v:.2f} B/s | avg {avg_v:.2f} B/s | max {max_v:.2f} B/s")
                elif key == "size_download":
                    print(f"{label}: min {min_v:.0f}B | avg {avg_v:.0f}B | max {max_v:.0f}B")
                elif key in {"http_code", "redirects"}:
                    print(f"{label}: min {min_v:.0f} | avg {avg_v:.2f} | max {max_v:.0f}")
                else:
                    print(f"{label}: min {min_v:.6f}s | avg {avg_v:.6f}s | max {max_v:.6f}s")

    finally:
        if client is not None:
            client.close()
        if json_log_handle is not None:
            try:
                json_log_handle.close()
            except OSError as exc:
                print(f"[failed to close json log: {exc}]", file=sys.stderr)

    sys.exit(exit_code)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
