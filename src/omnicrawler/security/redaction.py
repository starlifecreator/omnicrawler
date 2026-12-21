"""URL 凭据脱敏工具（P9-A1：B05-024/B08-007 共享）。

日志序列化与研究包导出前对 URL 做脱敏，防止 ``scheme://user:pass@host``
形态的凭据随日志/导出包外泄。本模块只依赖标准库，供 core/services 复用。
"""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

# scheme://user:pass@host —— 用户信息段整体视为凭据。
# 注意：IPv6 的 [::1] 与合法非凭据 URL（rare）可能被误判，但脱敏方向是安全的
# （宁可多脱敏不可泄露）。
#
# ★ 用户名**可以为空**（2026-11-24 实测漏掉）：`redis://:pw@cache:6379/0`、
# `postgres://:pw@db/x` 这类「只有口令、没有用户名」的连接串是标准写法，
# 原先 `[^/\s:@]+` 要求用户名非空 ⇒ **整个口令原样留在日志里**。
# 改为 `*` 之后，`:pw@` 也会被脱敏成 `:<redacted>@`。
_URL_CREDENTIAL_RE = re.compile(r"(//[^/\s:@]*):([^@/\s]+)@")


def redact_url(value: str) -> str:
    """脱敏 URL 内嵌凭据：``scheme://user:pass@host`` → ``scheme://user:<redacted>@host``。

    非字符串或无可脱敏内容时原样返回，可安全地用于任意序列化路径。
    """
    if not isinstance(value, str) or not _URL_CREDENTIAL_RE.search(value):
        return value
    return _URL_CREDENTIAL_RE.sub(r"\1:<redacted>@", value)


#: 查询参数里的凭据名。与 `security.egress._SENSITIVE_QUERY` 同一取舍
#:
#: ★ 2026-12-03（实测）：`PRIVACY.md` 承诺「写入日志与诊断包的 URL 会自动脱敏
#: 域名以外的查询参数」，但 `redact_url()` 只处理 `user:pass@`，
#: **查询参数一个都没脱**。实测一行日志：
#:
#:     已拦截 https://example.invalid/x?api_key=sk-QUERY-LEAK-9988: robots ...
#:
#: —— 点下去就是一个真密钥。
#: 参数名按 `_` / `-` / `.` 分段后，**某一段完整等于**下面任一个，就算凭据名。
#:
#: ★★ 2026-12-03（第二次，实测）：第一版是**子串匹配**，于是：
#:
#:       ?sort_key=name     -> 判成明文凭据（**误报**）
#:       ?filter_key=status -> 同上
#:       ?keyboard=us       -> 同上
#:
#:   这三个都是普通排序/过滤参数。误报的后果不是「多提一句」——
#:   它会把**正常配置挡在发布前检查之外**，`plan --output` / 工作区导出一律跑不通，
#:   用户只会去改一个并不存在的问题。
#:
#:   ★ 而另一份实现（发布前扫描器）当时用的是分段匹配，反向漏了
#:   `apikey` 与 `authorization` —— 那两个是**真凭据**。两份各错一半。
#:
#:   现在合一份：分段精确匹配 + 显式反向清单。**这是全仓唯一真源**，
#:   `security.security_audit` 也调它。
_QUERY_SECRET_SEGMENTS = frozenset({
    "token", "key", "secret", "password", "passwd", "signature", "sig", "hmac",
    "bearer", "jwt", "credential", "auth", "session", "cookie",
    # ★ 2026-12-03：**不带分隔符的合写形态**也得列。分段匹配对
    #   `apikey` / `authorization` 会得到单一段，那段不等于 `key` / `auth`。
    #   实测：只写上面那行会把这两个**真凭据**漏掉（双向都漏）。
    "apikey", "authorization", "accesstoken", "authtoken", "refreshtoken",
    "idtoken", "privatekey", "secretkey",
})

#: **显式列出的无害同名组合**。单靠分段匹配仍会把它们当成凭据
#: （`sort` + `key`、`keyboard`）。
#:
#: ★ 这不是「不断补充的黑名单」，而是一份**可审计的反向清单**：
#: 它只能包含「看上去像凭据、实际是排序/过滤/分页参数」的固定几个。
#: 每多一条都要有人审过 —— 否则它会成为「把真凭据放过去」的后门。
_BENIGN_QUERY_NAMES = frozenset({
    "sort_key", "sortkey", "order_key", "filter_key", "group_key",
    "primary_key", "foreign_key", "partition_key", "cursor_key",
    "keyboard", "keystroke", "monkey",
})


def is_sensitive_query_name(name: str) -> bool:
    """这个查询参数名是不是「看起来存了凭据」。

    分段精确匹配（`api_key` 的 `key` 段命中）+ 反向清单（`sort_key` 排除）。
    """
    folded = name.casefold()
    if folded in _BENIGN_QUERY_NAMES:
        return False
    for segment in re.split(r"[_.\-]+", folded):
        if segment in _QUERY_SECRET_SEGMENTS:
            return True
    return False


#: `?a=1&b=2` 形式的查询串（不含 `#`）。日志里它不一定跟着完整 URL，
#: 所以单独匹配。
_QUERY_STRING_RE = re.compile(r"\?([^\s\x22\x27<>#]+)")


def _redact_query_pairs(query: str) -> str:
    """把敏感名的查询参数值换成 `<redacted>`，其余原样保留。"""
    pairs = query.split("&")
    out = []
    for pair in pairs:
        name, _, value = pair.partition("=")
        if value and is_sensitive_query_name(name):
            out.append(f"{name}=<redacted>")
        else:
            out.append(pair)
    return "&".join(out)


#: 无 scheme 的裸 userinfo：``user:pass@host``。
#:
#: ★ 2026-12-21（第八期 redaction 探针）：异常消息里凭据的真实形态常常
#: **不带 scheme** —— urllib 把整段 ``user:pass@host`` 当主机名喂 DNS，
#: 抛出的异常文本就是 ``DNS解析失败…: user:<口令>@host: [Errno …]``。
#: 只认 ``scheme://`` 的脱敏对这一形态完全失效，口令经异常文本旁路进了
#: 日志/诊断/错误中心/导出/状态库。裸形态必须与带 scheme 形态同等处理。
_BARE_USERINFO_RE = re.compile(
    r"(?<![\w/:.\-])([^\s\x22\x27<>@/:\[\]]*):([^\s\x22\x27<>@/]+)@(?=[\w.\-])"
)

#: 凭据头整行（``Authorization: …`` / ``Cookie: …`` 等），值可能含空格与分号。
_CREDENTIAL_HEADER_LINE_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*).+$"
)
#: 行内凭据头（异常消息里拼在一行中间的形态）。
_CREDENTIAL_HEADER_INLINE_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key)(\s*:\s*)(?:bearer|basic)?\s*[^\s,;&]+"
)
#: ``Bearer <token>`` / ``Basic <base64>`` 独立出现。要求 token 含数字，
#: 避免把 "Basic authentication" 这类普通英文误遮。
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{8,}")
#: ``token=…`` / ``api_key: …`` 等键值形态（不带 ``?`` 前缀时查询脱敏看不到）。
_SECRET_KV_RE = re.compile(
    r"(?i)\b(token|api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|"
    r"secret|authorization|cookie|session|signature|sig)(\s*[=:]\s*)([^\s,;&\x22\x27]+)"
)


def redact_log_text(value: str) -> str:
    """日志文本的脱敏：**URL 内嵌凭据 + 敏感查询参数 + 凭据键值/头**。

    与 :func:`redact_url` 的区别：后者只看 ``scheme://user:pass@``，用于任意 URL。
    本函数还处理无 scheme 的裸 ``user:pass@host``（异常文本的真实形态）、
    敏感查询参数、``token=…`` 键值与 Authorization/Cookie/X-Api-Key 头，
    专供**面向用户的日志与诊断文本**（``PRIVACY.md`` 承诺的就是这一层）。

    不把它并进 `redact_url`：那会让所有调用方（含存储、交付物、签名）
    一并改变语义 —— 那是一次范围外的行为变更。
    """
    if not isinstance(value, str) or not value:
        return value
    text = _CREDENTIAL_HEADER_LINE_RE.sub(r"\1<redacted>", value)
    text = redact_url(text)
    text = _BARE_USERINFO_RE.sub(r"\1:<redacted>@", text)
    text = _QUERY_STRING_RE.sub(lambda m: "?" + _redact_query_pairs(m.group(1)), text)
    # fragment 里的敏感参数（OAuth implicit 的 #access_token=… 同形态）。
    text = re.sub(
        r"#([^\s\x22\x27<>]+)",
        lambda m: "#" + _redact_query_pairs(m.group(1)) if "=" in m.group(1) else m.group(0),
        text,
    )
    text = _CREDENTIAL_HEADER_INLINE_RE.sub(r"\1\2<redacted>", text)
    text = _BEARER_RE.sub(r"\1 <redacted>", text)
    text = _SECRET_KV_RE.sub(r"\1\2<redacted>", text)
    return text


#: 无 scheme、无口令分隔符的裸 ``凭据@主机``（如 ``nonnumeric port: 'tok@host'``）。
_BARE_CREDENTIAL_AT_HOST_RE = re.compile(r"(?<![\w/:])[^\s\x22\x27<>@/]+@(?=[\w.\-]+)")


def redact_exception_text(value: str) -> str:
    """异常文本的统一脱敏入口：日志级脱敏 + 裸 ``凭据@主机`` 整段丢弃。

    所有把 ``str(exc)`` 写进日志/诊断/审计/导出/状态库的路径都应过这里
    （或已在更内层脱敏）。异常消息是凭据泄漏的主要旁路：它常带着原始
    URL 的一段，而 URL 字段本身的脱敏管不到它。
    """
    if not isinstance(value, str) or not value:
        return value
    return _BARE_CREDENTIAL_AT_HOST_RE.sub("<redacted>@", redact_log_text(value))


def strip_url_userinfo(url: str) -> tuple[str, str | None, str | None]:
    """剥离 URL 的 userinfo，返回 ``(干净 URL, 用户名, 口令)``（已 percent-decode）。

    无 userinfo 时原样返回 ``(url, None, None)``。端口畸形时抛不带原始
    URL 的 ``ValueError``（异常文本不得回显凭据）。
    """
    if not isinstance(url, str) or "@" not in url:
        return url, None, None
    parts = urlsplit(url)
    if parts.username is None and parts.password is None:
        return url, None, None
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        raise ValueError("URL 端口不合法") from None
    netloc = f"{host}:{port}" if port is not None else host
    clean = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    username = unquote(parts.username) if parts.username is not None else None
    password = unquote(parts.password) if parts.password is not None else None
    return clean, username, password


def basic_auth_header(username: str | None, password: str | None) -> str:
    """userinfo 转 ``Authorization: Basic …`` 头值。"""
    raw = f"{username or ''}:{password or ''}".encode()
    return "Basic " + base64.b64encode(raw).decode("ascii")


def extract_url_credentials(
    url: str, headers: dict[str, str] | None = None
) -> tuple[str, dict[str, str]]:
    """把 URL 内嵌凭据转成 Authorization 头，返回 ``(干净 URL, 头)``。

    已有 Authorization 头时不覆盖（显式头优先于 URL 内嵌凭据），但 URL
    里的 userinfo 仍剥离 —— 它绝不能进入 DNS/Host 头/日志/落盘面。
    调用方须把返回的头交给出网授权做 credential_domains 作用域校验。
    """
    clean, username, password = strip_url_userinfo(url)
    merged = dict(headers or {})
    if username is not None or password is not None:
        if not any(key.casefold() == "authorization" for key in merged):
            merged["Authorization"] = basic_auth_header(username, password)
    return clean, merged


def _sensitive_pairs_present(pairs: str) -> bool:
    for pair in pairs.split("&"):
        name, _, value = pair.partition("=")
        if value and is_sensitive_query_name(name):
            return True
    return False


def url_has_credentials(url: str) -> bool:
    """URL 是否携带凭据（userinfo 或敏感 query/fragment 参数）。"""
    if not isinstance(url, str) or not url:
        return False
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        return True
    return _sensitive_pairs_present(parts.query) or _sensitive_pairs_present(parts.fragment)


def redact_url_for_storage(url: str) -> str:
    """落盘形态的 URL：**整个丢弃 userinfo**，敏感 query/fragment 值换 ``<redacted>``。

    状态库/记录/响应表只存这个形态；带凭据的原始 URL 另存凭据库引用
    （见 frontier 入队），不得明文持久化。
    """
    if not isinstance(url, str) or not url:
        return url
    try:
        clean, _username, _password = strip_url_userinfo(url)
    except ValueError:
        return redact_exception_text(url)
    parts = urlsplit(clean)
    if not parts.scheme and not parts.netloc:
        return redact_exception_text(clean)
    return urlunsplit((
        parts.scheme,
        parts.netloc,
        parts.path,
        _redact_query_pairs(parts.query) if parts.query else "",
        _redact_query_pairs(parts.fragment) if "=" in parts.fragment else parts.fragment,
    ))


_SENSITIVE_DEEP_KEYS = frozenset({
    "password", "passwd", "secret", "token", "authorization", "cookie",
    "set_cookie", "api_key", "apikey", "access_token", "refresh_token",
    "id_token", "private_key", "secret_key", "credential", "credentials",
    "session", "auth", "x_api_key",
})


def _is_sensitive_deep_key(key: str) -> bool:
    folded = key.casefold().replace("-", "_")
    if folded == "_url_secret_ref":
        return False
    return folded in _SENSITIVE_DEEP_KEYS or folded.endswith(("_token", "_secret", "_password"))


def redact_deep(value: Any) -> Any:
    """递归脱敏任意 JSON 形态值（summary/meta/诊断 payload 落盘前统一过一遍）。

    敏感键名的字符串值整段换 ``<redacted>``；其余字符串过异常文本脱敏。
    数字/布尔/None 原样保留。
    """
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            safe_key = redact_exception_text(key) if isinstance(key, str) else key
            # 键名判定比查询参数更严：``task_key``/``sort_key`` 这类业务键
            # 不是凭据（分段匹配会误遮）；只认确切的凭据键名与后缀。
            # ``_url_secret_ref`` 的值只是凭据库引用名，不是凭据本身。
            if isinstance(item, str) and isinstance(key, str) and _is_sensitive_deep_key(key):
                out[safe_key] = "<redacted>"
            else:
                out[safe_key] = redact_deep(item)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_deep(item) for item in value]
    if isinstance(value, str):
        return redact_exception_text(value)
    return value


def redact_value(value: str) -> str:
    """值级脱敏：**仅** URL 内嵌凭据（``scheme://user:pass@host``）。

    研究包/日志在键名不含敏感词时（如 ``db_url``、``endpoint`` 的值）兜底覆盖。

    .. note::
       本函数此前在此处只留了一段关于高熵 token 的**注释**便直接返回，docstring 却
       声称脱敏「长度≥16 的 base64/hex 疑似密钥」——**文档承诺的能力从未实现**。
       现改为只声明它真正做到的事，把 PII 与密钥检测明确指向
       :mod:`omnicrawler.quality.pii_redaction`（那里才有 Luhn / 身份证加权校验
       与语料级画像）。

       刻意**不**在模块顶层 ``import`` 那个模块：本模块是 ``security`` 的最底层，
       引入对 ``quality`` 的依赖会形成 ``quality ↔ security`` 循环依赖并突破
       ``check_architecture`` 的环预算。需要时由调用方自行导入。
    """
    return redact_url(value)
