import ipaddress
import socket
from urllib.parse import urlsplit


class SecurityError(ValueError):
    pass


def resolve_public_url(value: str) -> tuple[str, str, int, str]:
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname:
            raise SecurityError("只允许 HTTP/HTTPS URL")
        if parsed.username is not None or parsed.password is not None:
            raise SecurityError("URL 不允许包含用户信息")
        host = parsed.hostname.rstrip(".").lower()
        if not host or host in {"localhost", "localhost.localdomain"}:
            raise SecurityError("禁止访问本机地址")
        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in {80, 443}:
            raise SecurityError("URL 仅允许 80 或 443 端口")
    except SecurityError:
        raise
    except (ValueError, UnicodeError) as exc:
        raise SecurityError("URL 格式无效") from exc

    try:
        # Resolve every answer and reject mixed public/private answer sets to prevent DNS rebinding.
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        raise SecurityError("无法解析目标地址") from exc
    public = set()
    for item in addresses:
        try:
            address = ipaddress.ip_address(item[4][0].split("%", 1)[0])
        except (ValueError, IndexError) as exc:
            raise SecurityError("DNS 返回无效地址") from exc
        if not address.is_global:
            raise SecurityError("禁止访问非公网地址")
        public.add(str(address))
    if not public:
        raise SecurityError("无法解析目标地址")
    # Caller pins one of the vetted DNS answers in its outbound request.
    return scheme, host, port, sorted(public)[0]


def validate_public_url(value: str) -> str:
    resolve_public_url(value)
    return value


def validate_repair_html(html: str) -> None:
    lowered = html.lower()
    if "javascript:" in lowered or "<script" in lowered or "</script" in lowered:
        raise SecurityError("修复白名单禁止脚本和 javascript: 载荷")
    import re
    if re.search(r"\son[a-z]+\s*=", lowered):
        raise SecurityError("修复白名单禁止事件属性")
