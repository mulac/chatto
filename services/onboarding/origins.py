"""Accept exactly one spelling of each supported browser origin."""

import ipaddress
import re
from urllib.parse import urlsplit
import idna


def require_origin(value: str) -> None:
    if not value.isascii() or "%" in value or "\\" in value:
        raise ValueError("Expected canonical HTTPS origin")
    parts = urlsplit(value)
    host, port = parts.hostname, parts.port
    if not host or len(host) > 253 or host.endswith(".") or port in (0, 443):
        raise ValueError("Invalid hostname or port")
    if ":" in host:
        canonical = "[" + ipaddress.IPv6Address(host).compressed + "]"
    elif re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", host.split(".")[-1]):
        # Browsers also parse short, hexadecimal and octal IPv4 forms.
        canonical = str(ipaddress.IPv4Address(host))
    else:
        canonical = idna.encode(idna.decode(host), std3_rules=True).decode("ascii")
    if value != "https://" + canonical + (f":{port}" if port else ""):
        raise ValueError("Expected canonical HTTPS origin")
