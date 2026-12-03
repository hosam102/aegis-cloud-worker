from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse


DOMAIN_OR_IP_RE = re.compile(r"^[a-zA-Z0-9._:\-\[\]]+$")

# Cloud instance metadata addresses are always blocked even when ALLOW_LOCAL_LAB=true.
ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local / AWS-GCP metadata 169.254.169.254
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("240.0.0.0/4"),      # Reserved
)

PRIVATE_AND_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA
)


@dataclass(frozen=True)
class ValidatedTarget:
    raw_input: str
    scheme: str
    host: str
    port: int | None
    base_url: str
    resolved_ips: tuple[str, ...]
    is_ip_literal: bool
    is_local_or_private: bool
    local_lab_permitted: bool


def _is_in_networks(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, nets: tuple[ipaddress._BaseNetwork, ...]) -> bool:
    return any(ip_obj in net for net in nets)


def _classify_ip(ip_str: str) -> tuple[bool, bool]:
    """Returns (always_blocked, is_private_or_loopback)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, True
    if ip_obj.is_unspecified or ip_obj.is_multicast or _is_in_networks(ip_obj, ALWAYS_BLOCKED_NETWORKS):
        return True, True
    is_priv = (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_reserved
        or _is_in_networks(ip_obj, PRIVATE_AND_LOOPBACK_NETWORKS)
    )
    return False, is_priv


def validate_target(raw_target: str, allow_local_lab: bool = False) -> ValidatedTarget:
    cleaned = (raw_target or "").strip()
    if not cleaned or len(cleaned) > 512:
        raise ValueError("Target URL or domain is empty or exceeds maximum length (512).")

    if any(ch in cleaned for ch in (";", "|", "&", "$", "`", "\n", "\r", " ", "\t")):
        raise ValueError("Target contains disallowed control or shell metacharacters.")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are permitted.")
    else:
        scheme = "https"
        parsed = urlparse(f"https://{cleaned}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or not DOMAIN_OR_IP_RE.match(host):
        raise ValueError("Invalid target hostname or IP format.")

    if host in {"metadata.google.internal", "metadata", "169.254.169.254"}:
        raise ValueError("SSRF Guard: Cloud metadata hostnames are strictly blocked.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid target port: {exc}") from exc

    if port is not None and (port < 1 or port > 65535):
        raise ValueError("Target port must be between 1 and 65535.")

    is_ip_literal = False
    resolved_ips: list[str] = []
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
        resolved_ips = [host]
    except ValueError:
        is_ip_literal = False

    if not is_ip_literal:
        # Check explicit localhost aliases before DNS
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
            resolved_ips = ["127.0.0.1"]
        else:
            try:
                infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
                seen: set[str] = set()
                for info in infos:
                    ip_val = info[4][0].split("%")[0]
                    if ip_val not in seen:
                        seen.add(ip_val)
                        resolved_ips.append(ip_val)
            except socket.gaierror:
                # Unresolvable host right now; keep empty resolved_ips so DNS step records real failure
                resolved_ips = []

    is_private_target = host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost")
    for ip_str in resolved_ips:
        always_blocked, is_priv = _classify_ip(ip_str)
        if always_blocked:
            raise ValueError(f"SSRF Guard: Resolved address {ip_str} is in a strictly blocked range.")
        if is_priv:
            is_private_target = True

    if is_private_target and not allow_local_lab:
        raise ValueError(
            "SSRF Guard: Loopback and private network targets (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) "
            "are blocked unless ALLOW_LOCAL_LAB=true is explicitly enabled on the server."
        )

    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    base_url = f"{scheme}://{netloc}"

    return ValidatedTarget(
        raw_input=cleaned,
        scheme=scheme,
        host=host,
        port=port,
        base_url=base_url,
        resolved_ips=tuple(resolved_ips),
        is_ip_literal=is_ip_literal,
        is_local_or_private=is_private_target,
        local_lab_permitted=is_private_target and allow_local_lab,
    )
