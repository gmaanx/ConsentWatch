"""Network security & SSRF protection policy for target and redirect validation."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)

BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
)


@dataclass(frozen=True)
class PolicyValidationResult:
    allowed: bool
    reason: str | None = None
    resolved_ips: tuple[str, ...] = ()


def _is_disallowed_ip(ip_str: str) -> tuple[bool, str | None]:
    """Return True if an IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"Invalid IP address: {ip_str}"

    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        return True, f"Loopback address blocked ({ip_obj})"
    if ip_obj.is_private:
        return True, f"Private network address blocked ({ip_obj})"
    if ip_obj.is_link_local:
        return True, f"Link-local/metadata address blocked ({ip_obj})"
    if ip_obj.is_multicast:
        return True, f"Multicast address blocked ({ip_obj})"
    if ip_obj.is_reserved:
        return True, f"Reserved IP address blocked ({ip_obj})"
    if ip_obj.is_unspecified:
        return True, f"Unspecified IP address blocked ({ip_obj})"
    if not ip_obj.is_global:
        return True, f"Non-global IP address blocked ({ip_obj})"
    return False, None


class NetworkSecurityPolicy:
    """Validates target URLs and redirects against SSRF and internal network access."""

    def __init__(
        self,
        allow_private_targets: bool = False,
        resolve_dns: bool = True,
    ) -> None:
        self.allow_private_targets = allow_private_targets
        self.resolve_dns = resolve_dns
        self._dns_cache: dict[str, tuple[str, ...]] = {}

    def validate_url_static(self, url: str) -> PolicyValidationResult:
        """Validate URL scheme, hostname syntax, and literal IPs without DNS lookup."""
        try:
            parts = urlsplit(url)
        except ValueError as exc:
            return PolicyValidationResult(False, f"Malformed URL: {exc}")

        scheme = (parts.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            return PolicyValidationResult(
                False,
                f"Unsupported URL scheme '{scheme or '<missing>'}'; only http and https are allowed.",
            )

        hostname = (parts.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            return PolicyValidationResult(False, "URL is missing a hostname.")

        if parts.username or parts.password:
            return PolicyValidationResult(
                False,
                "Embedded credentials in URLs are not permitted.",
            )

        if self.allow_private_targets:
            return PolicyValidationResult(True)

        if hostname in BLOCKED_HOSTNAMES or any(
            hostname.endswith(suffix) for suffix in BLOCKED_HOSTNAME_SUFFIXES
        ):
            return PolicyValidationResult(
                False,
                f"Navigation to local or internal hostname '{hostname}' is blocked.",
            )

        # Reject literal IP addresses that are non-global
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            # Not a literal IP; require at least one dot for public hostnames
            if "." not in hostname:
                return PolicyValidationResult(
                    False,
                    f"Single-label internal hostname '{hostname}' is blocked.",
                )
            return PolicyValidationResult(True)

        disallowed, reason = _is_disallowed_ip(hostname)
        if disallowed:
            return PolicyValidationResult(False, reason)
        return PolicyValidationResult(True, resolved_ips=(hostname,))

    def _resolve_hostname_sync(self, hostname: str) -> tuple[str, ...]:
        if hostname in self._dns_cache:
            return self._dns_cache[hostname]
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        ips = tuple(sorted({str(info[4][0]) for info in infos if info[4]}))
        self._dns_cache[hostname] = ips
        return ips

    def validate_url_sync(self, url: str) -> PolicyValidationResult:
        """Validate URL statically and (when enabled) verify resolved DNS IPs are public."""
        static_res = self.validate_url_static(url)
        if not static_res.allowed or self.allow_private_targets or not self.resolve_dns:
            return static_res

        hostname = (urlsplit(url).hostname or "").strip().lower().rstrip(".")
        try:
            ipaddress.ip_address(hostname)
            return static_res
        except ValueError:
            pass

        try:
            ips = self._resolve_hostname_sync(hostname)
        except socket.gaierror:
            # Let Playwright/browser produce the explicit DNS_ERROR classification if unresolvable
            return PolicyValidationResult(True)

        for ip_str in ips:
            disallowed, reason = _is_disallowed_ip(ip_str)
            if disallowed:
                return PolicyValidationResult(
                    False,
                    f"Hostname '{hostname}' resolved to disallowed IP: {reason}",
                    resolved_ips=ips,
                )
        return PolicyValidationResult(True, resolved_ips=ips)

    async def validate_url_async(self, url: str) -> PolicyValidationResult:
        """Async wrapper for DNS-backed URL and redirect validation."""
        static_res = self.validate_url_static(url)
        if not static_res.allowed or self.allow_private_targets or not self.resolve_dns:
            return static_res

        hostname = (urlsplit(url).hostname or "").strip().lower().rstrip(".")
        try:
            ipaddress.ip_address(hostname)
            return static_res
        except ValueError:
            pass

        if hostname in self._dns_cache:
            ips = self._dns_cache[hostname]
        else:
            try:
                ips = await asyncio.to_thread(self._resolve_hostname_sync, hostname)
            except socket.gaierror:
                return PolicyValidationResult(True)

        for ip_str in ips:
            disallowed, reason = _is_disallowed_ip(ip_str)
            if disallowed:
                return PolicyValidationResult(
                    False,
                    f"Hostname '{hostname}' resolved to disallowed IP: {reason}",
                    resolved_ips=ips,
                )
        return PolicyValidationResult(True, resolved_ips=ips)
