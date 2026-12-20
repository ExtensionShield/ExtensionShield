"""
HTTP Safety Utilities for SSRF Protection

Provides safe HTTP request functions that block:
- Private IP ranges (127.0.0.1, 10/8, 172.16/12, 192.168/16)
- Link-local addresses (169.254/16)
- Cloud metadata endpoints (169.254.169.254)
- Localhost hostnames
"""

import socket
import ipaddress
import logging
from typing import Set, Optional, Dict, Union, Tuple
from urllib.parse import urljoin, urlparse
import requests
from extension_shield.core.config import get_settings
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_CROSS_ORIGIN_HEADERS = {"accept", "accept-encoding", "accept-language", "range", "user-agent"}
# The default response-size cap for safe_get and for a streamed body written by
# write_limited. A streamed body has no size until it is read, so the same figure
# bounds both the Content-Length pre-check and the bytes actually written (#110).
DEFAULT_MAX_BYTES = 25 * 1024 * 1024  # 25MB


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP address is private, link-local, multicast, reserved, or loopback.

    Args:
        ip: IP address string

    Returns:
        True if IP is private/reserved/loopback
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        return (
            ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_loopback
        )
    except ValueError:
        # Invalid IP format
        return True


def resolve_host_ips(hostname: str) -> list[str]:
    """
    Resolve hostname to list of IP addresses.

    Args:
        hostname: Hostname to resolve

    Returns:
        List of IP addresses (IPv4 and IPv6)
    """
    ips = []
    try:
        # Get all address families (IPv4 and IPv6)
        addrinfo = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in addrinfo:
            if family == socket.AF_INET:
                # IPv4: (host, port)
                ip = sockaddr[0]
                ips.append(ip)
            elif family == socket.AF_INET6:
                # IPv6: (host, port, flowinfo, scopeid)
                ip = sockaddr[0]
                ips.append(ip)
    except (socket.gaierror, socket.herror, OSError) as e:
        logger.warning("Failed to resolve a hostname: %s", describe(e))
    return ips


def validate_outbound_url(url: str, allowed_hosts: Set[str]) -> None:
    """
    Validate that a URL is safe for outbound requests (SSRF protection).

    Blocks:
    - Private IP ranges
    - Link-local addresses
    - Localhost hostnames
    - Hosts not in allowed_hosts

    Args:
        url: URL to validate
        allowed_hosts: Set of allowed hostnames (exact match or suffix match with leading dot)

    Raises:
        ValueError: If URL is blocked
    """
    parsed = urlparse(url)

    # Require HTTPS (except for localhost in dev, but we block localhost anyway)
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")

    # Require HTTPS in production
    settings = get_settings()
    if settings.is_prod() and parsed.scheme != "https":
        raise ValueError("HTTPS required in production")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Outbound URLs must not contain credentials")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL missing hostname")

    hostname = hostname.lower()

    # Block localhost hostnames
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError(f"Blocked localhost hostname: {hostname}")

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None
    if literal_ip is not None and is_private_ip(hostname):
        raise ValueError("Blocked private IP address")

    # Check if hostname is in allowed_hosts (exact match or suffix match)
    allowed = False
    for allowed_host in allowed_hosts:
        if allowed_host.startswith("."):
            # Suffix match (e.g., ".google.com" matches "chromewebstore.google.com")
            if hostname == allowed_host[1:] or hostname.endswith(allowed_host):
                allowed = True
                break
        else:
            # Exact match
            if hostname == allowed_host:
                allowed = True
                break

    if not allowed:
        raise ValueError(f"Hostname not in allowed list: {hostname}")

    # Resolve DNS and check all IPs
    resolved_ips = resolve_host_ips(hostname)
    if not resolved_ips:
        # DNS resolution failed - block to be safe
        raise ValueError(f"Failed to resolve hostname: {hostname}")

    # Check all resolved IPs
    for ip in resolved_ips:
        if is_private_ip(ip):
            raise ValueError(f"Hostname resolves to private IP: {hostname} -> {ip}")


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parsed = urlparse(url)
    default_port = {"https": 443, "http": 80}.get(parsed.scheme)
    return parsed.scheme, parsed.hostname, parsed.port if parsed.port is not None else default_port


def safe_get(
    url: str,
    *,
    allowed_hosts: Set[str],
    timeout: Union[int, Tuple[int, int]] = 30,
    headers: Optional[Dict[str, str]] = None,
    stream: bool = False,
    allow_redirects: bool = True,
    redirect_allowed_hosts: Optional[Set[str]] = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    **kwargs,
) -> requests.Response:
    """
    Safe HTTP GET request with SSRF protection.

    Args:
        url: URL to fetch
        allowed_hosts: Hostnames allowed at the initial URL and at redirects
        timeout: Request timeout (int or tuple)
        headers: Optional request headers
        stream: Whether to stream the response
        allow_redirects: Follow up to five redirects when enabled
        redirect_allowed_hosts: Additional hostnames allowed only after a redirect
        max_bytes: Maximum response size (default 25MB)
        **kwargs: Additional arguments passed to requests.get

    Returns:
        requests.Response object

    Raises:
        ValueError: If URL is blocked or response exceeds max_bytes
        requests.RequestException: For network errors
    """
    validate_outbound_url(url, allowed_hosts)
    redirect_hosts = allowed_hosts | (redirect_allowed_hosts or set())
    for hop in range(_MAX_REDIRECTS + 1):
        response = requests.get(
            url, timeout=timeout, headers=headers, stream=stream, allow_redirects=False, **kwargs
        )
        if not allow_redirects or response.status_code not in _REDIRECT_STATUSES:
            break
        location = response.headers.get("Location")
        if not location:
            break
        response.close()
        if hop == _MAX_REDIRECTS:
            raise requests.TooManyRedirects("Outbound request exceeded the redirect limit")

        base_url = response.url or url
        destination = urljoin(base_url, location)
        validate_outbound_url(destination, redirect_hosts)
        if _origin(base_url) != _origin(destination):
            # Credentials and other origin-specific headers belong to the original host.
            headers = {
                name: value
                for name, value in (headers or {}).items()
                if name.lower() in _CROSS_ORIGIN_HEADERS
            }
            for option in ("auth", "cookies", "cert"):
                kwargs.pop(option, None)
        kwargs.pop("params", None)
        url = destination

    # Enforce max_bytes
    if stream:
        # For streaming, we can't check total size upfront
        # The caller should handle chunked reading and stop if needed
        # We'll check the Content-Length header if available
        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                size = int(content_length)
            except (TypeError, ValueError):
                # Bad Content-Length header: warn and let it through.
                logger.warning("Invalid Content-Length header")
            else:
                # Check the size here, not inside the try above, so this error
                # is not caught by the except and lost.
                if size > max_bytes:
                    response.close()
                    raise ValueError(f"Response too large: {size} bytes (max: {max_bytes})")
    else:
        # For non-streaming, check content size
        if len(response.content) > max_bytes:
            raise ValueError(
                f"Response too large: {len(response.content)} bytes (max: {max_bytes})"
            )

    return response


def write_limited(
    response: requests.Response,
    path: str,
    max_bytes: int = DEFAULT_MAX_BYTES,
    chunk_size: int = 8192,
) -> bool:
    """Write a streamed response body to ``path``, never writing more than ``max_bytes``.

    ``safe_get(stream=True)`` can only pre-check a Content-Length header; a server
    that omits it forces the caller to discover the size as it reads. Reading the
    body to disk chunk by chunk and stopping at ``max_bytes`` bounds that, so a
    headerless or lying stream cannot fill the disk (CWE-770, #110).

    Returns False as soon as the body passes ``max_bytes``; a partial file may have
    been written by then and the caller removes it. Returns True when the whole
    body fit.
    """
    total = 0
    with open(path, "wb") as handle:
        for chunk in response.iter_content(chunk_size=chunk_size):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                return False
            handle.write(chunk)
    return True
