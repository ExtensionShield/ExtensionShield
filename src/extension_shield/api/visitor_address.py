"""
Which address a request is counted under.

Per-address limits are only as good as the address. Behind the edge Worker
(web/edge/worker.ts) the connection this API sees belongs to the proxy in
front of it, so the Worker passes the visitor's address along in a header.

A header proves nothing by itself. The address in it is used only when both
of these hold:

- the connection comes from one of Cloudflare's published ranges, and
- the request carries the secret this API shares with the Worker
  (ES_EDGE_SECRET, set on both sides).

Every other request is counted under its connecting address, which is the
right answer for a server with no proxy in front of it. With ES_EDGE_SECRET
unset the header is never read.

An IPv6 address is counted as its /64 network, the size one visitor is
normally given.
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os
from typing import Mapping, Optional, Set, Union

from starlette.requests import HTTPConnection

logger = logging.getLogger(__name__)

EDGE_SECRET_ENV = "ES_EDGE_SECRET"
MIN_EDGE_SECRET_LENGTH = 32

# Written by the edge Worker. Keep the names in step with web/edge/worker.ts.
EDGE_AUTH_HEADER = "x-es-edge-auth"
VISITOR_ADDRESS_HEADER = "x-es-visitor-ip"

UNKNOWN_ADDRESS = "unknown"

# https://www.cloudflare.com/ips/ as published on 2026-12-15.
CLOUDFLARE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

_IPV6_HOST_BITS = 64

_Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

# One line per process for each thing worth knowing, never one per request.
_noted: Set[str] = set()


def edge_secret_from_env(environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The secret shared with the edge Worker, or None when the header is not to be read.

    A value shorter than MIN_EDGE_SECRET_LENGTH is refused, so a placeholder or
    a typo never becomes a secret that can be guessed.
    """
    source = os.environ if environ is None else environ
    value = (source.get(EDGE_SECRET_ENV) or "").strip()
    if not value:
        return None
    if len(value) < MIN_EDGE_SECRET_LENGTH:
        logger.warning(
            "%s is shorter than %d characters and is ignored",
            EDGE_SECRET_ENV,
            MIN_EDGE_SECRET_LENGTH,
        )
        return None
    return value


def _parse(address: Optional[str]) -> Optional[_Address]:
    if not address:
        return None
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError:
        return None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _counted(address: _Address) -> str:
    if address.version == 4:
        return str(address)
    network = (int(address) >> _IPV6_HOST_BITS) << _IPV6_HOST_BITS
    return str(ipaddress.IPv6Network((network, 128 - _IPV6_HOST_BITS)))


def counting_address(address: Optional[str]) -> str:
    """The form an address is counted under.

    An IPv4 address stays as it is and an IPv6 address becomes its /64 network.
    Anything that is not an address is returned unchanged.
    """
    parsed = _parse(address)
    if parsed is not None:
        return _counted(parsed)
    return (address or "").strip() or UNKNOWN_ADDRESS


def from_cloudflare(address: Optional[str]) -> bool:
    """Whether the address is inside one of Cloudflare's published ranges."""
    parsed = _parse(address)
    if parsed is None:
        return False
    return any(
        parsed.version == network.version and parsed in network for network in CLOUDFLARE_NETWORKS
    )


def _note_once(key: str, message: str, *args: str, problem: bool) -> None:
    if key in _noted:
        return
    _noted.add(key)
    if problem:
        logger.warning(message, *args)
    else:
        # Nothing configures application loggers below WARNING, so notices are printed,
        # as the startup ones are.
        print(message % args, flush=True)


def visitor_address(request: HTTPConnection, edge_secret: Optional[str] = None) -> str:
    """The address this request is counted under."""
    client = request.client
    peer = client.host if client else None

    if edge_secret and from_cloudflare(peer):
        offered = request.headers.get(EDGE_AUTH_HEADER)
        if offered is not None:
            if hmac.compare_digest(offered.encode("utf-8"), edge_secret.encode("utf-8")):
                visitor = _parse(request.headers.get(VISITOR_ADDRESS_HEADER))
                if visitor is not None:
                    _note_once(
                        "edge",
                        "Per-address limits: counting by the visitor address the edge reports",
                        problem=False,
                    )
                    return _counted(visitor)
                _note_once(
                    "no-address",
                    "The edge sent no usable visitor address; counting by the connecting address",
                    problem=True,
                )
            else:
                _note_once(
                    "mismatch",
                    "A request carried an edge secret that does not match %s",
                    EDGE_SECRET_ENV,
                    problem=True,
                )

    return counting_address(peer)
