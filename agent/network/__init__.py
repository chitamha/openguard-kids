"""Gói mạng và lọc DNS cục bộ (TV2 - Phú) của OpenGuard Kids Agent."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from agent.network.domain_matcher import DomainMatcher, normalize_domain
from agent.network.safesearch import (
    BING_SAFESEARCH_TARGET,
    DUCKDUCKGO_SAFESEARCH_TARGET,
    GOOGLE_SAFESEARCH_TARGET,
    YOUTUBE_MODERATE_TARGET,
    YOUTUBE_STRICT_TARGET,
    SafeSearchEnforcer,
)

if TYPE_CHECKING:  # pragma: no cover
    from agent.network.dns_proxy import (
        DEFAULT_BLACKLIST,
        EMERGENCY_WHITELIST,
        BlockedDomainEvent,
        LocalDNSProxy,
    )

# Nạp lười (lazy export) các biểu tượng từ dns_proxy để phá vòng lặp import
# khi agent.enforcers.doh_blocker import agent.network.domain_matcher.
_DNS_PROXY_EXPORTS: frozenset[str] = frozenset(
    {
        "BlockedDomainEvent",
        "DEFAULT_BLACKLIST",
        "EMERGENCY_WHITELIST",
        "LocalDNSProxy",
    }
)


def __getattr__(name: str) -> Any:
    """Nạp lười biểu tượng của dns_proxy theo PEP 562."""
    if name in _DNS_PROXY_EXPORTS:
        module = importlib.import_module("agent.network.dns_proxy")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "BING_SAFESEARCH_TARGET",
    "DEFAULT_BLACKLIST",
    "DUCKDUCKGO_SAFESEARCH_TARGET",
    "EMERGENCY_WHITELIST",
    "GOOGLE_SAFESEARCH_TARGET",
    "YOUTUBE_MODERATE_TARGET",
    "YOUTUBE_STRICT_TARGET",
    "BlockedDomainEvent",
    "DomainMatcher",
    "LocalDNSProxy",
    "SafeSearchEnforcer",
    "normalize_domain",
]
