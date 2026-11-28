"""Gói mạng và lọc DNS cục bộ (TV2 - Phú) của OpenGuard Kids Agent."""

from agent.network.dns_proxy import (
    DEFAULT_BLACKLIST,
    EMERGENCY_WHITELIST,
    LocalDNSProxy,
)
from agent.network.domain_matcher import DomainMatcher, normalize_domain
from agent.network.safesearch import (
    BING_SAFESEARCH_TARGET,
    DUCKDUCKGO_SAFESEARCH_TARGET,
    GOOGLE_SAFESEARCH_TARGET,
    YOUTUBE_MODERATE_TARGET,
    YOUTUBE_STRICT_TARGET,
    SafeSearchEnforcer,
)

__all__ = [
    "BING_SAFESEARCH_TARGET",
    "DEFAULT_BLACKLIST",
    "DUCKDUCKGO_SAFESEARCH_TARGET",
    "EMERGENCY_WHITELIST",
    "GOOGLE_SAFESEARCH_TARGET",
    "YOUTUBE_MODERATE_TARGET",
    "YOUTUBE_STRICT_TARGET",
    "DomainMatcher",
    "LocalDNSProxy",
    "SafeSearchEnforcer",
    "normalize_domain",
]
