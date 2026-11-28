"""
OpenGuard Kids - Bộ so khớp tên miền bằng Hash Set & Reversed-Label Trie.
Phân hệ: agent/network/domain_matcher.py (TV2 - Phú).

Tuân thủ:
- F2: Hỗ trợ tra cứu tên miền chính xác (Exact Match) trong O(1) và so khớp
  Wildcard subdomain (*.google.com) trong O(L) với L là số nhãn tên miền.
- NT2: Chuẩn hóa FQDN thuần, từ chối chuỗi chứa URL/Path/Query.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")

_FORBIDDEN_CHARS: frozenset[str] = frozenset(" /?\\:*\t\r\n")


def normalize_domain(domain: str) -> str:
    """Chuẩn hóa tên miền FQDN về chữ thường, bỏ dấu chấm cuối và kiểm lỗi."""
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or ".." in cleaned:
        return ""

    labels = cleaned.split(".")
    for label in labels:
        if not label or any(ch in _FORBIDDEN_CHARS for ch in label):
            return ""
    return cleaned


@dataclass
class _TrieNode(Generic[T]):
    """Một nút nhãn trong cây Reversed-Label Trie."""

    children: dict[str, _TrieNode[T]] = field(default_factory=dict)
    has_wildcard: bool = False
    wildcard_value: T | None = None


class DomainMatcher(Generic[T]):
    """
    Bộ so khớp tên miền kết hợp Hash Map (O(1) Exact) và Reversed-Label Trie
    (O(L) Wildcard Subdomain), có hỗ trợ ngoại trừ (exclusions) và độ ưu tiên
    Longest-Suffix Match.
    """

    def __init__(self) -> None:
        """Khởi tạo bộ so khớp rỗng."""
        self._exact_map: dict[str, T] = {}
        self._root: _TrieNode[T] = _TrieNode()
        self._exclusions: set[str] = set()
        self._patterns: set[str] = set()

    @property
    def patterns(self) -> frozenset[str]:
        """Trả về tập bất biến các mẫu tên miền đã đăng ký."""
        return frozenset(self._patterns)

    @property
    def exclusions(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền được miễn trừ."""
        return frozenset(self._exclusions)

    def _insert_wildcard(self, base_domain: str, value: T) -> None:
        """Chèn nhánh wildcard đảo ngược nhãn (vd: com -> google) vào Trie."""
        node = self._root
        for label in reversed(base_domain.split(".")):
            child = node.children.get(label)
            if child is None:
                child = _TrieNode()
                node.children[label] = child
            node = child
        node.has_wildcard = True
        node.wildcard_value = value

    def add(
        self,
        pattern: str,
        value: T,
        *,
        include_subdomains: bool = False,
    ) -> None:
        """
        Thêm một luật tên miền (Exact hoặc Wildcard dạng '*.domain.com').

        - Pattern bắt đầu bằng '*.' chỉ khớp các subdomain của phần gốc.
        - Pattern thường khớp chính xác; nếu include_subdomains=True sẽ khớp
          luôn mọi subdomain bên dưới nó.
        """
        raw = pattern.strip().lower()
        if raw.startswith("*."):
            base = normalize_domain(raw[2:])
            if not base:
                raise ValueError(f"Invalid wildcard pattern: {pattern!r}")
            self._insert_wildcard(base, value)
            self._patterns.add(f"*.{base}")
            return

        base = normalize_domain(raw)
        if not base:
            raise ValueError(f"Invalid domain pattern: {pattern!r}")

        self._exact_map[base] = value
        self._patterns.add(base)
        if include_subdomains:
            self._insert_wildcard(base, value)

    def add_many(
        self,
        patterns: Iterable[str],
        value: T,
        *,
        include_subdomains: bool = False,
    ) -> None:
        """Thêm hàng loạt tên miền với cùng một giá trị ánh xạ."""
        for pattern in patterns:
            self.add(pattern, value, include_subdomains=include_subdomains)

    def add_exclusion(self, domain: str) -> None:
        """Đăng ký tên miền ngoại trừ không bị áp luật so khớp."""
        base = normalize_domain(domain)
        if not base:
            raise ValueError(f"Invalid exclusion domain: {domain!r}")
        self._exclusions.add(base)

    def add_exclusions(self, domains: Iterable[str]) -> None:
        """Đăng ký hàng loạt tên miền ngoại trừ."""
        for domain in domains:
            self.add_exclusion(domain)

    def match(self, domain: str) -> T | None:
        """
        Tra cứu tên miền và trả về giá trị khớp cụ thể nhất hoặc None.

        Thứ tự ưu tiên:
        1. Nằm trong exclusions -> None.
        2. Khớp chính xác (Exact Match, O(1)).
        3. Khớp Wildcard hậu tố dài nhất trên Reversed-Label Trie (O(L)).
        """
        cleaned = normalize_domain(domain)
        if not cleaned or cleaned in self._exclusions:
            return None

        if cleaned in self._exact_map:
            return self._exact_map[cleaned]

        labels = cleaned.split(".")
        labels.reverse()
        node = self._root
        best_value: T | None = None
        matched = False

        # Dừng trước nhãn trái cùng vì wildcard '*.a.com' đòi hỏi ít nhất
        # một nhãn subdomain phía trước 'a.com'.
        for label in labels[:-1]:
            child = node.children.get(label)
            if child is None:
                break
            node = child
            if node.has_wildcard:
                best_value = node.wildcard_value
                matched = True

        return best_value if matched else None

    def is_match(self, domain: str) -> bool:
        """Trả về True nếu tên miền khớp bất kỳ luật nào."""
        return self.match(domain) is not None

    def __contains__(self, domain: str) -> bool:
        """Hỗ trợ toán tử 'domain in matcher'."""
        return self.is_match(domain)

    def __len__(self) -> int:
        """Trả về số lượng luật đã đăng ký."""
        return len(self._patterns)
