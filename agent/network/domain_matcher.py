"""
OpenGuard Kids - Bộ so khớp tên miền bằng Hash Set & Reversed-Label Trie.
Phân hệ: agent/network/domain_matcher.py (TV2 - Phú).

Tuân thủ:
- F2: Hỗ trợ tra cứu tên miền chính xác (Exact Match) trong O(1) và so khớp
  Wildcard subdomain (*.google.com) trong O(L) với L là số nhãn tên miền.
- Hỗ trợ miễn trừ (exclusions) cho cả tên miền gốc và toàn bộ subdomain.
- Hỗ trợ gỡ/làm mới luật động (remove/clear) phục vụ đồng bộ SYNC_POLICY.
- NT2: Chuẩn hóa FQDN thuần, từ chối chuỗi chứa URL/Path/Query.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")
_V = TypeVar("_V")

_ALLOWED_LABEL_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyz0123456789-_"
)
_MAX_DOMAIN_LENGTH: int = 253
_MAX_LABEL_LENGTH: int = 63


def normalize_domain(domain: str) -> str:
    """Chuẩn hóa tên miền FQDN về chữ thường, bỏ dấu chấm cuối và kiểm lỗi."""
    cleaned = domain.strip().lower().removesuffix(".")
    if not cleaned or ".." in cleaned or len(cleaned) > _MAX_DOMAIN_LENGTH:
        return ""

    labels = cleaned.split(".")
    for label in labels:
        if (
            not label
            or len(label) > _MAX_LABEL_LENGTH
            or label.startswith("-")
            or label.endswith("-")
            or any(ch not in _ALLOWED_LABEL_CHARS for ch in label)
        ):
            return ""
    return cleaned


@dataclass
class _TrieNode(Generic[T]):
    """Một nút nhãn trong cây Reversed-Label Trie."""

    children: dict[str, _TrieNode[T]] = field(default_factory=dict)
    has_wildcard: bool = False
    wildcard_value: T | None = None


def _insert_into_trie(
    root: _TrieNode[_V],
    base_domain: str,
    value: _V,
) -> None:
    """Chèn nhánh wildcard đảo ngược nhãn (vd: com -> google) vào Trie."""
    node = root
    for label in reversed(base_domain.split(".")):
        child = node.children.get(label)
        if child is None:
            child = _TrieNode()
            node.children[label] = child
        node = child
    node.has_wildcard = True
    node.wildcard_value = value


def _match_in_trie(
    root: _TrieNode[_V],
    reversed_labels: list[str],
) -> _V | None:
    """
    Tìm hậu tố wildcard dài nhất trên Trie (O(L)).
    Dừng trước nhãn trái cùng vì wildcard '*.a.com' cần ít nhất 1 subdomain.
    """
    node = root
    best_value: _V | None = None

    for label in reversed_labels[:-1]:
        child = node.children.get(label)
        if child is None:
            break
        node = child
        if node.has_wildcard:
            best_value = node.wildcard_value

    return best_value


class DomainMatcher(Generic[T]):
    """
    Bộ so khớp tên miền kết hợp Hash Map (O(1) Exact) và Reversed-Label Trie
    (O(L) Wildcard Subdomain), có hỗ trợ ngoại trừ theo subdomain và độ ưu
    tiên Longest-Suffix Match.
    """

    def __init__(self) -> None:
        """Khởi tạo bộ so khớp rỗng."""
        self._exact_map: dict[str, T] = {}
        self._subdomain_map: dict[str, T] = {}
        self._wildcard_map: dict[str, T] = {}
        self._root: _TrieNode[T] = _TrieNode()
        self._exclusions: set[str] = set()
        self._exclusion_root: _TrieNode[bool] = _TrieNode()
        self._patterns: set[str] = set()

    @property
    def patterns(self) -> frozenset[str]:
        """Trả về tập bất biến các mẫu tên miền đã đăng ký."""
        return frozenset(self._patterns)

    @property
    def exclusions(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền được miễn trừ."""
        return frozenset(self._exclusions)

    def _rebuild_trie(self) -> None:
        """Xây lại Reversed-Label Trie (ưu tiên wildcard tường minh '*.a')."""
        self._root = _TrieNode()
        for base_domain, value in self._subdomain_map.items():
            _insert_into_trie(self._root, base_domain, value)
        for base_domain, value in self._wildcard_map.items():
            _insert_into_trie(self._root, base_domain, value)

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
            self._wildcard_map[base] = value
            _insert_into_trie(self._root, base, value)
            self._patterns.add(f"*.{base}")
            return

        base = normalize_domain(raw)
        if not base:
            raise ValueError(f"Invalid domain pattern: {pattern!r}")

        self._exact_map[base] = value
        self._patterns.add(base)
        if include_subdomains:
            self._subdomain_map[base] = value
            if base not in self._wildcard_map:
                _insert_into_trie(self._root, base, value)
        elif base in self._subdomain_map:
            self._subdomain_map.pop(base)
            self._rebuild_trie()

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

    def remove(self, pattern: str) -> bool:
        """
        Gỡ một luật tên miền (Exact hoặc '*.domain.com') khỏi bộ so khớp.
        Khi gỡ '*.domain.com', đồng thời tắt nhánh subdomain do
        add('domain.com', ..., include_subdomains=True) tạo raF.
        Trả về True nếu có luật bị xóa, ngược lại False.
        """
        raw = pattern.strip().lower()
        if raw.startswith("*."):
            base = normalize_domain(raw[2:])
            if not base:
                return False
            removed = False
            if f"*.{base}" in self._patterns:
                self._patterns.discard(f"*.{base}")
                self._wildcard_map.pop(base, None)
                removed = True
            if base in self._subdomain_map:
                self._subdomain_map.pop(base, None)
                removed = True
            if removed:
                self._rebuild_trie()
            return removed

        base = normalize_domain(raw)
        if not base or base not in self._patterns:
            return False
        self._patterns.discard(base)
        self._exact_map.pop(base, None)
        self._subdomain_map.pop(base, None)
        self._rebuild_trie()
        return True

    def clear(self) -> None:
        """Xóa toàn bộ luật so khớp (giữ nguyên danh sách exclusions)."""
        self._exact_map.clear()
        self._subdomain_map.clear()
        self._wildcard_map.clear()
        self._root = _TrieNode()
        self._patterns.clear()

    def add_exclusion(
        self,
        domain: str,
        *,
        include_subdomains: bool = True,
    ) -> None:
        """
        Đăng ký tên miền ngoại trừ không bị áp luật so khớp.
        Mặc định miễn trừ luôn toàn bộ subdomain của tên miền đó.
        """
        base = normalize_domain(domain)
        if not base:
            raise ValueError(f"Invalid exclusion domain: {domain!r}")
        self._exclusions.add(base)
        if include_subdomains:
            _insert_into_trie(self._exclusion_root, base, True)

    def add_exclusions(
        self,
        domains: Iterable[str],
        *,
        include_subdomains: bool = True,
    ) -> None:
        """Đăng ký hàng loạt tên miền ngoại trừ."""
        for domain in domains:
            self.add_exclusion(domain, include_subdomains=include_subdomains)

    def _is_excluded(self, cleaned: str, reversed_labels: list[str]) -> bool:
        """Kiểm tra tên miền có nằm trong ngoại trừ (exact/subdomain) không."""
        if cleaned in self._exclusions:
            return True
        return _match_in_trie(self._exclusion_root, reversed_labels) is True

    def match(self, domain: str) -> T | None:
        """
        Tra cứu tên miền và trả về giá trị khớp cụ thể nhất hoặc None.

        Thứ tự ưu tiên:
        1. Nằm trong exclusions (exact hoặc subdomain) -> None.
        2. Khớp chính xác (Exact Match, O(1)).
        3. Khớp Wildcard hậu tố dài nhất trên Reversed-Label Trie (O(L)).
        """
        cleaned = normalize_domain(domain)
        if not cleaned:
            return None

        reversed_labels = cleaned.split(".")
        reversed_labels.reverse()
        if self._is_excluded(cleaned, reversed_labels):
            return None

        if cleaned in self._exact_map:
            return self._exact_map[cleaned]

        return _match_in_trie(self._root, reversed_labels)

    def is_match(self, domain: str) -> bool:
        """Trả về True nếu tên miền khớp bất kỳ luật nào."""
        return self.match(domain) is not None

    def __contains__(self, domain: str) -> bool:
        """Hỗ trợ toán tử 'domain in matcher'."""
        return self.is_match(domain)

    def __len__(self) -> int:
        """Trả về số lượng luật đã đăng ký."""
        return len(self._patterns)
