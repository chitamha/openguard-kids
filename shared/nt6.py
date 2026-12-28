"""Built-in NT6 exemptions shared by the Windows agent and server."""

EMERGENCY_DOMAINS = frozenset(
    {
        "111.vn",
        "tongdai111.vn",
        "hoctructuyen.tongdai111.vn",
        "bocongan.gov.vn",
        "moh.gov.vn",
        "khonggianmang.vn",
        "unicef.org",
    }
)

# School and education authority portals from the submitted domain catalog.
SCHOOL_PORTAL_DOMAINS = frozenset(
    {
        "hcmus.edu.vn",
        "vnuhcm.edu.vn",
        "hust.edu.vn",
        "hcmut.edu.vn",
        "uit.edu.vn",
        "vnu.edu.vn",
        "moet.gov.vn",
    }
)

PROTECTED_DOMAINS = EMERGENCY_DOMAINS | SCHOOL_PORTAL_DOMAINS


def is_protected_host(host: str) -> bool:
    """Check an exact protected host or one of its subdomains."""
    clean = host.strip().lower().rstrip(".")
    return any(
        clean == domain or clean.endswith(f".{domain}")
        for domain in PROTECTED_DOMAINS
    )
