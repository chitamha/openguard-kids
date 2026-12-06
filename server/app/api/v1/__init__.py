"""
Gói chứa các router API v1.
"""

from server.app.api.v1.auth import router as auth_router
from server.app.api.v1.domains import router as domains_router
from server.app.api.v1.ws import router as ws_router

__all__ = ["auth_router", "domains_router", "ws_router"]
