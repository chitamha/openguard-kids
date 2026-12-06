"""
Gói chứa các router API v1.
"""

from server.app.api.v1.auth import router as auth_router
from server.app.api.v1.domains import router as domains_router
from server.app.api.v1.enroll import router as enroll_router
from server.app.api.v1.events import router as events_router
from server.app.api.v1.export import router as export_router
from server.app.api.v1.policy import router as policy_router
from server.app.api.v1.reports import router as reports_router
from server.app.api.v1.ws import router as ws_router

__all__ = [
    "auth_router",
    "domains_router",
    "enroll_router",
    "events_router",
    "export_router",
    "policy_router",
    "reports_router",
    "ws_router",
]
