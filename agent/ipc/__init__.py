"""Gói giao tiếp liên tiến trình (IPC Named Pipe) của OpenGuard Kids."""

from agent.ipc.pipe_client import (
    ERROR_PIPE_BUSY,
    NamedPipeClient,
    UserSessionAgentBridge,
)
from agent.ipc.pipe_server import (
    DEFAULT_PIPE_NAME,
    MAX_IPC_MESSAGE_BYTES,
    PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_SDDL,
    InMemoryPipeChannel,
    IpcNotification,
    NamedPipeServer,
    UserSessionCommand,
    build_pipe_security_attributes,
)

__all__ = [
    "DEFAULT_PIPE_NAME",
    "ERROR_PIPE_BUSY",
    "InMemoryPipeChannel",
    "IpcNotification",
    "MAX_IPC_MESSAGE_BYTES",
    "NamedPipeClient",
    "NamedPipeServer",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "PIPE_SDDL",
    "UserSessionAgentBridge",
    "UserSessionCommand",
    "build_pipe_security_attributes",
]
