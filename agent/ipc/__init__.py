"""Gói giao tiếp liên tiến trình (IPC Named Pipe) của OpenGuard Kids."""

from agent.ipc.pipe_client import (
    ERROR_PIPE_BUSY,
    NamedPipeClient,
    UserSessionAgentBridge,
)
from agent.ipc.pipe_server import (
    DEFAULT_PIPE_NAME,
    ERROR_BROKEN_PIPE,
    ERROR_MORE_DATA,
    ERROR_PIPE_CONNECTED,
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    MAX_IPC_MESSAGE_BYTES,
    PIPE_CLIENT_ACCESS_MASK,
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
    "ERROR_BROKEN_PIPE",
    "ERROR_MORE_DATA",
    "ERROR_PIPE_CONNECTED",
    "ERROR_PIPE_BUSY",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "InMemoryPipeChannel",
    "IpcNotification",
    "MAX_IPC_MESSAGE_BYTES",
    "NamedPipeClient",
    "NamedPipeServer",
    "PIPE_CLIENT_ACCESS_MASK",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "PIPE_SDDL",
    "UserSessionAgentBridge",
    "UserSessionCommand",
    "build_pipe_security_attributes",
]
