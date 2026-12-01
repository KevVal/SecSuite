"""Client du canal IPC sécurisé vers le core-engine (voir docs/ipc.md)."""

from .client import (CoreClient, CoreRefused, CoreUnavailable, DEFAULT_PIPE, read_frame, request_bytes,
                     trusted_server, write_frame)

__all__ = ["CoreClient", "CoreRefused", "CoreUnavailable", "DEFAULT_PIPE", "read_frame", "request_bytes",
           "trusted_server", "write_frame"]
