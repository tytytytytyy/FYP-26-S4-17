"""Keeps the open dashboard connections so new alerts can be pushed to the right people."""

import logging

from fastapi import WebSocket

log = logging.getLogger(__name__)


class AlertHub:
    """One connection per open dashboard. A message only goes to its own workspace."""

    def __init__(self) -> None:
        self.clients: dict[WebSocket, int | None] = {}

    async def connect(self, ws: WebSocket, workspace_id: int | None) -> None:
        await ws.accept()
        self.clients[ws] = workspace_id

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.pop(ws, None)

    async def broadcast(self, workspace_id: int, message: dict) -> None:
        for ws, ws_workspace in list(self.clients.items()):
            if ws_workspace != workspace_id:
                continue
            try:
                await ws.send_json(message)
            except Exception:  # a closed tab must not stop the others getting the alert
                log.info("Dropping a dead dashboard connection")
                self.disconnect(ws)


hub = AlertHub()
