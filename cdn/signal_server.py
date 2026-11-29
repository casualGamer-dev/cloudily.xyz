"""Prototype CDN server: serves cdn/site/ and relays WebRTC signalling between the browsers visiting one site (a "room").
Run:  python cdn/signal_server.py   then open http://localhost:9100 in two tabs.
It never sees file bytes: browsers swap those over WebRTC data channels. Rooms are capped so one site cannot grow an unbounded mesh."""
import itertools
import json
from pathlib import Path

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles

ROOM_MAX = 8  # ponytail: a full mesh of 8 is 28 links; a tracker that hands out a few neighbours is the upgrade if rooms grow
app = FastAPI()
rooms: dict[str, dict[str, WebSocket]] = {}
ids = itertools.count(1)


@app.websocket("/signal")
async def signal(ws: WebSocket, room: str = "demo"):
    await ws.accept()
    peers = rooms.setdefault(room[:64], {})
    if len(peers) >= ROOM_MAX:
        await ws.close(code=1013)
        return
    me = f"p{next(ids)}"
    await ws.send_text(json.dumps({"t": "hello", "id": me, "peers": list(peers)}))
    peers[me] = ws
    try:
        while True:
            m = json.loads(await ws.receive_text())
            dst = peers.get(m.get("to"))
            if dst:
                await dst.send_text(json.dumps({"t": "signal", "from": me, "data": m.get("data")}))
    except (WebSocketDisconnect, ValueError):
        pass
    finally:
        peers.pop(me, None)
        for w in list(peers.values()):
            try:
                await w.send_text(json.dumps({"t": "leave", "id": me}))
            except Exception:
                pass


app.mount("/", StaticFiles(directory=Path(__file__).parent / "site", html=True), name="site")

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9100, log_level="warning")
