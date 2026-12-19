import json
import mmap
import os
import re
import socket
import struct
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

SOCK = os.environ.get("SENTINEL_SOCK", "/run/sentinel.sock")
SHM = "/dev/shm/sentinel_stats"

FMT = "<QQQqddQQQQQQq"
FIELDS = ["seq", "version", "daemon_pid", "updated_ms", "cpu_pct", "mem_pct", "mem_total_kb",
          "mem_avail_kb", "alerts_open", "usb_pending", "fw_blocked_apps", "conns", "start_ms"]
SIZE = struct.calcsize(FMT)

ALLOWED = {
    "alert": {"approve", "block", "allow"},
    "usb": {"approve", "block"},
    "fw": {"block", "unblock"},
}
SAFE = re.compile(r"^[A-Za-z0-9_./+: -]{1,300}$")

app = FastAPI(title="SentinelOS")

def ask(cmd: str) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect(SOCK)
            s.sendall((cmd + "\n").encode())
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        return json.loads(data.decode() or "{}")
    except (FileNotFoundError, ConnectionRefusedError):
        raise HTTPException(503, "sentineld is not running")
    except PermissionError:
        raise HTTPException(503, f"no permission for {SOCK} (start the dashboard with sudo)")
    except (OSError, json.JSONDecodeError) as e:
        raise HTTPException(502, f"daemon error: {e}")

def read_stats() -> dict | None:
    try:
        with open(SHM, "rb") as f, mmap.mmap(f.fileno(), SIZE, access=mmap.ACCESS_READ) as m:
            for _ in range(10):
                before = struct.unpack_from("<Q", m, 0)[0]
                if before % 2 == 0:
                    values = struct.unpack_from(FMT, m, 0)
                    if struct.unpack_from("<Q", m, 0)[0] == before:
                        return dict(zip(FIELDS, values))
                time.sleep(0.001)
    except (FileNotFoundError, ValueError):
        pass
    return None

@app.get("/api/stats")
def stats():
    s = read_stats()
    if not s:
        raise HTTPException(503, "shared memory not found - is sentineld running?")
    s["daemon_alive"] = time.time() * 1000 - s["updated_ms"] < 5000
    return s

@app.get("/api/status")
def status():
    return ask("status")

@app.get("/api/events")
def events(since: int = 0):
    return ask(f"events {since}")

@app.get("/api/alerts")
def alerts():
    return ask("alerts")

@app.get("/api/usb")
def usb():
    return ask("usb list")

@app.get("/api/conns")
def conns():
    return ask("fw conns")

@app.get("/api/fw")
def fw():
    return ask("fw list")

class Command(BaseModel):
    cmd: str

@app.post("/api/command")
def command(c: Command):
    parts = c.cmd.split()
    if len(parts) < 3 or parts[0] not in ALLOWED or not SAFE.match(c.cmd):
        raise HTTPException(400, "command not allowed")
    action = parts[2] if parts[0] == "alert" else parts[1]
    if action not in ALLOWED[parts[0]]:
        raise HTTPException(400, "command not allowed")
    return ask(c.cmd)

@app.get("/")
def index():
    return FileResponse(Path(__file__).parent / "static" / "index.html")
