#!/usr/bin/env python3
"""Selva Creator Admin Server & Live Room Dashboard (Zero Dependencies)."""

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADMIN_TOKEN_SHA256 = os.environ.get(
    "SELVA_ADMIN_TOKEN_SHA256",
    "40e756b18914f7e55df18b2693b6c55b20a11ddcc1938a8277639b67b3d7fed1",
)

def is_valid_token(tok):
    if not tok:
        return False
    return hashlib.sha256(tok.encode("utf-8")).hexdigest().lower() == ADMIN_TOKEN_SHA256.lower()
PORT = int(os.environ.get("PORT", os.environ.get("SELVA_ADMIN_PORT", "8765")))
RELAY_PORT = int(os.environ.get("SELVA_RELAY_PORT", "27946"))

# room_code -> {code, host, ip, mode, players, updated_at, queue: []}
ROOMS = {}
LOGS = []
RELAY_LOCK = threading.Lock()
# room_code -> {"host": addr, "clients": {cid: addr}, "addr_map": {addr: cid}, "next_id": 1, "ts": float}
RELAY_ROOMS = {}

def relay_dispatch(data, peer_key, send_fn):
    if len(data) < 15 or data[:4] != b"SLRL":
        return
    code = data[4:10].decode("ascii", errors="ignore")
    role = data[10]
    peer_id = struct.unpack("!I", data[11:15])[0]
    payload = data[15:]
    now = time.time()
    with RELAY_LOCK:
        rr = RELAY_ROOMS.setdefault(code, {"host": None, "clients": {}, "addr_map": {}, "next_id": 1, "ts": now})
        rr["ts"] = now
        if role == 1:
            rr["host"] = send_fn
            if payload:
                pkt = b"SLRL" + data[4:10] + b"\x01\x00\x00\x00\x00" + payload
                if peer_id == 0:
                    for c_fn in list(rr["clients"].values()):
                        try: c_fn(pkt)
                        except Exception: pass
                else:
                    c_fn = rr["clients"].get(peer_id)
                    if c_fn:
                        try: c_fn(pkt)
                        except Exception: pass
        else:
            cid = rr["addr_map"].get(peer_key)
            if cid is None:
                cid = rr["next_id"]
                rr["next_id"] = 1 if cid >= 30000 else cid + 1
                rr["addr_map"][peer_key] = cid
                rr["clients"][cid] = send_fn
            h_fn = rr["host"]
            if h_fn and payload:
                pkt = b"SLRL" + data[4:10] + b"\x00" + struct.pack("!I", cid) + payload
                try: h_fn(pkt)
                except Exception: pass

def udp_relay_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", RELAY_PORT))
    print(f"Selva UDP Relay listening on 0.0.0.0:{RELAY_PORT}")
    while True:
        try:
            data, addr = sock.recvfrom(2048)
            relay_dispatch(data, addr, lambda pkt, a=addr: sock.sendto(pkt, a))
        except Exception:
            pass

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def ws_send_ctrl(conn, opcode, payload=b""):
    n = len(payload)
    if n > 125:
        payload = payload[:125]
        n = 125
    conn.sendall(bytes([0x80 | opcode, n]) + payload)

def ws_send_frame(conn, payload):
    n = len(payload)
    if n < 126:
        hdr = bytes([0x82, n])
    else:
        hdr = bytes([0x82, 126]) + struct.pack("!H", n)
    conn.sendall(hdr + payload)

def ws_recv_frame(conn):
    b1 = recv_exact(conn, 2)
    if b1 is None:
        return None
    op = b1[0] & 0x0F
    masked = (b1[1] & 0x80) != 0
    ln = b1[1] & 0x7F
    if ln == 126:
        ext = recv_exact(conn, 2)
        if ext is None: return None
        ln = struct.unpack("!H", ext)[0]
    elif ln == 127:
        return None
    mask = recv_exact(conn, 4) if masked else b"\x00\x00\x00\x00"
    if mask is None:
        return None
    raw = recv_exact(conn, ln) if ln > 0 else b""
    if raw is None:
        return None
    if masked and ln > 0:
        data = bytearray(raw)
        for i in range(ln):
            data[i] ^= mask[i % 4]
        raw = bytes(data)
    if op == 8:
        return None
    return (op, raw)

HTML_PAGE = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Selva Creator Control Center</title>
<style>
  body { background:#0b0f17; color:#eef2f7; font-family:system-ui,sans-serif; margin:0; padding:16px; }
  h1 { color:#ffd56b; font-size:20px; margin:0 0 12px; }
  .card { background:#141a26; border:1px solid #263044; border-radius:10px; padding:12px; margin-bottom:12px; }
  input, button { background:#1d2536; color:#fff; border:1px solid #34425e; border-radius:6px; padding:8px 10px; font-size:13px; }
  button { cursor:pointer; background:#2c4a82; font-weight:600; }
  button.danger { background:#7a2626; }
  .row { display:flex; gap:8px; flex-wrap:wrap; margin-top:8px; }
  .muted { color:#8f9ab0; font-size:12px; }
  pre { background:#090d14; padding:8px; border-radius:6px; overflow:auto; font-size:12px; max-height:180px; }
</style>
</head>
<body>
  <h1>Selva Creator Control Center</h1>
  <div class="card">
    <div class="row">
      <input id="tok" type="password" placeholder="Creator Password" value="">
      <button onclick="refresh()">Unlock / Refresh</button>
    </div>
    <div id="status" class="muted" style="margin-top:6px;">Enter your Creator Password to view all rooms & control players.</div>
  </div>
  <div id="rooms"></div>
  <div class="card">
    <b>Recent Activity</b>
    <pre id="logs"></pre>
  </div>
<script>
async function api(path, body) {
  const tok = document.getElementById('tok').value;
  const res = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers: {'Content-Type':'application/json', 'X-Admin-Token': tok},
    body: body ? JSON.stringify(body) : undefined
  });
  return res.json();
}
async function sendCmd(code, cmd) {
  if (!cmd) return;
  const r = await api('/api/cmd', {code, cmd});
  document.getElementById('status').textContent = r.msg || 'Sent';
  refresh();
}
async function refresh() {
  try {
    const d = await api('/api/state');
    if (d.error) { document.getElementById('status').textContent = d.error; return; }
    document.getElementById('status').textContent = 'Connected · Active rooms: ' + d.rooms.length;
    const box = document.getElementById('rooms');
    box.innerHTML = '';
    d.rooms.forEach(rm => {
      const div = document.createElement('div');
      div.className = 'card';
      div.innerHTML = `<b>Room ${rm.code}</b> · Host: ${rm.host} · IP: ${rm.ip} · Players: ${(rm.players||[]).length}
        <div class="muted">${(rm.players||[]).map(p => `[${p.slot}] ${p.name}`).join('  |  ')}</div>
        <div class="row">
          <input id="c_${rm.code}" placeholder="Command (e.g. announce:Hi, kick:1, close, weather:set:THUNDER, rules:cash:50000)">
          <button onclick="sendCmd('${rm.code}', document.getElementById('c_${rm.code}').value)">Send</button>
          <button class="danger" onclick="sendCmd('${rm.code}', 'close')">Close Room</button>
        </div>`;
      box.appendChild(div);
    });
    document.getElementById('logs').textContent = (d.logs||[]).slice(-25).join('\\n');
  } catch (e) {
    document.getElementById('status').textContent = 'Error: ' + e;
  }
}
setInterval(() => { if (document.getElementById('tok').value) refresh(); }, 4000);
</script>
</body>
</html>
"""

def prune():
    now = time.time()
    dead = [k for k, v in ROOMS.items() if now - v.get("updated_at", 0) > 35]
    for k in dead:
        ROOMS.pop(k, None)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code, data, ctype="application/json"):
        raw = data.encode("utf-8") if isinstance(data, str) else json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n <= 0 or n > 65536:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def do_GET(self):
        prune()
        if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers.get("Sec-WebSocket-Key", "")
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", acc)
            self.end_headers()
            ws_lock = threading.Lock()
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            def ws_send(pkt):
                with ws_lock:
                    ws_send_frame(self.connection, pkt)
            try:
                while True:
                    res = ws_recv_frame(self.connection)
                    if res is None:
                        break
                    op, frame = res
                    if op == 9: # PING -> PONG
                        with ws_lock:
                            ws_send_ctrl(self.connection, 10, frame)
                        continue
                    if op == 10: # PONG
                        continue
                    if frame:
                        relay_dispatch(frame, self.connection, ws_send)
            except Exception:
                pass
            return
        if self.path == "/" or self.path.startswith("/?"):
            return self._send(200, HTML_PAGE, "text/html; charset=utf-8")
        if self.path == "/api/public_rooms":
            pub = []
            for rm in ROOMS.values():
                pub.append({
                    "code": rm.get("code", ""),
                    "host": rm.get("host", "Host"),
                    "players": len(rm.get("players", [])),
                    "mode": rm.get("mode", 0),
                    "relayPort": RELAY_PORT,
                })
            return self._send(200, {"rooms": pub})
        if self.path == "/api/state":
            if not is_valid_token(self.headers.get("X-Admin-Token")):
                return self._send(403, {"error": "Invalid Creator Password"})
            return self._send(200, {"rooms": list(ROOMS.values()), "logs": LOGS[-40:]})
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        prune()
        body = self._read_json()
        if self.path == "/api/heartbeat":
            code = str(body.get("code", "")).strip()
            if not code:
                return self._send(400, {"error": "missing code"})
            rm = ROOMS.setdefault(code, {"code": code, "queue": []})
            rm["host"] = body.get("host", "Host")
            rm["ip"] = self.client_address[0]
            rm["mode"] = body.get("mode", 0)
            rm["players"] = body.get("players", [])
            rm["updated_at"] = time.time()
            cmds = rm["queue"][:]
            rm["queue"].clear()
            return self._send(200, {"ok": True, "cmds": cmds})

        if self.path == "/api/cmd":
            if not is_valid_token(self.headers.get("X-Admin-Token")):
                return self._send(403, {"error": "Invalid Creator Password"})
            code = str(body.get("code", "")).strip()
            cmd = str(body.get("cmd", "")).strip()
            if not cmd:
                return self._send(400, {"error": "empty cmd"})
            if code == "*":
                for rm in ROOMS.values():
                    rm["queue"].append(cmd)
                LOGS.append(f"[{time.strftime('%H:%M:%S')}] ALL <- {cmd}")
                return self._send(200, {"ok": True, "msg": "Queued for all rooms"})
            if code not in ROOMS:
                return self._send(404, {"error": "Room not active"})
            ROOMS[code]["queue"].append(cmd)
            LOGS.append(f"[{time.strftime('%H:%M:%S')}] {code} <- {cmd}")
            return self._send(200, {"ok": True, "msg": f"Queued for {code}"})

        self._send(404, {"error": "Not found"})

if __name__ == "__main__":
    threading.Thread(target=udp_relay_loop, daemon=True).start()
    print(f"Selva Creator Admin Server listening on http://0.0.0.0:{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
