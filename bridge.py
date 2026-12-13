"""
Accurate Tracking AIS-140 TCP Bridge
Receives authenticated HTTPS JSON from Google Apps Script and forwards packet bytes to a TCP endpoint.
Run behind HTTPS reverse proxy (Caddy/Nginx). Do not expose unauthenticated.
"""
import os, socket, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ.get("BRIDGE_API_TOKEN", "")
# Render requires binding to 0.0.0.0 and the platform-provided PORT.
BIND = os.environ.get("BRIDGE_BIND", "0.0.0.0")
PORT = int(os.environ.get("PORT", os.environ.get("BRIDGE_HTTP_PORT", "8787")))
MAX_BODY = 128 * 1024
ALLOWED_HOSTS = [x.strip() for x in os.environ.get("ALLOWED_TCP_HOSTS", "103.234.162.150").split(",") if x.strip()]
ALLOWED_PORTS = [int(x.strip()) for x in os.environ.get("ALLOWED_TCP_PORTS", "5012").split(",") if x.strip()]

class Handler(BaseHTTPRequestHandler):
    server_version = "AccurateAIS140Bridge/1.0"

    def _json(self, status, data):
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            return self._json(200, {"ok": True, "service": "Accurate AIS-140 TCP Bridge"})
        return self._json(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        if self.path != "/push":
            return self._json(404, {"ok": False, "error": "Not found"})
        if not TOKEN:
            return self._json(503, {"ok": False, "error": "BRIDGE_API_TOKEN is not configured"})
        auth = self.headers.get("Authorization", "")
        if auth != "Bearer " + TOKEN:
            return self._json(401, {"ok": False, "error": "Unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > MAX_BODY:
                return self._json(400, {"ok": False, "error": "Invalid request size"})
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            host = str(req.get("host", "")).strip()
            port = int(req.get("port", 0))
            packet = req.get("packet")
            timeout = max(0.5, min(float(req.get("timeout", 3)), 15.0))
            if host not in ALLOWED_HOSTS or port not in ALLOWED_PORTS:
                return self._json(403, {"ok": False, "error": "TCP destination is not allowlisted"})
            if not isinstance(packet, str) or not packet:
                return self._json(400, {"ok": False, "error": "packet must be a non-empty string"})
            data = packet.encode("utf-8")
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(data)
                try:
                    response = sock.recv(8192)
                    response_text = response.decode("utf-8", errors="replace")
                except socket.timeout:
                    response_text = ""
            return self._json(200, {
                "ok": True, "sent_bytes": len(data), "host": host, "port": port,
                "response": response_text,
                "response_note": "Empty response may mean the server does not ACK immediately; check server logs."
            })
        except socket.timeout:
            return self._json(504, {"ok": False, "error": "TCP response timeout"})
        except Exception as e:
            return self._json(500, {"ok": False, "error": str(e)})

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("Set BRIDGE_API_TOKEN to a long random secret before starting.")
    print(f"Bridge listening on {BIND}:{PORT}; TCP allowlist={ALLOWED_HOSTS}:{ALLOWED_PORTS}")
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
