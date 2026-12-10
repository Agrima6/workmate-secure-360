"""Stand-in for Turso's HTTP API (/v2/pipeline) backed by a local SQLite file. For tests only."""
import base64, json, sqlite3, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def enc(v):
    if v is None: return {"type": "null"}
    if isinstance(v, int): return {"type": "integer", "value": str(v)}
    if isinstance(v, float): return {"type": "float", "value": v}
    if isinstance(v, bytes): return {"type": "blob", "base64": base64.b64encode(v).decode()}
    return {"type": "text", "value": v}


def dec(a):
    t = a["type"]
    return None if t == "null" else int(a["value"]) if t == "integer" else float(a["value"]) if t == "float" else a["value"]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        reqs = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["requests"]
        c = sqlite3.connect(sys.argv[2], timeout=30, isolation_level=None)
        out = []
        for r in reqs:
            if r["type"] == "close":
                out.append({"type": "ok", "response": {"type": "close"}}); continue
            try:
                cur = c.execute(r["stmt"]["sql"], [dec(a) for a in r["stmt"].get("args", [])])
                out.append({"type": "ok", "response": {"type": "execute", "result": {
                    "cols": [{"name": d[0]} for d in cur.description or []], "rows": [[enc(v) for v in row] for row in cur.fetchall()],
                    "affected_row_count": max(cur.rowcount, 0), "last_insert_rowid": str(cur.lastrowid) if cur.lastrowid else None}}})
            except sqlite3.Error as e:
                out.append({"type": "error", "error": {"message": str(e)}})
        c.close()
        body = json.dumps({"baton": None, "results": out}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
