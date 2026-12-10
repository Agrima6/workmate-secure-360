"""Hosted SQLite (Turso / libSQL) over its HTTP API, shaped like the parts of sqlite3 this app uses.
Used when TURSO_DATABASE_URL is set; without it the app keeps using the local SQLite file."""
import base64, http.client, json, sqlite3, urllib.parse

CHUNK = 200          # statements per HTTP request for bulk writes


class Row(tuple):
    """Like sqlite3.Row: r[0], r["name"], dict(r)."""
    def __new__(cls, names, values):
        self = super().__new__(cls, values)
        self._names = names
        return self

    def keys(self):
        return list(self._names)

    def __getitem__(self, k):
        return super().__getitem__(self._names.index(k) if isinstance(k, str) else k)


class Cursor:
    def __init__(self, result=None):
        result = result or {}
        names = [c["name"] for c in result.get("cols", [])]
        self._rows = [Row(names, [_decode(v) for v in r]) for r in result.get("rows", [])]
        self.rowcount = result.get("affected_row_count", 0)
        last = result.get("last_insert_rowid")
        self.lastrowid = int(last) if last is not None else None
        self._i = 0

    def fetchone(self):
        if self._i >= len(self._rows):
            return None
        self._i += 1
        return self._rows[self._i - 1]

    def fetchall(self):
        out, self._i = self._rows[self._i:], len(self._rows)
        return out

    def __iter__(self):
        return iter(self.fetchall())


def _encode(v):
    if v is None: return {"type": "null"}
    if isinstance(v, int): return {"type": "integer", "value": str(int(v))}
    if isinstance(v, float): return {"type": "float", "value": v}
    if isinstance(v, bytes): return {"type": "blob", "base64": base64.b64encode(v).decode()}
    return {"type": "text", "value": str(v)}


def _decode(v):
    t = v["type"]
    if t == "null": return None
    if t == "integer": return int(v["value"])
    if t == "float": return float(v["value"])
    if t == "blob": return base64.b64decode(v["base64"] + "==")
    return v["value"]


class Connection:
    def __init__(self, url, token):
        u = urllib.parse.urlparse(url.replace("libsql://", "https://"))
        self._cls = http.client.HTTPConnection if u.scheme == "http" else http.client.HTTPSConnection
        self._host, self._token, self._http = u.netloc, token, None

    def _post(self, stmts):
        # Each request is its own database connection, so foreign keys are switched on every time.
        reqs = [{"type": "execute", "stmt": {"sql": "PRAGMA foreign_keys=ON"}}]
        reqs += [{"type": "execute", "stmt": {"sql": s, "args": [_encode(a) for a in args]}} for s, args in stmts]
        reqs.append({"type": "close"})
        body = json.dumps({"requests": reqs})
        headers = {"Authorization": "Bearer " + self._token, "Content-Type": "application/json"}
        for attempt in (1, 2):
            reused = self._http is not None
            try:
                self._http = self._http or self._cls(self._host, timeout=30)
                self._http.request("POST", "/v2/pipeline", body, headers)
                resp = self._http.getresponse()
                data = resp.read()
                break
            except (OSError, http.client.HTTPException):
                self.close()
                if attempt == 2 or not reused:       # only retry a stale kept-alive socket
                    raise
        if resp.status != 200:
            raise sqlite3.OperationalError(f"database server returned {resp.status}: {data[:200]!r}")
        out = []
        for r in json.loads(data)["results"][1:1 + len(stmts)]:
            if r["type"] == "error":
                msg = r["error"]["message"]
                raise (sqlite3.IntegrityError if "constraint" in msg.lower() else sqlite3.OperationalError)(msg)
            out.append(r["response"]["result"])
        return out

    def execute(self, sql, args=()):
        return Cursor(self._post([(sql, args)])[0])

    def executemany(self, sql, rows):
        rows = list(rows)
        for i in range(0, len(rows), CHUNK):
            self._post([(sql, a) for a in rows[i:i + CHUNK]])
        return Cursor()

    def executescript(self, script):
        self._post([(s.strip(), ()) for s in script.split(";") if s.strip()])

    def commit(self):
        pass                                          # every request commits on its own

    def close(self):
        if self._http:
            self._http.close()
            self._http = None
