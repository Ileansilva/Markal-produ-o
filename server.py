from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import webbrowser
from getpass import getpass
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("MARKAL_DB_PATH", str(BASE / "markal.sqlite3")))
HOST = os.environ.get("MARKAL_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", os.environ.get("MARKAL_PORT", "8765")))
SECTORS = [
    "Engenharia", "Laser", "Torno", "Fresa", "Montagem para solda",
    "Solda final", "Acabamento / retirada de respingos", "Jato de granalha",
    "Pintura", "Montagem da máquina", "Inspeção final", "Estoque", "Encarregado",
]
PBKDF2_ROUNDS = 180_000
SESSION_SECONDS = 12 * 60 * 60


def connect():
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    return db


def init_db():
    with connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                sector TEXT PRIMARY KEY,
                salt BLOB NOT NULL,
                pin_hash BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                sector TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS app_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                payload TEXT NOT NULL,
                revision INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                order_no TEXT NOT NULL,
                part TEXT NOT NULL,
                status TEXT NOT NULL,
                current_sector TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_orders_sector_status
                ON orders(current_sector, status);
            CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at);
            CREATE TABLE IF NOT EXISTS movement_events (
                event_id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                sector TEXT NOT NULL,
                occurred_at INTEGER NOT NULL,
                description TEXT NOT NULL,
                FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_events_sector_time
                ON movement_events(sector, occurred_at);
        """)


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class Handler(SimpleHTTPRequestHandler):
    server_version = "MarkalLocal/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE), **kwargs)

    def log_message(self, fmt, *args):
        # Keep request logs concise and never log request bodies or PINs.
        super().log_message(fmt, *args)

    def send_json(self, status, value):
        body = json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 20_000_000:
                raise ValueError("Corpo vazio ou acima do limite de 20 MB.")
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("JSON inválido.") from exc

    def get_sector(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token_hash = hashlib.sha256(auth[7:].encode("utf-8")).hexdigest()
        now = int(time.time())
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            row = db.execute(
                "SELECT sector FROM sessions WHERE token_hash=? AND expires_at>=?",
                (token_hash, now),
            ).fetchone()
        return row["sector"] if row else None

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            return self.send_json(200, {"ok": True, "database": "sqlite"})
        if parsed.path == "/api/access":
            sector = parse_qs(parsed.query).get("sector", [""])[0]
            if sector not in SECTORS:
                return self.send_json(400, {"error": "Setor inválido."})
            with connect() as db:
                exists = db.execute("SELECT 1 FROM users WHERE sector=?", (sector,)).fetchone()
            return self.send_json(200, {"configured": bool(exists)})
        if parsed.path == "/api/state":
            sector = self.get_sector()
            if not sector:
                return self.send_json(401, {"error": "Sessão ausente ou expirada."})
            with connect() as db:
                row = db.execute("SELECT payload, revision FROM app_state WHERE id=1").fetchone()
            if not row:
                return self.send_json(200, {"initialized": False, "revision": 0, "items": [], "events": []})
            state = json.loads(row["payload"])
            state["initialized"] = True
            state["revision"] = row["revision"]
            return self.send_json(200, state)
        if parsed.path in ("/", "/index.html"):
            return super().do_GET()
        return self.send_json(404, {"error": "Arquivo ou rota não encontrado."})

    def do_POST(self):
        parsed = urlparse(self.path)
        try:
            body = self.read_json()
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})

        if parsed.path == "/api/login":
            sector = str(body.get("sector", ""))
            pin = str(body.get("pin", ""))
            confirm = str(body.get("pinConfirm", ""))
            if sector not in SECTORS:
                return self.send_json(400, {"error": "Perfil inválido."})
            if len(pin) < 4 or len(pin) > 128:
                return self.send_json(400, {"error": "O PIN deve ter entre 4 e 128 caracteres."})
            with connect() as db:
                user = db.execute("SELECT salt, pin_hash FROM users WHERE sector=?", (sector,)).fetchone()
                if not user:
                    if os.environ.get("MARKAL_ALLOW_PIN_SETUP", "1") != "1":
                        return self.send_json(403, {"error": "Acesso ainda não provisionado. Peça ao administrador do sistema para cadastrar este setor."})
                    if pin != confirm:
                        return self.send_json(400, {"error": "Os PINs não coincidem."})
                    salt = secrets.token_bytes(16)
                    pin_hash = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, PBKDF2_ROUNDS)
                    db.execute("INSERT INTO users(sector,salt,pin_hash,created_at) VALUES(?,?,?,?)",
                               (sector, salt, pin_hash, int(time.time())))
                else:
                    attempt = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), user["salt"], PBKDF2_ROUNDS)
                    if not hmac.compare_digest(attempt, user["pin_hash"]):
                        return self.send_json(401, {"error": "PIN incorreto."})
                token = secrets.token_urlsafe(36)
                expires = int(time.time()) + SESSION_SECONDS
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                db.execute("INSERT INTO sessions(token_hash,sector,expires_at) VALUES(?,?,?)",
                           (token_hash, sector, expires))
            return self.send_json(200, {"sector": sector, "token": token, "expiresAt": expires})

        if parsed.path == "/api/state":
            sector = self.get_sector()
            if not sector:
                return self.send_json(401, {"error": "Sessão ausente ou expirada."})
            items = body.get("items")
            events = body.get("events", [])
            if not isinstance(items, list) or not isinstance(events, list):
                return self.send_json(400, {"error": "Formato de estado inválido."})
            expected_revision = int(body.get("revision", 0))
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                current = db.execute("SELECT revision FROM app_state WHERE id=1").fetchone()
                revision = current["revision"] if current else 0
                if revision != expected_revision:
                    db.rollback()
                    return self.send_json(409, {"error": "Os dados foram atualizados em outro acesso. Atualize a página e tente novamente.", "revision": revision})
                new_revision = revision + 1
                payload = {"items": items, "events": events}
                db.execute("INSERT OR REPLACE INTO app_state(id,payload,revision,updated_at) VALUES(1,?,?,?)",
                           (json.dumps(payload, ensure_ascii=False), new_revision, int(time.time())))
                db.execute("DELETE FROM orders")
                for item in items:
                    if not isinstance(item, dict) or not item.get("id"):
                        continue
                    route = item.get("route") if isinstance(item.get("route"), list) else []
                    step = max(0, min(int(item.get("step", 0)), max(len(route)-1, 0)))
                    current_sector = "Estoque" if item.get("status") == "in_stock" else (route[step] if route else "Engenharia")
                    db.execute("INSERT INTO orders(id,order_no,part,status,current_sector,created_at,updated_at,payload) VALUES(?,?,?,?,?,?,?,?)",
                               (str(item["id"]), str(item.get("order", "")), str(item.get("part", "")),
                                str(item.get("status", "")), current_sector, int(item.get("created", 0)),
                                int(item.get("updated", 0)), json.dumps(item, ensure_ascii=False)))
                    for n, event in enumerate(item.get("history", [])):
                        if not isinstance(event, dict):
                            continue
                        db.execute("INSERT OR REPLACE INTO movement_events(event_id,order_id,sector,occurred_at,description) VALUES(?,?,?,?,?)",
                                   (f"{item['id']}:{n}", str(item["id"]), str(event.get("actor", "")),
                                    int(event.get("at", 0)), str(event.get("action", ""))))
                db.commit()
            return self.send_json(200, {"ok": True, "revision": new_revision})

        return self.send_json(404, {"error": "Rota não encontrada."})


def provision_sector(sector):
    if sector not in SECTORS:
        print("Setor inválido. Opções: " + ", ".join(SECTORS))
        return 2
    pin = getpass(f"Novo PIN compartilhado do setor {sector}: ")
    confirm = getpass("Confirme o PIN: ")
    if len(pin) < 12:
        print("Use um PIN/senha com pelo menos 12 caracteres.")
        return 2
    if pin != confirm:
        print("Os valores não coincidem.")
        return 2
    init_db()
    salt = secrets.token_bytes(16)
    pin_hash = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, PBKDF2_ROUNDS)
    with connect() as db:
        db.execute("INSERT INTO users(sector,salt,pin_hash,created_at) VALUES(?,?,?,?) "
                   "ON CONFLICT(sector) DO UPDATE SET salt=excluded.salt,pin_hash=excluded.pin_hash,created_at=excluded.created_at",
                   (sector, salt, pin_hash, int(time.time())))
    print(f"Acesso do setor {sector} provisionado.")
    return 0


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "provision-sector":
        raise SystemExit(provision_sector(sys.argv[2]))
    init_db()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST if HOST != '0.0.0.0' else '127.0.0.1'}:{PORT}/"
    print(f"Markal iniciado em {url}")
    print(f"Banco SQLite: {DB_PATH}")
    print("Feche esta janela para encerrar o servidor.")
    if os.environ.get("MARKAL_NO_BROWSER") != "1":
        threading.Timer(1.0, lambda: webbrowser.open_new_tab(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor encerrado.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
