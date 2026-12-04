"""SQLite layer: WAL mode, tenant-scoped tables, append-only HMAC-chained audit log.
Works on Python 3.8+. Run `python -m backend.database init` to create/seed the database."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("VELODESK_DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.environ.get("VELODESK_DB", os.path.join(DATA_DIR, "velodesk.db"))
DEFAULT_TENANT = 1

RUNS_DDL = """
CREATE TABLE IF NOT EXISTS mission_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL, mission_id INTEGER NOT NULL, ticket_id INTEGER,
  target TEXT NOT NULL DEFAULT '', params TEXT NOT NULL, steps TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running','awaiting_approval','completed','failed','rejected')),
  demo_outcome TEXT NOT NULL DEFAULT 'ok', dry_run INTEGER NOT NULL DEFAULT 1,
  requested_by INTEGER, approved_by INTEGER,
  created_at TEXT NOT NULL, finished_at TEXT);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, slug TEXT);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  email TEXT NOT NULL, name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('employee','technician','lead')),
  pw_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (tenant_id, email));

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id INTEGER NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  requester_name TEXT NOT NULL, requester_email TEXT NOT NULL,
  asset TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL, description TEXT NOT NULL,
  priority TEXT NOT NULL CHECK (priority IN ('P1','P2','P3','P4')),
  ai_priority TEXT NOT NULL, ai_mission INTEGER, ai_confidence REAL NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','Resolved')),
  channel TEXT NOT NULL, created_by INTEGER,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS ticket_overrides (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL, ticket_id INTEGER NOT NULL REFERENCES tickets(id),
  old_priority TEXT NOT NULL, new_priority TEXT NOT NULL, reason TEXT NOT NULL,
  by_user INTEGER NOT NULL, at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT NOT NULL, status TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;

-- Identity attestation (structural, append-only). One attestation per ticket; never updated or deleted.
CREATE TABLE IF NOT EXISTS ticket_warning_seen (
  tenant_id INTEGER NOT NULL, ticket_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  version TEXT NOT NULL, at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, ticket_id, user_id));
CREATE TABLE IF NOT EXISTS ticket_attestations (
  tenant_id INTEGER NOT NULL, ticket_id INTEGER NOT NULL,
  choice TEXT NOT NULL CHECK (choice IN ('verified_in_person','verified_by_phone')),
  attestor_id INTEGER NOT NULL, attestor_email TEXT NOT NULL,
  warning_shown INTEGER NOT NULL, at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, ticket_id));
CREATE TRIGGER IF NOT EXISTS attest_no_update BEFORE UPDATE ON ticket_attestations
BEGIN SELECT RAISE(ABORT, 'ticket_attestations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS attest_no_delete BEFORE DELETE ON ticket_attestations
BEGIN SELECT RAISE(ABORT, 'ticket_attestations is append-only'); END;

CREATE INDEX IF NOT EXISTS ix_tickets_tenant ON tickets (tenant_id, status, priority);
CREATE INDEX IF NOT EXISTS ix_tickets_email ON tickets (tenant_id, requester_email);
CREATE INDEX IF NOT EXISTS ix_runs_target ON mission_runs (tenant_id, mission_id, target, created_at);
CREATE INDEX IF NOT EXISTS ix_audit_tenant ON audit_logs (tenant_id, id);
CREATE INDEX IF NOT EXISTS ix_sessions_exp ON sessions (expires_at);
"""


def utcnow(delta_minutes=0):
    return (datetime.utcnow() + timedelta(minutes=delta_minutes)).strftime("%Y-%m-%d %H:%M:%S")


def _connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)  # autocommit; we manage tx
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


@contextmanager
def read():
    conn = _connect()
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def tx():
    """One write transaction: BEGIN IMMEDIATE ... COMMIT (ROLLBACK on any exception)."""
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


def init_db():
    """Creates tables and upgrades older databases in place (safe to run on every start)."""
    with read() as conn:
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='mission_runs'").fetchone()
        if row and "'running'" not in row[0]:  # old CHECK constraint: rebuild the table, keep the rows
            conn.executescript("BEGIN; ALTER TABLE mission_runs RENAME TO mission_runs_old; " + RUNS_DDL +
                               " INSERT INTO mission_runs SELECT * FROM mission_runs_old; DROP TABLE mission_runs_old; COMMIT;")
        conn.executescript(RUNS_DDL + SCHEMA)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(tenants)")]
        if "slug" not in cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN slug TEXT")
        conn.execute("UPDATE tenants SET slug=CASE WHEN id=1 THEN 'default' ELSE 't'||id END WHERE slug IS NULL")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_tenants_slug ON tenants (slug)")


# ---------------------------------------------------------------- audit log
_key_cache = {}


def _audit_key():
    env = os.environ.get("VELODESK_AUDIT_KEY")
    if env:
        return env.encode("utf-8")
    if os.environ.get("VELODESK_ENV", "demo").lower() == "production":
        raise RuntimeError("Production needs VELODESK_AUDIT_KEY (a long random secret kept OUTSIDE the data folder). "
                           "A key file next to the database would let anyone with the folder forge the audit chain.")
    path = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "audit.key")
    if path not in _key_cache:
        if not os.path.exists(path):
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(secrets.token_hex(32))
            except FileExistsError:
                pass
        with open(path) as f:
            _key_cache[path] = f.read().strip().encode("utf-8")
    return _key_cache[path]


def _audit_hash(tenant_id, ts, actor, action, detail, status, prev_hash):
    payload = json.dumps([tenant_id, ts, actor, action, detail, status, prev_hash],
                         ensure_ascii=False, separators=(",", ":"))
    return hmac.new(_audit_key(), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def audit_append(conn, tenant_id, actor, action, detail, status="OK"):
    """Must be called inside tx() so the chain head is read and extended atomically."""
    detail = str(detail)[:500]
    actor = str(actor)[:120]
    row = conn.execute("SELECT hash FROM audit_logs WHERE tenant_id=? ORDER BY id DESC LIMIT 1",
                       (tenant_id,)).fetchone()
    prev = row["hash"] if row else "GENESIS"
    ts = utcnow()
    h = _audit_hash(tenant_id, ts, actor, action, detail, status, prev)
    conn.execute("INSERT INTO audit_logs (tenant_id, ts, actor, action, detail, status, prev_hash, hash) "
                 "VALUES (?,?,?,?,?,?,?,?)", (tenant_id, ts, actor, action, detail, status, prev, h))
    return h


def verify_audit(tenant_id=DEFAULT_TENANT):
    """Recompute the whole chain. Returns {ok, checked, broken_at, head}.
    Note: deleting the newest rows cannot be detected from inside the DB; store `head`
    somewhere external (email, syslog, printed report) to cover that case."""
    prev = "GENESIS"
    checked = 0
    with read() as conn:
        for r in conn.execute("SELECT * FROM audit_logs WHERE tenant_id=? ORDER BY id", (tenant_id,)):
            expect = _audit_hash(tenant_id, r["ts"], r["actor"], r["action"], r["detail"], r["status"], prev)
            if r["prev_hash"] != prev or r["hash"] != expect:
                return {"ok": False, "checked": checked, "broken_at": r["id"], "head": None}
            prev = r["hash"]
            checked += 1
    return {"ok": True, "checked": checked, "broken_at": None, "head": prev if checked else None}


# ---------------------------------------------------------------- seeding
DEMO_USERS = [
    ("samer@company.local", "Samer Gharbi", "employee"),
    ("amine@company.local", "Amine Trabelsi", "technician"),
    ("rim@company.local", "Rim Ben Salah", "lead"),
]


def seed_if_empty():
    """Creates the demo tenant + users with RANDOM passwords. Returns [(email, role, password)]
    only when it created them (shown once on the console)."""
    from . import security, triage
    with tx() as conn:
        if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return []
        now = utcnow()
        if os.environ.get("VELODESK_ENV", "demo").lower() == "production":
            # No demo accounts in production: only the default site; create the first lead from the CLI.
            cur = conn.execute("INSERT OR IGNORE INTO tenants (id, name, created_at, slug) VALUES (?,?,?,?)",
                               (DEFAULT_TENANT, "Default site", now, "default"))
            if cur.rowcount:
                audit_append(conn, DEFAULT_TENANT, "system", "SYSTEM_INIT", "Production database initialised, no demo accounts")
            return []
        conn.execute("INSERT INTO tenants (id, name, created_at, slug) VALUES (?,?,?,?)", (DEFAULT_TENANT, "Demo Company", now, "default"))
        creds = []
        for email, name, role in DEMO_USERS:
            pw = secrets.token_urlsafe(9)
            conn.execute("INSERT INTO users (tenant_id,email,name,role,pw_hash,created_at) VALUES (?,?,?,?,?,?)",
                         (DEFAULT_TENANT, email, name, role, security.hash_password(pw), now))
            creds.append((email, role, pw))
        if os.environ.get("VELODESK_ENV", "demo").lower() != "production":
            samples = [
                ("Samer Gharbi", "samer@company.local", "DESKTOP-AB123", "Portal", 1500,
                 "Outlook keeps saying credentials failed, I think I am locked out.", "Open"),
                ("Leila Mansour", "leila@company.local", "PRN-402", "Portal", 1400,
                 "Printer is offline, documents stuck in the queue.", "Open"),
                ("Karim Jlassi", "karim@company.local", "", "Phone", 1300,
                 "VPN is down for the whole sales team.", "Open"),
                ("Samer Gharbi", "samer@company.local", "", "Portal", 7000,
                 "How do I share a calendar with my assistant?", "Resolved"),
            ]
            for name, email, asset, ch, age, desc, status in samples:
                t = triage.classify(desc)
                ts = utcnow(-age)
                conn.execute(
                    "INSERT INTO tickets (tenant_id,requester_name,requester_email,asset,category,description,priority,"
                    "ai_priority,ai_mission,ai_confidence,status,channel,created_at,updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (DEFAULT_TENANT, name, email, asset, t["category"], desc, t["priority"], t["priority"],
                     t["mission_id"], t["confidence"], status, ch, ts, ts))
            for mid in (1, 1, 2, 2, 2, 10, 10, 15, 16, 3, 9):  # past runs so the ROI page is not empty
                conn.execute("INSERT INTO mission_runs (tenant_id,mission_id,target,params,steps,status,dry_run,created_at,finished_at) "
                             "VALUES (?,?,?,?,?,?,1,?,?)", (DEFAULT_TENANT, mid, "seed", "{}", "[]", "completed", now, now))
        audit_append(conn, DEFAULT_TENANT, "system", "SYSTEM_SEED", "Demo tenant and users created")
        return creds


def user_count():
    with read() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def check_config():
    """Fail fast at start-up with a readable message instead of a 500 on the first login."""
    try:
        _audit_key()
    except RuntimeError as e:
        raise SystemExit("CONFIG ERROR: %s" % e)


def reset_password(email, tenant_id=DEFAULT_TENANT):
    from . import security
    pw = secrets.token_urlsafe(9)
    with tx() as conn:
        cur = conn.execute("UPDATE users SET pw_hash=?, failed_logins=0, locked_until=NULL WHERE tenant_id=? AND email=?",
                           (security.hash_password(pw), tenant_id, email.strip().lower()))
        if cur.rowcount != 1:
            return None
        conn.execute("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE tenant_id=? AND email=?)",
                     (tenant_id, email.strip().lower()))
        audit_append(conn, tenant_id, "cli", "PASSWORD_RESET_CLI", "Password reset for " + email.strip().lower())
    return pw


def create_tenant(name, slug):
    """A tenant = one company or one plant/site. Its data is invisible to every other tenant."""
    import re
    if not re.match(r"^[a-z0-9][a-z0-9-]{1,38}$", slug):
        raise ValueError("slug: 2-39 chars, lowercase letters, digits or '-'")
    with tx() as conn:
        cur = conn.execute("INSERT INTO tenants (name, created_at, slug) VALUES (?,?,?)", (name.strip()[:100], utcnow(), slug))
        tid = cur.lastrowid
        audit_append(conn, tid, "cli", "TENANT_CREATED", "%s (%s)" % (name.strip()[:100], slug))
    return tid


def create_user(tenant_id, email, name, role, password):
    from . import security
    if role not in ("employee", "technician", "lead"):
        raise ValueError("role must be employee, technician or lead")
    if len(password) < 10:
        raise ValueError("password must be at least 10 characters")
    with tx() as conn:
        conn.execute("INSERT INTO users (tenant_id,email,name,role,pw_hash,created_at) VALUES (?,?,?,?,?,?)",
                     (tenant_id, email.strip().lower(), name.strip()[:100], role, security.hash_password(password), utcnow()))
        audit_append(conn, tenant_id, "cli", "USER_CREATED", "%s role=%s" % (email.strip().lower(), role))


def _cli(argv):
    cmd = argv[1] if len(argv) > 1 else "init"
    if cmd == "init":
        init_db()
        creds = seed_if_empty()
        if creds:
            print("Database created at", DB_PATH)
            print("Demo accounts (shown once, change them):")
            for email, role, pw in creds:
                print("  %-24s %-11s %s" % (email, role, pw))
        else:
            print("Database already initialised:", DB_PATH)
    elif cmd == "reset-password" and len(argv) > 2:
        pw = reset_password(argv[2])
        print("No such user" if pw is None else "New password for %s: %s" % (argv[2], pw))
    elif cmd == "verify-audit":
        print(verify_audit(int(argv[2]) if len(argv) > 2 else DEFAULT_TENANT))
    elif cmd == "create-tenant" and len(argv) > 3:
        init_db()
        print("tenant id:", create_tenant(argv[2], argv[3]))
    elif cmd == "create-user" and len(argv) > 5:
        import getpass
        init_db()
        pw = getpass.getpass("Password (min 10 chars): ")
        create_user(int(argv[2]), argv[3], argv[4], argv[5], pw)
        print("user created")
    elif cmd == "list-users":
        with read() as conn:
            for r in conn.execute("SELECT t.slug, u.tenant_id, u.email, u.role, u.active FROM users u JOIN tenants t ON t.id=u.tenant_id ORDER BY 2,3"):
                print("%-12s tenant=%d %-30s %-11s %s" % (r[0], r[1], r[2], r[3], "active" if r[4] else "disabled"))
    else:
        print("usage: python -m backend.database [init | reset-password EMAIL | verify-audit [TENANT_ID] |\n"
              "       create-tenant NAME SLUG | create-user TENANT_ID EMAIL NAME ROLE | list-users]")


if __name__ == "__main__":
    _cli(sys.argv)
