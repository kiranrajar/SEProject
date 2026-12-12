"""Database access for RiskByte.

SQLite is used locally and in Docker. PostgreSQL is used when DATABASE_URL (or POSTGRES_URL) is set, which is how
Vercel's Neon integration connects the deployed app; then every short-lived copy of the app shares one database.
SQL is written once with '?' placeholders and two portable helpers, GREATEST(a, b) and FLOORDIV(a, b)."""
import os, re, sqlite3, threading, time
from contextlib import contextmanager

URL = (os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or "").strip()
PG = URL.startswith(("postgres://", "postgresql://"))
LOCK = threading.RLock()
_path = None          # SQLite file, set by init()
_pg = None            # one PostgreSQL connection per process, guarded by LOCK
_pg_used = 0.0
ID_TABLES = {"users", "files", "events", "alerts", "actions", "notes", "iocs", "audit", "orders"}


class Row(dict):
    """Dict row that also supports positional access, like sqlite3.Row."""
    def __init__(self, cols, vals):
        super().__init__(zip(cols, vals)); self._v = tuple(vals)
    def __getitem__(self, k): return self._v[k] if isinstance(k, int) else dict.__getitem__(self, k)


def _translate(sql):
    """Turn portable SQL into the active dialect. '?' inside quoted literals is left alone."""
    if PG:
        out, quote = [], False
        for ch in sql:
            if ch == "'": quote = not quote
            out.append("%s" if ch == "?" and not quote else ("%%" if ch == "%" else ch))
        sql = "".join(out)
        sql = re.sub(r"FLOORDIV\(([^,]+),([^)]+)\)", r"floor((\1)/(\2))::bigint", sql)
        return sql.replace("GREATEST(", "greatest(")
    sql = re.sub(r"FLOORDIV\(([^,]+),([^)]+)\)", r"cast((\1)/(\2) as integer)", sql)
    return sql.replace("GREATEST(", "max(")


def _rows(cur):
    if cur.description is None: return []
    cols = [d[0] for d in cur.description]
    return [Row(cols, r) for r in cur.fetchall()]


def _pg_conn():
    """Reuse the process's connection; after 30 s idle, check it is still alive (Neon closes idle connections)."""
    global _pg, _pg_used
    if _pg is not None and not _pg.closed and time.time() - _pg_used > 30:
        try: _pg.execute("select 1")
        except Exception:
            try: _pg.close()
            except Exception: pass
            _pg = None
    if _pg is None or _pg.closed:
        import psycopg                                              # installed on Vercel via requirements.txt
        # prepare_threshold=None: Neon's pooled endpoint (PgBouncer) does not support prepared statements
        _pg = psycopg.connect(URL, autocommit=True, prepare_threshold=None, connect_timeout=15)
    _pg_used = time.time()
    return _pg


def _sqlite(): return sqlite3.connect(_path() if callable(_path) else _path, timeout=30, isolation_level=None)


class Tx:
    """Statements run inside one transaction (see tx())."""
    def __init__(self, cur): self.cur = cur
    def q(self, sql, a=(), one=False):
        self.cur.execute(_translate(sql), tuple(a)); r = _rows(self.cur)
        return (r[0] if r else None) if one else r
    def x(self, sql, a=()):
        s = _translate(sql); table = _insert_table(s)
        if table in ID_TABLES and "returning" not in s.lower():
            self.cur.execute(s + " returning id", tuple(a)); r = self.cur.fetchone(); return r[0] if r else None
        self.cur.execute(s, tuple(a)); return getattr(self.cur, "lastrowid", None)
    def insert_many(self, table, cols, rows, returning=True, batch=400):
        """Multi-row insert. Returns new ids in the same order as rows (ids are assigned in increasing order)."""
        ids = []
        for i in range(0, len(rows), batch):
            chunk = rows[i:i + batch]
            ph = "(" + ",".join("?" * len(cols)) + ")"
            sql = f"insert into {table}({','.join(cols)}) values " + ",".join([ph] * len(chunk)) + (" returning id" if returning else "")
            self.cur.execute(_translate(sql), tuple(v for r in chunk for v in r))
            if returning: ids += sorted(r[0] for r in self.cur.fetchall())
        return ids
    def lock(self, key):
        """Serialise a critical section across every copy of the app (no-op beyond the process lock on SQLite)."""
        if PG: self.cur.execute("select pg_advisory_xact_lock(%s)", (key,))


def _insert_table(sql):
    m = re.match(r"\s*insert\s+into\s+(\w+)", sql, re.I); return m[1].lower() if m else None


@contextmanager
def tx():
    """Run several statements atomically: all of them are committed, or none."""
    with LOCK:
        if PG:
            c = _pg_conn()
            with c.transaction():
                with c.cursor() as cur:
                    yield Tx(cur)
        else:
            c = _sqlite()
            try:
                cur = c.cursor(); cur.execute("begin immediate")
                try: yield Tx(cur)
                except BaseException:
                    cur.execute("rollback"); raise
                cur.execute("commit")
            finally: c.close()


def q(sql, a=(), one=False):
    with LOCK:
        if PG:
            with _pg_conn().cursor() as cur:
                cur.execute(_translate(sql), tuple(a)); r = _rows(cur)
        else:
            c = _sqlite()
            try: cur = c.execute(_translate(sql), tuple(a)); r = _rows(cur)
            finally: c.close()
    return (r[0] if r else None) if one else r


def x(sql, a=()):
    with tx() as t: return t.x(sql, a)


# ---------------- schema ----------------
SQLITE_SCHEMA = """
create table if not exists users(id integer primary key, email text unique, pw text, totp text default '', role text, fails int default 0, locked real default 0, last_code text default '', last_step text default '', recovery text default '[]', created real default 0, name text default '');
create table if not exists sessions(id text primary key, user_id int, created real, last real, csrf text);
create table if not exists files(id integer primary key, name text, sha text, fmt text, parsed int, failed int, uploader text, ts real);
create table if not exists events(id integer primary key, file_id int, ts text, t real default 0, source text, src_ip text, dst_ip text, dport text default '', usr text, etype text, msg text, raw text, owner text default '');
create table if not exists alerts(id integer primary key, rule text, title text, severity int, mitre text, dkey text, src_ip text, status text default 'open', count int default 1, first_seen real, last_seen real,
  risk int default 0, verdict text default '', summary text default '', assignee text default '', target_user text default '', target_host text default '', owner text default '');
create table if not exists alert_events(alert_id int, event_id int);
create table if not exists actions(id integer primary key, alert_id int, type text, target text, state text, proposed_by text, approved_by text, ts real, reason text default '', owner text default '');
create table if not exists notes(id integer primary key, alert_id int, author text, body text, ts real);
create table if not exists iocs(id integer primary key, value text, kind text, note text, added_by text, ts real);
create table if not exists audit(id integer primary key, ts int, actor text, action text, detail text, prev text, hash text, sig text);
create table if not exists meta(k text primary key, v text);
create table if not exists orders(id integer primary key, ref text unique, plan text, cycle text, amount int, currency text, status text, created_by text, created real, method text default '', txn text default '', paid real default 0, bank text default '', note text default '');
create index if not exists ix_ae on alert_events(alert_id);
create index if not exists ix_ev_src on events(src_ip);
create index if not exists ix_ev_t on events(t);
create index if not exists ix_ev_owner on events(owner);
create index if not exists ix_alerts_owner on alerts(owner);
create trigger if not exists audit_no_update before update on audit begin select raise(abort,'append-only'); end;
create trigger if not exists audit_no_delete before delete on audit begin select raise(abort,'append-only'); end;
"""
SQLITE_MIGRATIONS = [("events", "t", "real default 0"), ("events", "dport", "text default ''"), ("alerts", "risk", "int default 0"),
                     ("alerts", "verdict", "text default ''"), ("alerts", "summary", "text default ''"), ("alerts", "assignee", "text default ''"),
                     ("alerts", "target_user", "text default ''"), ("alerts", "target_host", "text default ''"), ("actions", "reason", "text default ''"),
                     ("users", "created", "real default 0"), ("users", "name", "text default ''"),
                     ("events", "owner", "text default ''"), ("alerts", "owner", "text default ''"), ("actions", "owner", "text default ''"), ("orders", "bank", "text default ''"), ("orders", "note", "text default ''")]
PG_SCHEMA = [
    "create table if not exists users(id bigserial primary key, email text unique, pw text, totp text default '', role text, fails int default 0, locked double precision default 0, last_code text default '', last_step text default '', recovery text default '[]', created double precision default 0, name text default '')",
    "create table if not exists sessions(id text primary key, user_id bigint, created double precision, last double precision, csrf text)",
    "create table if not exists files(id bigserial primary key, name text, sha text, fmt text, parsed int, failed int, uploader text, ts double precision)",
    "create table if not exists events(id bigserial primary key, file_id bigint, ts text, t double precision default 0, source text, src_ip text, dst_ip text, dport text default '', usr text, etype text, msg text, raw text)",
    "create table if not exists alerts(id bigserial primary key, rule text, title text, severity int, mitre text, dkey text, src_ip text, status text default 'open', count int default 1, first_seen double precision, last_seen double precision, risk int default 0, verdict text default '', summary text default '', assignee text default '', target_user text default '', target_host text default '')",
    "create table if not exists alert_events(alert_id bigint, event_id bigint)",
    "create table if not exists actions(id bigserial primary key, alert_id bigint, type text, target text, state text, proposed_by text, approved_by text, ts double precision, reason text default '')",
    "create table if not exists notes(id bigserial primary key, alert_id bigint, author text, body text, ts double precision)",
    "create table if not exists iocs(id bigserial primary key, value text unique, kind text, note text, added_by text, ts double precision)",
    "create table if not exists audit(id bigserial primary key, ts bigint, actor text, action text, detail text, prev text, hash text, sig text)",
    "create table if not exists meta(k text primary key, v text)",
    "create table if not exists orders(id bigserial primary key, ref text unique, plan text, cycle text, amount int, currency text, status text, created_by text, created double precision, method text default '', txn text default '', paid double precision default 0)",
    "alter table orders add column if not exists bank text default ''",
    "alter table orders add column if not exists note text default ''",
    "alter table users add column if not exists name text default ''",
    "alter table events add column if not exists owner text default ''",
    "alter table alerts add column if not exists owner text default ''",
    "alter table actions add column if not exists owner text default ''",
    "alter table iocs drop constraint if exists iocs_value_key",
    "create index if not exists ix_ev_owner on events(owner)",
    "create index if not exists ix_alerts_owner on alerts(owner)",
    "create index if not exists ix_ae on alert_events(alert_id)",
    "create index if not exists ix_ev_src on events(src_ip)",
    "create index if not exists ix_ev_t on events(t)",
    "create index if not exists ix_alerts_dkey on alerts(dkey)",
    """create or replace function rb_audit_append_only() returns trigger language plpgsql as $$ begin raise exception 'append-only'; end $$""",
    "drop trigger if exists audit_no_update on audit",
    "create trigger audit_no_update before update or delete on audit for each row execute function rb_audit_append_only()",
]


# Rows written before per-user data existed get their owner from the person who uploaded the file.
BACKFILL = [
    "update events set owner=coalesce((select f.uploader from files f where f.id=events.file_id),'') where owner=''",
    "update alerts set owner=coalesce((select e.owner from alert_events ae join events e on e.id=ae.event_id where ae.alert_id=alerts.id limit 1),'') where owner=''",
    "update actions set owner=coalesce((select a.owner from alerts a where a.id=actions.alert_id),'') where owner=''",
]


def init(sqlite_path):
    """sqlite_path may be a callable so tests can point the app at another folder."""
    global _path
    _path = sqlite_path
    with LOCK:
        if PG:
            c = _pg_conn()
            with c.transaction():
                with c.cursor() as cur:
                    cur.execute("select pg_advisory_xact_lock(424201)")          # two cold starts must not race on DDL
                    for stmt in PG_SCHEMA + BACKFILL: cur.execute(stmt)
            return
        c = _sqlite()
        try:
            for t, col, typ in SQLITE_MIGRATIONS:                              # add missing columns to older databases first
                if c.execute("select 1 from sqlite_master where type='table' and name=?", (t,)).fetchone():
                    cols = {r[1] for r in c.execute(f"pragma table_info({t})")}
                    if col not in cols: c.execute(f"alter table {t} add column {col} {typ}")
            old = c.execute("select sql from sqlite_master where type='table' and name='iocs'").fetchone()
            if old and "unique" in old[0].lower():                              # watchlists are per user now: drop the global unique value
                c.executescript("alter table iocs rename to iocs_old; create table iocs(id integer primary key, value text, kind text, note text, added_by text, ts real);"
                                "insert into iocs select id, value, kind, note, added_by, ts from iocs_old; drop table iocs_old;")
            c.executescript(SQLITE_SCHEMA)
            for stmt in BACKFILL: c.execute(stmt)
            c.commit()
        finally: c.close()


def kind(): return "postgres" if PG else "sqlite"
