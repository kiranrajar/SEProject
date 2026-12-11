"""RiskByte core: signed audit chain, log parsers and detection rules. Storage lives in db.py."""
import os, re, io, csv, gzip, json, time, base64, hashlib, zipfile, ipaddress
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from . import db
from .db import q, x, LOCK

# Vercel (and other serverless hosts) only allow writing to /tmp. Persistent data goes to the database (Postgres there).
DATA = Path(os.environ.get("RB_DATA") or ("/tmp/riskbyte" if os.environ.get("VERCEL") else "data")); (DATA / "files").mkdir(parents=True, exist_ok=True)
LIM = 50 * 1024 * 1024

def init(): db.init(lambda: DATA / "rb.db")

# ---- RSA key (kept in the database so every copy of the app signs with the same key) + signed, hash-chained audit log ----
PSS = lambda: padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
_KEY = None
def key():
    global _KEY
    with LOCK:
        if _KEY is not None: return _KEY
        row = q("select v from meta where k='signing_key'", one=True)
        if not row:
            legacy = DATA / "keys" / "instance_private.pem"                # installs from before keys moved into the database
            pem = legacy.read_text() if legacy.exists() else rsa.generate_private_key(65537, int(os.environ.get("RB_RSA_BITS", "4096"))).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
            with db.tx() as t:
                t.lock(424202)                                                # two cold starts must agree on one key
                if not t.q("select 1 from meta where k='signing_key'", one=True): t.x("insert into meta(k,v) values('signing_key',?)", (pem,))
            row = q("select v from meta where k='signing_key'", one=True)
        _KEY = serialization.load_pem_private_key(row["v"].encode(), None); return _KEY
def public_pem():
    return key().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
def _body(ts, actor, action, detail, prev): return json.dumps([ts, actor, action, detail, prev], separators=(",", ":"))
def audit(actor, action, detail=""):
    k = key()
    with db.tx() as t:
        t.lock(424203)                                                        # one writer at a time keeps the chain linear
        last = t.q("select hash from audit order by id desc limit 1", one=True)
        prev = last["hash"] if last else "0" * 64
        ts = int(time.time()); h = hashlib.sha256(_body(ts, actor, action, detail, prev).encode()).hexdigest()
        sig = base64.b64encode(k.sign(h.encode(), PSS(), hashes.SHA256())).decode()
        t.x("insert into audit(ts,actor,action,detail,prev,hash,sig) values(?,?,?,?,?,?,?)", (ts, actor, action, detail, prev, h, sig))
def verify():
    rows = q("select * from audit order by id")
    if not rows: return {"ok": None, "checked": 0, "note": "No audit entries yet"}
    pub = key().public_key(); prev = "0" * 64
    for r in rows:
        h = hashlib.sha256(_body(r["ts"], r["actor"], r["action"], r["detail"], prev).encode()).hexdigest()
        try:
            if r["prev"] != prev or h != r["hash"]: raise ValueError
            pub.verify(base64.b64decode(r["sig"]), h.encode(), PSS(), hashes.SHA256())
        except Exception:
            return {"ok": False, "checked": r["id"], "broken_at": r["id"]}
        prev = r["hash"]
    return {"ok": True, "checked": len(rows)}

# ---- Helpers ----
def is_public(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False
def valid_ip(ip):
    try: ipaddress.ip_address(ip); return True
    except ValueError: return False
def to_epoch(s, default):
    s = str(s or "").strip()
    if not s: return default
    try:
        v = float(s)
        if v > 1e12: v /= 1000
        return v if v > 1e8 else default
    except ValueError: pass
    for f in (lambda: datetime.fromisoformat(s.replace("Z", "+00:00")), lambda: datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z")):
        try:
            d = f(); d = d if d.tzinfo else d.replace(tzinfo=timezone.utc); return d.timestamp()
        except Exception: pass
    try:                                                     # syslog: no year in the stamp
        now = datetime.now(timezone.utc)
        d = datetime.strptime(f"{now.year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if d.timestamp() > now.timestamp() + 86400: d = d.replace(year=now.year - 1)
        return d.timestamp()
    except Exception: return default

# ---- Parsers ----
WEB = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "[^"]*" "([^"]*)")?')
SYS = re.compile(r'^(?:<\d+>)?(\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT[\d:.+\-Z]+)\s(\S+)\s([^:\[\s]+)(?:\[\d+\])?:\s(.*)$')
IPRE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
USRE = re.compile(r"(?:for (?:invalid user )?|user[= ]|ruser=\S* user=|USER=|name=)([A-Za-z0-9_.\-$@]+)")
def ev(**k):
    d = dict(ts="", source="", src_ip="", dst_ip="", dport="", usr="", etype="", msg="", raw="", meta={}); d.update(k); return d
def from_obj(o, raw):
    g = lambda *ks: next((str(o[k]) for k in ks if k in o and o[k] not in (None, "")), "")
    if "event_type" in o and ("src_ip" in o or "alert" in o or "flow_id" in o):
        al = o.get("alert") if isinstance(o.get("alert"), dict) else {}
        return ev(ts=g("timestamp"), source="suricata", src_ip=g("src_ip"), dst_ip=g("dest_ip"), dport=g("dest_port"), etype=str(o["event_type"]),
                  msg=al.get("signature") or str(o["event_type"]), raw=raw, meta=o)
    if "id.orig_h" in o or "note" in o:
        return ev(ts=g("ts"), source="zeek", src_ip=g("id.orig_h", "src"), dst_ip=g("id.resp_h", "dst"), dport=g("id.resp_p", "p"),
                  etype="notice" if "note" in o else "zeek", msg=str(o.get("msg") or o.get("note") or o.get("service") or "zeek record")[:300], raw=raw, meta=o)
    eid = g("EventID", "event_id", "EventCode")
    if eid.isdigit():                                       # Windows Security / Sysmon exported as JSON
        msg = g("Message", "message", "CommandLine", "msg") or f"Windows event {eid}"
        return ev(ts=g("TimeCreated", "timestamp", "@timestamp", "time"), source=g("Computer", "host") or "windows", src_ip=g("IpAddress", "src_ip", "SourceAddress"),
                  dst_ip=g("dst_ip", "DestAddress"), usr=g("TargetUserName", "SubjectUserName", "user", "username"), etype=f"win:{eid}", msg=msg[:1000], raw=raw, meta=o)
    return ev(ts=g("timestamp", "ts", "time", "@timestamp"), source=g("source", "host") or "json", src_ip=g("src_ip", "source_ip", "ip", "client_ip"),
              dst_ip=g("dst_ip", "dest_ip"), dport=g("dst_port", "dest_port", "port"), usr=g("user", "username"), etype=g("event_type", "type"),
              msg=g("message", "msg") or json.dumps(o)[:300], raw=raw, meta=o)
def parse(name, text):
    out, bad = [], []
    lines = [(i, l) for i, l in enumerate(text.splitlines(), 1) if l.strip()]
    if not lines: return "empty", [], []
    first = lines[0][1].strip(); fmt = "unknown"
    if first.startswith("["):
        try:
            arr = json.loads(text)
            if isinstance(arr, list):
                for i, o in enumerate(arr, 1):
                    (out.append(from_obj(o, json.dumps(o))) if isinstance(o, dict) else bad.append((i, "not an object")))
                return "json", out, bad
        except Exception: pass
    if first.startswith("{"):
        fmt = "json"
        for i, l in lines:
            try:
                o = json.loads(l)
                out.append(from_obj(o, l)) if isinstance(o, dict) else bad.append((i, "not an object"))
            except Exception: bad.append((i, "invalid JSON"))
        if out: fmt = out[0]["source"] if out[0]["source"] in ("suricata", "zeek") else ("windows" if out[0]["etype"].startswith("win:") else "json")
    elif WEB.match(first):
        fmt = "web-access-log"
        for i, l in lines:
            m = WEB.match(l)
            if m: out.append(ev(ts=m[3], source="web", src_ip=m[1], usr="" if m[2] == "-" else m[2], etype="http", msg=f"{m[4]} {m[5]} {m[6]}", raw=l, meta={"status": m[6], "ua": m[8] or "", "path": m[5]}))
            else: bad.append((i, "does not match web log format"))
    elif SYS.match(first):
        fmt = "syslog"
        for i, l in lines:
            m = SYS.match(l)
            if m:
                um = USRE.search(m[4])
                out.append(ev(ts=m[1], source=m[3], etype="syslog", msg=m[4], src_ip=(IPRE.search(m[4]) or [""])[0], usr=um[1] if um else "", raw=l, meta={"host": m[2]}))
            else: bad.append((i, "does not match syslog format"))
    elif "," in first:
        fmt = "csv"
        for i, o in enumerate(csv.DictReader(io.StringIO(text)), 2):
            row = {k.strip(): (v if isinstance(v, str) else "") for k, v in o.items() if k}
            out.append(from_obj(row, json.dumps(row)))
    else: bad = [(i, "unrecognised format") for i, _ in lines[:20]]
    return fmt, out, bad
def expand(name, data):
    n = name.lower()
    if n.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as g: raw = g.read(LIM + 1)
        if len(raw) > LIM: raise ValueError("decompressed size too large")
        return [(name[:-3], raw)]
    if n.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(data)); infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > 20 or sum(i.file_size for i in infos) > LIM: raise ValueError("archive too large")
        out = []
        for i in infos:
            if i.filename.startswith("/") or ".." in Path(i.filename).parts: raise ValueError("unsafe path in archive")
            with z.open(i) as f: raw = f.read(LIM + 1)
            if len(raw) > LIM: raise ValueError("archive member too large")
            out.append((i.filename, raw))
        return out
    return [(name, data)]

# ---- Detection rules (transparent, local) ----
FAILED = re.compile(r"Failed password|authentication failure|Invalid user|Login failed|failed login", re.I)
ACCEPT = re.compile(r"Accepted (?:password|publickey|keyboard-interactive)|session opened for user|Login succeeded", re.I)
WEBRULES = [
    ("log4shell", re.compile(r"\$\{jndi:", re.I), "Log4Shell (JNDI) exploit attempt", 4, "T1190"),
    ("sqli", re.compile(r"union(?:\s|\+|%20)+(?:all(?:\s|\+)+)?select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema|benchmark\(", re.I), "SQL injection attempt", 3, "T1190"),
    ("path_traversal", re.compile(r"\.\./|\.\.%2f|/etc/passwd|/etc/shadow|win\.ini", re.I), "Path traversal attempt", 3, "T1190"),
    ("cmd_injection", re.compile(r"cmd\.exe|;\s*(?:cat|wget|curl|id|whoami)\b|\|\s*(?:ba)?sh\b|/bin/(?:ba)?sh|\$\((?:curl|wget)", re.I), "Command injection attempt", 3, "T1059"),
    ("xss", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.I), "Cross-site scripting attempt", 2, "T1190"),
]
SCANNER = re.compile(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|zgrab|nuclei|feroxbuster|acunetix", re.I)
SUDO = re.compile(r"sudo:.*(?:authentication failure|incorrect password attempts|NOT in sudoers)", re.I)
NEWUSER = re.compile(r"useradd\[?\d*\]?:? new user|new user: name=|adduser", re.I)
ENCPS = re.compile(r"powershell(?:\.exe)?\b.*\s-(?:e|enc|encodedcommand|ec)\s+[A-Za-z0-9+/=]{16,}", re.I)
LOGCLEAR = re.compile(r"audit log was cleared|wevtutil(?:\.exe)?\s+cl\b|Clear-EventLog", re.I)
CATS = {"Web Application Attack": "T1190", "A Network Trojan was detected": "T1071", "Attempted Administrator Privilege Gain": "T1068",
        "Potentially Bad Traffic": "T1071", "Attempted Information Leak": "T1046", "Detection of a Network Scan": "T1046", "Misc Attack": "T1190"}

def detect(evs, iocs=()):
    """Return alert candidates for a batch of parsed events. Every rule is listed here and in the README."""
    out, fails, ok_after, fourofour, ports = {}, {}, [], {}, {}
    iocset = {i.lower() for i in iocs}
    def add(rule, title, sev, mitre, ip, i, user="", host=""):
        k = f"{rule}|{ip}|{title}"
        a = out.setdefault(k, dict(rule=rule, title=title, severity=sev, mitre=mitre, src_ip=ip, key=k, idx=[], user=user, host=host))
        a["severity"] = max(a["severity"], sev); a["idx"].append(i)
        if user and not a["user"]: a["user"] = user
        if host and not a["host"]: a["host"] = host
    for i, e in enumerate(evs):
        m, ip, et, meta = e["msg"], e["src_ip"], e["etype"], e.get("meta") or {}
        dm = unquote_plus(m); host = e["dst_ip"] or meta.get("host", "") if isinstance(meta, dict) else ""
        if et == "alert":
            al = meta.get("alert", {}) if isinstance(meta.get("alert"), dict) else {}
            add("ids_alert", m, {1: 3, 2: 2, 3: 1}.get(al.get("severity"), 1), CATS.get(al.get("category", ""), ""), ip, i, host=e["dst_ip"])
        elif et == "notice": add("zeek_notice", m[:80], 2, "T1046" if "scan" in m.lower() else "", ip, i, host=e["dst_ip"])
        failed = bool(FAILED.search(m)) and not SUDO.search(m) or et == "win:4625"
        if failed: fails.setdefault(ip or "unknown", []).append((i, e["usr"]))
        elif ACCEPT.search(m) or et == "win:4624":
            if ip and len(fails.get(ip, [])) >= 3: ok_after.append((i, ip, e["usr"], host))
        if et not in ("alert", "syslog") and not et.startswith("win:"):     # payload rules only on request-style data
            for rule, rx, title, sev, mitre in WEBRULES:
                if rx.search(dm): add(rule, title, sev, mitre, ip, i, host=host); break
        ua = meta.get("ua", "") if isinstance(meta, dict) else ""
        if et == "http" and SCANNER.search(ua or ""): add("scanner", "Vulnerability scanner activity", 2, "T1595.002", ip, i)
        if et == "http" and meta.get("status") == "404" and ip: fourofour.setdefault(ip, []).append(i)
        if ip and e.get("dport"): ports.setdefault(ip, {}).setdefault(e["dport"], i)
        if SUDO.search(m): add("sudo_abuse", "Failed sudo / privilege escalation attempt", 2, "T1548.003", ip, i, user=e["usr"])
        if NEWUSER.search(m) or et == "win:4720": add("account_created", "New local account created", 2, "T1136.001", ip, i, user=e["usr"], host=host)
        if ENCPS.search(m): add("encoded_powershell", "Encoded PowerShell command executed", 3, "T1059.001", ip, i, user=e["usr"], host=e["source"])
        if LOGCLEAR.search(m) or et == "win:1102": add("log_cleared", "Security log cleared", 3, "T1070.001", ip, i, user=e["usr"], host=e["source"])
        if iocset:
            hit = next((v for v in (e["src_ip"].lower(), e["dst_ip"].lower()) if v and v in iocset), None) or next((v for v in iocset if not valid_ip(v) and v in m.lower()), None)
            if hit: add("threat_intel", f"Threat intel match: {hit}", 4, "T1071", ip, i, host=ip if ip and not is_public(ip) else host)
    for ip, items in fails.items():
        users = {u for _, u in items if u}
        if len(users) >= 5:
            for i, u in items: add("password_spray", f"Password spraying from {ip} ({len(users)} accounts)", 3, "T1110.003", "" if ip == "unknown" else ip, i)
        elif len(items) >= 3:
            top = max(users, key=lambda u: sum(1 for _, x in items if x == u)) if users else ""
            for i, u in items: add("brute_force", f"Repeated failed logins from {ip}", 3 if len(items) >= 10 else 2, "T1110", "" if ip == "unknown" else ip, i, user=top)
    for i, ip, u, host in ok_after:
        add("bruteforce_success", f"Successful login after {len(fails[ip])} failures from {ip}", 4, "T1078", ip, i, user=u, host=host)
        for j, _ in fails[ip][:50]: add("bruteforce_success", f"Successful login after {len(fails[ip])} failures from {ip}", 4, "T1078", ip, j)
    for ip, idx in fourofour.items():
        if len(idx) >= 20:
            for i in idx: add("web_recon", f"Content discovery: {len(idx)} not-found responses", 2, "T1595.003", ip, i)
    for ip, pm in ports.items():
        if len(pm) >= 15:
            for i in pm.values(): add("port_scan", f"Port scan: {len(pm)} ports probed", 2, "T1046", ip, i)
    return list(out.values())

def ingest(file_id, evs, owner):
    """Store one person's events, run detections and merge into that person's alerts. Returns (new alert count, ids touched)."""
    touched, new = [], 0
    iocs = [r["value"] for r in q("select value from iocs where added_by=?", (owner,))]
    now = time.time()
    with db.tx() as t:
        ids = t.insert_many("events", ["file_id", "ts", "t", "source", "src_ip", "dst_ip", "dport", "usr", "etype", "msg", "raw", "owner"],
                            [(file_id, e["ts"], to_epoch(e["ts"], now), e["source"], e["src_ip"], e["dst_ip"], str(e.get("dport") or ""), e["usr"], e["etype"],
                              e["msg"][:1000], e["raw"][:4000], owner) for e in evs])
        links = []
        for a in detect(evs, iocs):
            r = t.q("select id from alerts where dkey=? and owner=? and status!='closed'", (a["key"], owner), one=True)
            if r:
                aid = r["id"]; t.x("update alerts set count=count+?, last_seen=?, severity=GREATEST(severity,?) where id=?", (len(a["idx"]), now, a["severity"], aid))
            else:
                aid = t.x("insert into alerts(rule,title,severity,mitre,dkey,src_ip,count,first_seen,last_seen,target_user,target_host,owner) values(?,?,?,?,?,?,?,?,?,?,?,?)",
                          (a["rule"], a["title"], a["severity"], a["mitre"], a["key"], a["src_ip"], len(a["idx"]), now, now, a["user"], a["host"], owner)); new += 1
            links += [(aid, ids[i]) for i in a["idx"][:200]]
            touched.append(aid)
        if links: t.insert_many("alert_events", ["alert_id", "event_id"], links, returning=False)
    return new, touched
