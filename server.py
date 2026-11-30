"""
server.py -- demo web server for the Secure File Exchange prototype ("SIRR").
Uses only the Python standard library on top of protocol.py.

Usage:  python server.py        then open http://localhost:8000

The browser is a control panel: every cryptographic operation (encryption, key wrapping,
signing, the seven verification checks) runs in protocol.py inside this process.
No private key, file key or plaintext is ever sent to the browser except the plaintext
of a file AFTER a successful verification by an authorized recipient.
"""
import base64
import copy
import hashlib
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from crypto_core import sign, wrap, generate_file_key
from protocol import (User, PublicKeyDirectory, AuditLog, CloudPlatform,
                      SenderClient, RecipientClient, ProtocolError, DELTA, N_FAIL, T_WIN)
import anomaly

HERE = Path(__file__).parent
USERS = ["alice", "bob", "carol", "eve"]          # eve plays the attacker
LOCK = threading.Lock()
MAX_FILE = 20 * 1024 * 1024
MAX_BODY = 30 * 1024 * 1024
EXFIL_READS = 30                                   # reads in the compromised-account attack

# Behavioural detector: fitted once at start-up from the unlabelled training windows
# produced by evaluation/run.py (about 0.2 s). Same class as in the paper's evaluation.
try:
    DETECTOR = anomaly.AnomalyDetector.from_csv()
    print(f"Behavioural detector ready: Isolation Forest, threshold {DETECTOR.threshold:.3f}")
except FileNotFoundError:
    DETECTOR = None
    print("anomaly_training.csv not found: behavioural detector disabled (run evaluation/run.py)")

NEUTRAL = {"upload", "share_request", "revoke", "access_success"}
PROTOCOL_ATTACKS = {"invalid_signature", "misdirected_request", "expired_request", "replay", "tamper_detected"}


def fp(data: bytes) -> str:
    """Public fingerprint of a (wrapped) key: SHA-256 prefix. Never the key itself."""
    return hashlib.sha256(data).hexdigest()[:16]


class World:
    """All simulated parties: users, directory, cloud, audit log, clients."""

    def __init__(self):
        self.directory, self.log = PublicKeyDirectory(), AuditLog()
        self.cloud = CloudPlatform(self.directory, self.log)
        self.users = {n: User(n) for n in USERS}
        for u in self.users.values():
            self.directory.publish(u)
        self.senders = {n: SenderClient(u, self.directory, self.cloud, self.log) for n, u in self.users.items()}
        self.recipients = {n: RecipientClient(u, self.directory, self.cloud, self.log) for n, u in self.users.items()}
        self.tags = {}             # id(req) -> {"id", "origin", "sent"}; origin is shown only by the demo UI
        self.processed = {}        # user -> last (req, sigma) accepted (source of the replay attack)
        self.history = {n: [] for n in USERS}   # requests each user has reviewed, newest first
        self.tampered = set()      # file ids whose ciphertext is currently bit-flipped
        self.created = time.time()
        self.monitor = anomaly.LiveMonitor(DETECTOR) if DETECTOR else None

    def scan(self):
        """Behavioural detector over the live audit log; adds ANOMALY alerts to log.alerts."""
        if self.monitor:
            self.monitor.scan(self.log.events, self.log.alerts, time.time())

    def tag(self, req, origin):
        item_id = uuid.uuid4().hex[:10]
        self.tags[id(req)] = {"id": item_id, "origin": origin, "sent": time.time()}
        return item_id

    def find_pending(self, user, item_id):
        for i, (req, _sigma) in enumerate(self.cloud.pending[user]):
            if self.tags.get(id(req), {}).get("id") == item_id:
                return i
        raise ValueError("طلب المشاركة غير موجود أو تمت معالجته")

    def record(self, file_id):
        rec = self.cloud.records.get(file_id)
        if rec is None:
            raise ValueError("الملف غير موجود")
        return rec

    def owner_of(self, file_id):
        return self.record(file_id)["Meta"]["owner"]


world = World()


def check_user(u):
    if u not in USERS:
        raise ValueError("مستخدم غير معروف")


# ======================================================================
# State
# ======================================================================
def file_view(fid, rec, user):
    meta = rec["Meta"]
    return {
        "file_id": fid, "filename": meta["filename"], "size": meta["size"], "owner": meta["owner"],
        "uploaded_at": meta.get("uploaded_at"), "key_version": meta.get("key_version", 1),
        "authorized": sorted(u for u in rec["WK"] if u != meta["owner"]),
        "has_access": user in rec["WK"], "tampered": fid in world.tampered,
        "C_len": len(rec["C"]), "IV": rec["IV"].hex(),
        "wk_fingerprints": {u: fp(wk) for u, wk in rec["WK"].items()},
        "events": [e for e in reversed(world.log.events) if e["file_id"] == fid][:12],
    }


def cloud_view():
    out = []
    for fid, rec in world.cloud.records.items():
        C = rec["C"]
        out.append({"file_id": fid, "filename": rec["Meta"]["filename"], "owner": rec["Meta"]["owner"],
                    "C_len": len(C), "C_head": C[:96].hex(), "tag": C[-16:].hex(), "IV": rec["IV"].hex(),
                    "key_version": rec["Meta"].get("key_version", 1), "tampered": fid in world.tampered,
                    "wrapped_keys": {u: {"head": wk[:20].hex(), "len": len(wk), "fp": fp(wk)}
                                     for u, wk in rec["WK"].items()}})
    return out


def state(user):
    w = world
    w.scan()
    files = [file_view(fid, rec, user) for fid, rec in w.cloud.records.items()
             if user == rec["Meta"]["owner"] or user in rec["WK"]]
    inbox = []
    for req, sigma in w.cloud.pending[user]:
        t = w.tags.get(id(req), {"id": "?", "origin": "platform", "sent": req["TS"]})
        fname = w.cloud.records.get(req["FileID"], {}).get("Meta", {}).get("filename", "?")
        inbox.append({"id": t["id"], "origin": t["origin"], "filename": fname, "S": req["S"], "R": req["R"],
                      "MID": req["MID"], "TS": req["TS"], "sent": t["sent"], "sigma_fp": fp(sigma)})
    counts = {}
    for e in w.log.events:
        counts[e["event"]] = counts.get(e["event"], 0) + 1
    return {
        "user": user, "users": USERS, "delta": DELTA, "n_fail": N_FAIL, "t_win": T_WIN, "now": time.time(),
        "files": files, "inbox": inbox, "history": w.history[user][:20], "cloud": cloud_view(),
        "events": list(reversed(w.log.events))[:200], "alerts": list(reversed(w.log.alerts)),
        "stats": {
            "operations": len(w.log.events), "encrypted_files": len(w.cloud.records),
            "accepted": counts.get("access_success", 0),
            "rejected": sum(v for k, v in counts.items() if k not in NEUTRAL),
            "attacks": sum(v for k, v in counts.items() if k in PROTOCOL_ATTACKS),
            "critical": sum(a["severity"] == "HIGH" for a in w.log.alerts),
            "medium": sum(a["severity"] == "MEDIUM" for a in w.log.alerts),
            "anomalies": sum(a["severity"] == "ANOMALY" for a in w.log.alerts),
            "by_event": counts,
        },
        "anomaly": {"enabled": bool(w.monitor), "window": anomaly.WINDOW,
                    "budget": anomaly.ALERT_BUDGET,
                    "threshold": round(DETECTOR.threshold, 3) if DETECTOR else None,
                    "users": w.monitor.latest if w.monitor else {}},
    }


# ======================================================================
# Actions
# ======================================================================
def upload(user, filename, content_b64):
    check_user(user)
    filename = str(filename).strip()[:120] or "file"
    data = base64.b64decode(content_b64)
    if len(data) > MAX_FILE:
        raise ValueError("حجم الملف أكبر من الحد المسموح (20 ميجابايت)")
    fid = world.senders[user].upload(data, filename)
    rec = world.cloud.records[fid]
    return {"file_id": fid, "C_head": rec["C"][:48].hex(), "IV": rec["IV"].hex(), "tag": rec["C"][-16:].hex(),
            "C_len": len(rec["C"]), "wk_fp": fp(rec["WK"][user])}


def share(user, file_id, recipient):
    check_user(user); check_user(recipient)
    if world.owner_of(file_id) != user:
        raise ValueError("فقط مالك الملف يستطيع مشاركته")
    if recipient == user:
        raise ValueError("لا يمكن مشاركة الملف مع نفسك")
    req, sigma = world.senders[user].share(file_id, recipient)
    world.tag(req, "platform")
    return {"MID": req["MID"], "sigma_fp": fp(sigma)}


def revoke(user, file_id, target):
    check_user(user)
    if world.owner_of(file_id) != user:
        raise ValueError("فقط مالك الملف يستطيع سحب الصلاحيات")
    if target == user or target not in world.cloud.records[file_id]["WK"]:
        raise ValueError(f"{target} لا يملك صلاحية على هذا الملف")
    try:
        world.senders[user].revoke(file_id, target)
    except ProtocolError:
        raise ValueError("النص المشفّر لهذا الملف معدَّل في السحابة، فلا يمكن فك تشفيره لإعادة تشفيره. "
                         "أعد الملف من «محاكاة الهجمات» (تشغيل هجوم التعديل مرة أخرى) ثم اسحب الصلاحية.")
    world.tampered.discard(file_id)          # rotation writes a fresh ciphertext
    return {"ok": True, "key_version": world.cloud.records[file_id]["Meta"]["key_version"]}


def _summary(req, sigma, origin):
    return {"FileID": req["FileID"], "S": req["S"], "R": req["R"], "MID": req["MID"], "TS": req["TS"],
            "WK_R_fp": fp(bytes.fromhex(req["WK_R"])) if req.get("WK_R") else None, "sigma_fp": fp(sigma),
            "origin": origin, "filename": world.cloud.records.get(req["FileID"], {}).get("Meta", {}).get("filename", "?")}


def _verify(user, req, sigma, origin):
    """Runs the real seven checks (protocol.RecipientClient.process) and records the outcome."""
    summary = _summary(req, sigma, origin)
    trace = []
    try:
        F = world.recipients[user].process(req, sigma, trace=trace)
        ok, event = True, "access_success"
    except ProtocolError as e:
        F, ok, event = None, False, e.event
    failed = next((t["step"] for t in trace if not t["ok"]), None)
    world.history[user].insert(0, {"filename": summary["filename"], "S": req["S"], "MID": req["MID"],
                                   "time": time.time(), "ok": ok, "event": event, "failed_step": failed,
                                   "origin": origin, "file_id": req["FileID"]})
    if ok:
        world.processed[user] = (copy.deepcopy(req), sigma)
    out = {"ok": ok, "event": event, "trace": trace, "failed_step": failed, "req": summary}
    if ok:
        out.update(filename=summary["filename"], content_b64=base64.b64encode(F).decode())
    return out


def process(user, item_id):
    check_user(user)
    i = world.find_pending(user, item_id)
    req, sigma = world.cloud.pending[user].pop(i)
    origin = world.tags.pop(id(req), {}).get("origin", "platform")
    return _verify(user, req, sigma, origin)


def open_file(user, file_id):
    check_user(user)
    try:
        F = world.recipients[user].open_current(file_id)
    except ProtocolError as e:
        return {"ok": False, "event": e.event}
    return {"ok": True, "filename": world.record(file_id)["Meta"]["filename"],
            "content_b64": base64.b64encode(F).decode()}


# ---------------- attack simulation ----------------
def attack(kind, file_id, target="bob", auto_verify=True):
    """Executes a real attack against the running system. With auto_verify the victim's client
    immediately runs the seven checks on what the attacker planted, so the detection is shown live."""
    w = world
    check_user(target)
    rec = w.record(file_id)
    owner = rec["Meta"]["owner"]
    ev0, al0 = len(w.log.events), len(w.log.alerts)
    steps, verify, delivered = [], None, None

    def deliver(to, req, sigma, origin):
        nonlocal verify, delivered
        w.cloud.deliver(to, req, sigma)
        if auto_verify:
            w.cloud.pending[to].pop()                       # the victim opens it right away
            verify = _verify(to, req, sigma, origin)
            steps.append({"actor": to, "code": "verified"})
        else:
            w.tag(req, origin)
            delivered = to
            steps.append({"actor": to, "code": "waiting"})

    if kind in ("replay", "expired", "forged_sender", "modified_request", "exfiltration") and target in (owner, "eve"):
        raise ValueError("اختر ضحية غير مالك الملف وغير المهاجم")

    if kind == "replay":
        if target not in w.processed or w.processed[target][0]["FileID"] != file_id:
            # first a legitimate exchange the attacker can capture
            req, sigma = w.senders[owner].share(file_id, target)
            res = _verify(target, *w.cloud.pending[target].pop(), "platform")
            steps.append({"actor": owner, "code": "legit_share", "ok": res["ok"]})
            if not res["ok"]:
                raise ValueError("تعذّر تجهيز طلب سليم لالتقاطه")
        req, sigma = copy.deepcopy(w.processed[target])
        steps.append({"actor": "eve", "code": "captured", "mid": req["MID"]})
        deliver(target, req, sigma, "attacker: replay")

    elif kind == "expired":
        req, sigma = w.senders[owner].build_request(file_id, target, ts=time.time() - 2 * DELTA)
        steps.append({"actor": "eve", "code": "held", "age": 2 * DELTA})
        deliver(target, req, sigma, "attacker: delayed (expired)")

    elif kind == "forged_sender":
        req = {"FileID": file_id, "S": owner, "R": target,
               "WK_R": wrap(w.users[target].pk_enc, generate_file_key()).hex(),
               "MID": str(uuid.uuid4()), "TS": time.time()}
        sigma = sign(w.users["eve"].sk_sig, req)          # eve's key, claims to be the owner
        steps.append({"actor": "eve", "code": "forged", "claims": owner})
        deliver(target, req, sigma, f"attacker: impersonates {owner}")

    elif kind == "modified_request":
        req, sigma = w.senders[owner].build_request(file_id, target)
        req["R"] = "eve"                                   # redirect a valid, signed request
        steps.append({"actor": "eve", "code": "rewrote_r", "from": target})
        deliver("eve", req, sigma, "attacker: modified R")

    elif kind == "tamper":
        rec["C"] = bytes([rec["C"][0] ^ 0xFF]) + rec["C"][1:]
        w.tampered.symmetric_difference_update({file_id})
        now_tampered = file_id in w.tampered
        steps.append({"actor": "eve", "code": "flipped" if now_tampered else "restored"})
        if now_tampered and auto_verify:
            reader = target if target in rec["WK"] else owner
            try:
                w.recipients[reader].open_current(file_id)
                verify = {"ok": True, "event": "access_success", "trace": [], "failed_step": None}
            except ProtocolError as e:
                verify = {"ok": False, "event": e.event, "failed_step": "decrypt" if e.event == "tamper_detected" else "access",
                          "trace": [{"step": "access", "ok": True, "detail": f"{reader} holds a wrapped key"},
                                    {"step": "unwrap", "ok": True, "detail": "K_file recovered with RSA-OAEP"},
                                    {"step": "decrypt", "ok": False, "event": e.event, "detail": str(e)}],
                          "direct_open": True, "reader": reader}
            steps.append({"actor": reader, "code": "opened"})

    elif kind == "unauthorized_download":
        if "eve" in rec["WK"]:
            raise ValueError("eve تملك صلاحية على هذا الملف، اختر ملفًا آخر")
        try:
            w.cloud.download(file_id, "eve")
            verify = {"ok": True, "event": "downloaded"}
        except ProtocolError as e:
            verify = {"ok": False, "event": e.event, "failed_step": "access",
                      "trace": [{"step": "access", "ok": False, "event": e.event, "detail": str(e)}], "cloud_level": True}
        steps.append({"actor": "eve", "code": "download"})

    elif kind == "bruteforce":
        if "eve" in rec["WK"]:
            raise ValueError("eve تملك صلاحية على هذا الملف، اختر ملفًا آخر")
        results = []
        for _ in range(N_FAIL):
            try:
                w.cloud.download(file_id, "eve")
                results.append("downloaded")
            except ProtocolError as e:
                results.append(e.event)
        steps.append({"actor": "eve", "code": "burst", "results": results})
        verify = {"ok": False, "event": "access_denied", "failed_step": "access", "attempts": results, "cloud_level": True}
    elif kind == "exfiltration":
        # A legitimate account is compromised: every request is authorized and passes the
        # seven checks, so the rules see nothing. Only the behavioural detector can notice.
        if not w.monitor:
            raise ValueError("كاشف السلوك غير مفعّل: شغّل evaluation/run.py لإنشاء anomaly_training.csv")
        if target not in rec["WK"]:
            req, sigma = w.senders[owner].share(file_id, target)
            res = _verify(target, *w.cloud.pending[target].pop(), "platform")
            steps.append({"actor": owner, "code": "prep_share", "ok": res["ok"]})
        readable = [f for f, r in w.cloud.records.items() if target in r["WK"] and f not in w.tampered]
        if not readable:
            raise ValueError("لا توجد ملفات سليمة يمكن لهذا الحساب قراءتها")
        ok = 0
        for i in range(EXFIL_READS):
            try:
                w.recipients[target].open_current(readable[i % len(readable)])
                ok += 1
            except ProtocolError:
                pass
        steps.append({"actor": target, "code": "exfil", "n": EXFIL_READS, "ok": ok, "files": len(readable)})
        verify = {"ok": True, "event": "access_success", "authorized_reads": ok, "compromised": target}
    else:
        raise ValueError("نوع هجوم غير معروف")

    w.scan()

    return {"kind": kind, "target": target, "owner": owner, "steps": steps, "verify": verify,
            "delivered_to": delivered, "tampered": file_id in w.tampered,
            "events": w.log.events[ev0:], "alerts": w.log.alerts[al0:]}


def reset():
    global world
    world = World()
    return {"ok": True}


ROUTES = {"/api/upload": upload, "/api/share": share, "/api/revoke": revoke, "/api/process": process,
          "/api/open": open_file, "/api/attack": attack, "/api/reset": reset}


# ======================================================================
# HTTP handler
# ======================================================================
class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path.startswith("/api/state"):
            user = self.path.split("user=")[-1] if "user=" in self.path else "alice"
            if user not in USERS:
                return self._send(400, {"error": "مستخدم غير معروف"})
            with LOCK:
                return self._send(200, state(user))
        self._send(404, {"error": "not found"})

    def do_POST(self):
        fn = ROUTES.get(self.path)
        if fn is None:
            return self._send(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_BODY:
            return self._send(413, {"error": "حجم الطلب كبير جدًا"})
        try:
            args = json.loads(self.rfile.read(length) or b"{}")
            with LOCK:
                result = fn(**args)
            self._send(200, result)
        except (ValueError, KeyError, TypeError) as e:
            self._send(400, {"error": str(e)})
        except ProtocolError as e:
            self._send(400, {"error": str(e), "event": e.event})
        except Exception as e:                         # never leak a traceback to the browser
            print("internal error:", repr(e))
            self._send(500, {"error": "خطأ داخلي في الخادم"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = 8000
    print(f"SIRR secure file exchange running on http://localhost:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
