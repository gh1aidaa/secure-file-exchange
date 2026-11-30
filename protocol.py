"""
protocol.py -- Sender flow, Recipient flow, revocation with key rotation,
cloud platform simulation and audit log, following Section III-C of the paper.
"""
import time
import uuid
from collections import defaultdict

from crypto_core import (generate_rsa_keypair, generate_file_key, enc_aes, dec_aes,
                         wrap, unwrap, sign, verify, InvalidTag)

DELTA = 300            # freshness window (seconds)
N_FAIL, T_WIN = 3, 60  # analyzer: N failed access attempts by one user within T seconds


class ProtocolError(Exception):
    def __init__(self, event: str, msg: str):
        super().__init__(msg)
        self.event = event


# ====================================================================
# Users and Public Key Directory
# ====================================================================
class User:
    """PK_u/SK_u is realised as two RSA-3072 pairs (key separation):
    an OAEP pair for key wrapping and a PSS pair for signing."""

    def __init__(self, name: str):
        self.name = name
        self.sk_enc, self.pk_enc = generate_rsa_keypair()
        self.sk_sig, self.pk_sig = generate_rsa_keypair()


class PublicKeyDirectory:
    def __init__(self):
        self._keys = {}

    def publish(self, u: User):
        self._keys[u.name] = {"enc": u.pk_enc, "sig": u.pk_sig}

    def get(self, name: str, kind: str):
        entry = self._keys.get(name)
        return entry[kind] if entry else None


# ====================================================================
# Audit log + log analyzer
# ====================================================================
class AuditLog:
    HIGH = {"invalid_signature", "replay", "tamper_detected"}
    ACCESS_FAILURES = {"access_denied"}

    def __init__(self):
        self.events, self.alerts = [], []

    def log(self, event, user, file_id=None, detail="", now=None, actor=None):
        """`user` is the account that reported/performed the operation; `actor` is the claimed
        sender of the offending request (if any), so a rejected request is never attributed to
        the victim alone."""
        e = {"time": now if now is not None else time.time(), "event": event,
             "user": user, "file_id": file_id, "detail": detail, "actor": actor}
        self.events.append(e)
        self._analyze(e)

    def _analyze(self, e):
        if e["event"] in self.HIGH:
            self.alerts.append({**e, "severity": "HIGH",
                                "rule": f"{e['event']} reported by {e['user']}"})
        if e["event"] in self.ACCESS_FAILURES:
            last = max((a["time"] for a in self.alerts
                        if a["severity"] == "MEDIUM" and a["user"] == e["user"]), default=-1.0)
            recent = [x for x in self.events if x["user"] == e["user"]
                      and x["event"] in self.ACCESS_FAILURES
                      and e["time"] - x["time"] <= T_WIN and x["time"] > last]
            if len(recent) >= N_FAIL:          # re-arms after each alert
                self.alerts.append({**e, "severity": "MEDIUM",
                                    "rule": f"{N_FAIL} failed access attempts by {e['user']} within {T_WIN}s"})


# ====================================================================
# Cloud platform (untrusted storage + access control service)
# ====================================================================
class CloudPlatform:
    def __init__(self, directory: PublicKeyDirectory, log: AuditLog):
        self.directory, self.log = directory, log
        self.records = {}                      # FileID -> {C, IV, Meta, WK{user: wk}}
        self.pending = defaultdict(list)       # recipient -> [(Req, sigma)]
        self.used_mids = {}                    # platform-side replay store: MID -> TS

    def store(self, file_id, record):
        self.records[file_id] = record

    def _reject(self, event, req, msg, now, user=None):
        self.log.log(event, user or "platform", req.get("FileID"), msg, now, actor=req.get("S"))
        raise ProtocolError(event, msg)

    def submit(self, req, sigma, now=None):
        """Step 9: grant access only for a request that is (1) signed by the file owner,
        (2) fresh, (3) not seen before and (4) made for the current key version.
        The MID is stored in the same operation that installs the wrapped key, so a captured
        request cannot be replayed to re-grant access after revocation."""
        now = now if now is not None else time.time()
        rec = self.records.get(req["FileID"])
        pk_s = self.directory.get(req["S"], "sig")
        if rec is None or rec["Meta"]["owner"] != req["S"] or pk_s is None or not verify(pk_s, req, sigma):
            self._reject("invalid_signature", req, "Platform rejected the sharing request", now)
        if abs(now - req["TS"]) > DELTA:
            self._reject("expired_request", req, f"request age {now - req['TS']:.0f}s > {DELTA}s", now, req["S"])
        self.used_mids = {m: t for m, t in self.used_mids.items() if now - t <= DELTA}
        if req["MID"] in self.used_mids:
            self._reject("replay", req, f"MID {req['MID'][:8]} already used at the platform", now, req["S"])
        if req.get("KV") != rec["Meta"]["key_version"]:
            self._reject("stale_request", req, "request refers to an old key version", now, req["S"])
        self.used_mids[req["MID"]] = req["TS"]
        rec["WK"][req["R"]] = bytes.fromhex(req["WK_R"])   # recipient becomes an authorized user
        self.pending[req["R"]].append((req, sigma))

    def deliver(self, recipient, req, sigma):
        """Places a (possibly malicious) request in a recipient's inbox -- used by the attack simulator."""
        self.pending[recipient].append((req, sigma))

    def retrieve(self, recipient):
        items, self.pending[recipient] = self.pending[recipient], []
        return items

    def has_access(self, file_id, user):
        return file_id in self.records and user in self.records[file_id]["WK"]

    def wrapped_key(self, file_id, user):
        """Current wrapped key of `user` (changes when the file key is rotated)."""
        return self.records[file_id]["WK"][user]

    def download(self, file_id, user, now=None):
        if not self.has_access(file_id, user):
            self.log.log("access_denied", user, file_id, "no wrapped key / revoked", now)
            raise ProtocolError("access_denied", f"{user} has no access to {file_id[:8]}")
        rec = self.records[file_id]
        return rec["C"], rec["IV"]


# ====================================================================
# SENDER (owner) client
# ====================================================================
class SenderClient:
    def __init__(self, user: User, directory: PublicKeyDirectory, cloud: CloudPlatform, log: AuditLog):
        self.u, self.directory, self.cloud, self.log = user, directory, cloud, log

    def upload(self, F: bytes, filename: str) -> str:
        file_id = str(uuid.uuid4())
        k_file = generate_file_key()                              # Step 2
        C, iv = enc_aes(k_file, F, file_id.encode())              #   C = Enc_Kfile(F, IV)
        wk_s = wrap(self.u.pk_enc, k_file)                        # Step 3: WK_S = Wrap_PKS(Kfile)
        meta = {"owner": self.u.name, "filename": filename, "size": len(F),
                "uploaded_at": time.time(), "key_version": 1}
        self.cloud.store(file_id, {"C": C, "IV": iv, "Meta": meta,
                                   "WK": {self.u.name: wk_s}})    # Step 4: Record = {C, IV, Meta, WK_S}
        self.log.log("upload", self.u.name, file_id)
        return file_id

    def build_request(self, file_id: str, recipient: str, ts: float = None):
        pk_r = self.directory.get(recipient, "enc")               # Step 5: PK_R from directory
        if pk_r is None:
            raise ProtocolError("unknown_recipient", recipient)
        rec = self.cloud.records[file_id]
        k_file = unwrap(self.u.sk_enc, rec["WK"][self.u.name])    # Step 6: unwrap WK_S ...
        wk_r = wrap(pk_r, k_file)                                 #         ... WK_R = Wrap_PKR(Kfile)
        req = {"FileID": file_id, "S": self.u.name, "R": recipient,   # Step 7
               "WK_R": wk_r.hex(), "MID": str(uuid.uuid4()),
               "TS": ts if ts is not None else time.time(),
               "KV": rec["Meta"]["key_version"]}
        sigma = sign(self.u.sk_sig, req)                          # Step 8: sigma = Sign_SKS(H(Req))
        return req, sigma

    def share(self, file_id: str, recipient: str):
        req, sigma = self.build_request(file_id, recipient)
        self.cloud.submit(req, sigma)                             # Step 9
        self.log.log("share_request", self.u.name, file_id, f"to {recipient}")
        return req, sigma

    def revoke(self, file_id: str, revoked: str):
        rec = self.cloud.records[file_id]
        k_old = unwrap(self.u.sk_enc, rec["WK"][self.u.name])
        try:
            F = dec_aes(k_old, rec["C"], rec["IV"], file_id.encode())
        except InvalidTag:                                        # stored ciphertext was modified
            self.log.log("tamper_detected", self.u.name, file_id, "revoke aborted: GCM tag failed")
            raise ProtocolError("tamper_detected", "stored ciphertext failed authentication; revoke aborted")
        del rec["WK"][revoked]                                    # Delete(WK_R)
        k_new = generate_file_key()                               # K_new <- GenerateKey()
        C_new, iv_new = enc_aes(k_new, F, file_id.encode())       # C_new = Enc_Knew(F, IV_new)
        wk_new = {u: wrap(self.directory.get(u, "enc"), k_new)    # WK_u_new for remaining users
                  for u in rec["WK"]}
        meta = dict(rec["Meta"], key_version=rec["Meta"].get("key_version", 1) + 1)
        self.cloud.store(file_id, {"C": C_new, "IV": iv_new, "Meta": meta, "WK": wk_new})
        self.log.log("revoke", self.u.name, file_id, f"revoked {revoked}; key rotated")


# ====================================================================
# RECIPIENT client
# ====================================================================
class RecipientClient:
    def __init__(self, user: User, directory: PublicKeyDirectory, cloud: CloudPlatform, log: AuditLog):
        self.u, self.directory, self.cloud, self.log = user, directory, cloud, log
        self.used_ids = {}                                        # Used-ID store: MID -> TS
        self._trace, self._stage = None, None

    def _reject(self, event, req, msg, now):
        if self._trace is not None and self._stage:
            self._trace.append({"step": self._stage, "ok": False, "event": event, "detail": msg})
        self.log.log(event, self.u.name, req.get("FileID"), msg, now, actor=req.get("S"))
        raise ProtocolError(event, msg)

    def _begin(self, stage):
        self._stage = stage

    def _passed(self, detail=""):
        if self._trace is not None:
            self._trace.append({"step": self._stage, "ok": True, "detail": detail})

    def process(self, req: dict, sigma: bytes, now: float = None, trace: list = None) -> bytes:
        """Recipient Steps 2-9. If `trace` is a list, each check appends {step, ok, detail}."""
        now = now if now is not None else time.time()
        self._trace, self._stage = trace, None

        self._begin("signature")                                  # Steps 2-3
        pk_s = self.directory.get(req.get("S"), "sig")            #   PK_S from directory
        if pk_s is None or not verify(pk_s, req, sigma):          #   Verify_PKS(H(Req), sigma)
            self._reject("invalid_signature", req, "signature verification failed", now)
        self._passed(f"RSA-PSS valid for sender '{req['S']}'")

        self._begin("recipient")                                  #   request addressed to me?
        if req["R"] != self.u.name:
            self._reject("misdirected_request", req, "request not addressed to this user", now)
        self._passed(f"R = {req['R']}")

        self._begin("freshness")                                  # Step 4: |now - TS| <= Delta
        age = now - req["TS"]
        if abs(age) > DELTA:
            self._reject("expired_request", req, f"request age {age:.0f}s > {DELTA}s", now)
        self._passed(f"age {age:.0f}s <= {DELTA}s")

        self._begin("replay")                                     # Step 5: replay check
        self.used_ids = {m: t for m, t in self.used_ids.items() if now - t <= DELTA}
        if req["MID"] in self.used_ids:
            self._reject("replay", req, f"MID {req['MID'][:8]} already used", now)
        self.used_ids[req["MID"]] = req["TS"]                     #   stored only after Steps 3-4 pass
        self._passed(f"MID {req['MID'][:8]} is new")

        self._begin("access")                                     # Step 6: access check
        if not self.cloud.has_access(req["FileID"], self.u.name):
            self._reject("access_denied", req, "access revoked", now)
        self._passed("recipient still authorized")

        self._begin("unwrap")                                     # Step 7: key release (current WK)
        try:
            # current wrapped key from the platform record: still valid after the file key was
            # rotated for another user's revocation (the key inside the old request is not)
            k_file = unwrap(self.u.sk_enc, self.cloud.wrapped_key(req["FileID"], self.u.name))
        except ValueError:
            self._reject("access_denied", req, "wrapped key cannot be unwrapped", now)
        self._passed("K_file recovered with RSA-OAEP")

        self._begin("decrypt")                                    # Step 8
        C, iv = self.cloud.download(req["FileID"], self.u.name, now)
        try:
            F = dec_aes(k_file, C, iv, req["FileID"].encode())
        except InvalidTag:
            self._reject("tamper_detected", req, "GCM authentication tag failed", now)
        self._passed("AES-256-GCM tag verified")

        self.log.log("access_success", self.u.name, req["FileID"], now=now)   # Step 9
        self._trace = None
        return F

    def open_current(self, file_id: str) -> bytes:
        """Re-open the latest version of a file using the wrapped key stored in the record."""
        C, iv = self.cloud.download(file_id, self.u.name)
        k_file = unwrap(self.u.sk_enc, self.cloud.records[file_id]["WK"][self.u.name])
        try:
            F = dec_aes(k_file, C, iv, file_id.encode())
        except InvalidTag:
            self.log.log("tamper_detected", self.u.name, file_id, "GCM authentication tag failed")
            raise ProtocolError("tamper_detected", "GCM authentication tag failed")
        self.log.log("access_success", self.u.name, file_id)
        return F
