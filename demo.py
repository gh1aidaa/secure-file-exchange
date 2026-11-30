"""
demo.py -- simulation of normal operation and attack scenarios (incl. the behavioural detector),
plus performance measurements.
Usage:   python demo.py
Outputs: console report, audit_log.json, performance.csv
"""
import copy
import csv
import json
import os
import statistics
import time

from crypto_core import (canonical, generate_rsa_keypair, generate_file_key, enc_aes, dec_aes,
                         wrap, unwrap, sign, verify, InvalidTag)
from protocol import (User, PublicKeyDirectory, AuditLog, CloudPlatform,
                      SenderClient, RecipientClient, ProtocolError)

results = []


def scenario(name, expected):
    def run(fn):
        try:
            got = fn()
        except ProtocolError as e:
            got = e.event
        ok = got == expected
        results.append({"scenario": name, "expected": expected, "result": got, "pass": ok})
        print(f"[{'PASS' if ok else 'FAIL'}] {name:<48} expected={expected:<20} got={got}")
    return run


# ------------------------------------------------------------------ setup
print("Generating RSA-3072 key pairs ...")
directory, log = PublicKeyDirectory(), AuditLog()
cloud = CloudPlatform(directory, log)
users = {n: User(n) for n in ("alice", "bob", "carol", "eve")}
for u in users.values():
    directory.publish(u)
sender = SenderClient(users["alice"], directory, cloud, log)
rcv = {n: RecipientClient(u, directory, cloud, log) for n, u in users.items()}

F = b"Confidential: Q4 budget report"
FID = sender.upload(F, "report.txt")
rec = cloud.records[FID]
print("Plaintext present in cloud record?", F in rec["C"], "\n")
state = {}


# ------------------------------------------------------------------ scenarios
@scenario("1. Successful protocol run (alice -> bob)", "access_success")
def _():
    req, sig = sender.share(FID, "bob")
    state["bob_req"] = (req, sig)
    (r, s), = cloud.retrieve("bob")
    assert rcv["bob"].process(r, s) == F
    return "access_success"


@scenario("2. Unauthorized download from cloud", "access_denied")
def _():
    cloud.download(FID, "eve")


@scenario("3. Valid request forwarded to another user", "misdirected_request")
def _():
    req, sig = copy.deepcopy(state["bob_req"])
    rcv["eve"].process(req, sig)


@scenario("4. Request redirected (R changed to eve)", "invalid_signature")
def _():
    req, sig = sender.build_request(FID, "bob")
    req["R"] = "eve"
    rcv["eve"].process(req, sig)


@scenario("5. Wrapped key substituted in request", "invalid_signature")
def _():
    req, sig = sender.build_request(FID, "bob")
    req["WK_R"] = wrap(users["bob"].pk_enc, generate_file_key()).hex()
    rcv["bob"].process(req, sig)


@scenario("6. Sender impersonation (eve signs as alice)", "invalid_signature")
def _():
    req, _ = sender.build_request(FID, "bob")
    forged_sig = sign(users["eve"].sk_sig, req)
    rcv["bob"].process(req, forged_sig)


@scenario("7. Replay of an already processed request", "replay")
def _():
    req, sig = state["bob_req"]
    rcv["bob"].process(req, sig)


@scenario("8. Expired request (TS = now - 10 min)", "expired_request")
def _():
    req, sig = sender.build_request(FID, "bob", ts=time.time() - 600)
    rcv["bob"].process(req, sig)


@scenario("9. Tampered ciphertext (C[0] XOR 0xFF)", "tamper_detected")
def _():
    req, sig = sender.share(FID, "carol")
    (r, s), = cloud.retrieve("carol")
    original = rec["C"]
    rec["C"] = bytes([original[0] ^ 0xFF]) + original[1:]
    try:
        rcv["carol"].process(r, s)
    finally:
        rec["C"] = original


@scenario("10. Revoked user processes a pending request", "access_denied")
def _():
    req, sig = sender.share(FID, "carol")                 # carol gets a fresh, valid request ...
    (r, s), = cloud.retrieve("carol")
    assert rcv["carol"].process(r, s) == F                # ... and opens the file once
    state["carol_old_key"] = unwrap(users["carol"].sk_enc, bytes.fromhex(r["WK_R"]))
    pending = sender.build_request(FID, "carol")          # a second request still pending
    cloud.deliver("carol", *pending)
    sender.revoke(FID, "carol")                           # Delete(WK_carol) + key rotation
    (r2, s2), = cloud.retrieve("carol")
    rcv["carol"].process(r2, s2)


@scenario("11. Revoked user's old key on rotated file", "tamper_detected")
def _():
    new = cloud.records[FID]
    try:
        dec_aes(state["carol_old_key"], new["C"], new["IV"], FID.encode())
        return "decrypted"
    except InvalidTag:
        return "tamper_detected"


@scenario("12. Remaining user opens rotated file", "access_success")
def _():
    assert rcv["bob"].open_current(FID) == F
    return "access_success"


@scenario("13. Repeated failed access raises an alert", "alert_raised")
def _():
    for _ in range(3):
        try:
            cloud.download(FID, "eve")
        except ProtocolError:
            pass
    return "alert_raised" if any(a["severity"] == "MEDIUM" and a["user"] == "eve" for a in log.alerts) else "no_alert"


@scenario("14. Recipient re-opens file using stored WK", "access_success")
def _():
    fid2 = sender.upload(F, "notes.txt")
    sender.share(fid2, "bob")
    cloud.retrieve("bob")
    assert rcv["bob"].open_current(fid2) == F
    return "access_success"


# ------------------------------------------------------------------ behavioural detector
# Scenarios 15-16 run in a fresh environment so earlier attacks on bob do not affect the score.
import anomaly
try:
    detector = anomaly.AnomalyDetector.from_csv()
except FileNotFoundError:
    detector = None
    print("[SKIP] anomaly_training.csv not found -- run evaluation/run.py to enable scenarios 15-16")

if detector:
    d2, log2 = PublicKeyDirectory(), AuditLog()
    for u in (users["alice"], users["bob"]):
        d2.publish(u)
    cloud2 = CloudPlatform(d2, log2)
    alice2 = SenderClient(users["alice"], d2, cloud2, log2)
    bob2 = RecipientClient(users["bob"], d2, cloud2, log2)
    monitor = anomaly.LiveMonitor(detector)
    fids = []

    @scenario("15. Normal sharing session raises no anomaly", "no_alert")
    def _():
        for name in ("q1.txt", "q2.txt"):
            fid = alice2.upload(F, name)
            fids.append(fid)
            alice2.share(fid, "bob")
        for r, s in cloud2.retrieve("bob"):
            bob2.process(r, s)
        bob2.open_current(fids[0])
        monitor.scan(log2.events, log2.alerts, time.time())
        return "anomaly_alert" if any(a["severity"] == "ANOMALY" for a in log2.alerts) else "no_alert"

    @scenario("16. Compromised account bulk read is flagged", "anomaly_alert")
    def _():
        for i in range(30):                      # every read is authorized and passes all checks
            bob2.open_current(fids[i % len(fids)])
        rule_alerts = len(log2.alerts)
        monitor.scan(log2.events, log2.alerts, time.time())
        hit = [a for a in log2.alerts if a["severity"] == "ANOMALY" and a["user"] == "bob"]
        print(f"      rules raised {rule_alerts} alerts; detector: {hit[0]['rule'] if hit else 'none'}")
        return "anomaly_alert" if hit else "no_alert"

    log.alerts.extend(log2.alerts)


# ------------------------------------------------------------------ regression tests for platform-side checks
@scenario("17. Revoked user replays old share request to platform", "replay")
def _():
    fid = sender.upload(F, "memo.txt")
    req, sig = sender.share(fid, "carol")                 # carol holds the signed request
    cloud.retrieve("carol")
    sender.revoke(fid, "carol")                           # access removed, key rotated
    cloud.submit(req, sig)                                # must NOT re-grant access
    return "regranted"


@scenario("18. Pending request survives another user's revocation", "access_success")
def _():
    fid = sender.upload(F, "plan.txt")
    sender.share(fid, "carol")
    cloud.retrieve("carol")
    rb, sb = sender.share(fid, "bob")                     # bob has not opened it yet
    cloud.retrieve("bob")
    sender.revoke(fid, "carol")                           # rotation changes K_file
    assert rcv["bob"].process(rb, sb) == F                # still works, no false tamper alert
    return "access_success"


passed = sum(r["pass"] for r in results)
print(f"\n{passed}/{len(results)} scenarios behaved as expected\n")
print("Alerts raised by the log analyzer:")
for a in log.alerts:
    print(f"  [{a['severity']:<6}] {a['rule']}")

with open("audit_log.json", "w") as f:
    json.dump({"scenarios": results, "events": log.events, "alerts": log.alerts}, f, indent=2)


# ------------------------------------------------------------------ performance
def timeit(fn, runs):
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter(); fn(); samples.append((time.perf_counter() - t0) * 1000)
    return statistics.mean(samples)


print("\nPerformance (mean of repeated runs):")
k = generate_file_key()
alice, bob = users["alice"], users["bob"]
one_kb = os.urandom(1024)
one_mb = os.urandom(1 << 20)
C1, iv1 = enc_aes(k, one_kb, b"fid")
wk = wrap(bob.pk_enc, k)
req_demo = {"FileID": str(os.urandom(16).hex()), "S": "alice", "R": "bob", "WK_R": wk.hex(),
            "MID": os.urandom(16).hex(), "TS": time.time(), "KV": 1}
sig_demo = sign(alice.sk_sig, req_demo)


def full_run():
    d, l = PublicKeyDirectory(), AuditLog()
    for u in (alice, bob):
        d.publish(u)
    c = CloudPlatform(d, l)
    s = SenderClient(alice, d, c, l)
    fid = s.upload(one_kb, "x.bin")
    s.share(fid, "bob")
    (r, sg), = c.retrieve("bob")
    RecipientClient(bob, d, c, l).process(r, sg)


rows = [
    ("RSA-3072 key pair generation", timeit(generate_rsa_keypair, 10), "N/A"),
    ("AES-256-GCM encryption (1 KB)", timeit(lambda: enc_aes(k, one_kb, b"fid"), 500), len(C1) + len(iv1)),
    ("AES-256-GCM decryption (1 KB)", timeit(lambda: dec_aes(k, C1, iv1, b"fid"), 500), "N/A"),
    ("AES-256-GCM encryption (1 MB)", timeit(lambda: enc_aes(k, one_mb, b"fid"), 50), (1 << 20) + 28),
    ("RSA-OAEP key wrapping", timeit(lambda: wrap(bob.pk_enc, k), 200), len(wk)),
    ("RSA-OAEP key unwrapping", timeit(lambda: unwrap(bob.sk_enc, wk), 200), "N/A"),
    ("RSA-PSS signing of H(Req)", timeit(lambda: sign(alice.sk_sig, req_demo), 200), len(sig_demo)),
    ("RSA-PSS verification", timeit(lambda: verify(alice.pk_sig, req_demo, sig_demo), 200), "N/A"),
    ("Sharing request {Req, sigma}", None, len(canonical(req_demo)) + len(sig_demo)),
    ("Full protocol run (1 KB file)", timeit(full_run, 50), "N/A"),
]
with open("performance.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["operation", "time_ms", "message_size_bytes"])
    for op, t, size in rows:
        t_txt = "N/A" if t is None else f"{t:.3f}"
        w.writerow([op, t_txt, size])
        print(f"  {op:<34} {t_txt:>9} ms   size: {size}")
