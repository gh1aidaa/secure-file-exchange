"""
simulate.py -- generates a labelled audit log by driving the REAL protocol
(protocol.py / crypto_core.py) with a simulated population of users and attackers.

Every event in the log comes from the actual protocol checks: signatures are really
verified, ciphertexts really decrypted, MIDs really checked. The simulator only decides
WHO does WHAT and WHEN; it never writes events into the log itself.

Ground truth is kept OUTSIDE the log (event index -> attack type), so the detectors
see exactly what a real deployment would see.
"""
import heapq
import random
import sys
import os

import protocol as P
from protocol import (User, PublicKeyDirectory, AuditLog, CloudPlatform,
                      SenderClient, RecipientClient, ProtocolError)
from crypto_core import sign


class SimClock:
    """Replaces protocol.time so that every timestamp in the log follows simulated time."""
    def __init__(self, t0=1_800_000_000.0):
        self.t = t0

    def time(self):
        return self.t


# ---------------------------------------------------------------- configuration
CFG = dict(
    n_users=40,              # legitimate users
    n_external=4,            # external attacker accounts (registered, own no files)
    duration=8 * 3600,       # simulated time span (s)
    action_mean=900,         # mean seconds between sessions of one user (15 min)
    p_offline=0.03,          # share processed after > DELTA (benign expired request)
    p_retry_after_revoke=0.3,  # benign: revoked user tries once more
    campaigns_per_type=8,    # attack campaigns of each type over the whole span
    p_session=0.25,          # chance that an action starts a working session (burst)
    session_len=(2, 6),      # extra actions in a session
    session_gap=(10, 60),    # seconds between actions inside a session
)

ATTACK_TYPES = ["forgery", "replay", "tamper", "fast_probe",
                "slow_probe", "hoarding", "revoked_persistence"]

_KEY_CACHE = {}


def _user(name):
    """RSA-3072 key generation is slow; keys are reused across seeds (identities only)."""
    if name not in _KEY_CACHE:
        _KEY_CACHE[name] = User(name)
    return _KEY_CACHE[name]


def run(seed: int, cfg: dict = CFG):
    rng = random.Random(seed)
    clock = SimClock()
    P.time = clock                                    # all protocol timestamps -> simulated time
    t0 = clock.t

    directory, log = PublicKeyDirectory(), AuditLog()
    cloud = CloudPlatform(directory, log)
    normal = [f"u{i:02d}" for i in range(cfg["n_users"])]
    external = [f"x{i}" for i in range(cfg["n_external"])]
    users = {n: _user(n) for n in normal + external}
    for u in users.values():
        directory.publish(u)
    snd = {n: SenderClient(u, directory, cloud, log) for n, u in users.items()}
    rcv = {n: RecipientClient(u, directory, cloud, log) for n, u in users.items()}

    owned = {n: [] for n in users}                   # user -> [FileID]
    recent_reqs = []                                 # (time, req, sigma) of legit deliveries
    truth = {}                                       # event index -> attack type
    queue, seq = [], 0

    def at(t, fn, *args):
        nonlocal seq
        if t < t0 + cfg["duration"]:
            heapq.heappush(queue, (t, seq, fn, args))
            seq += 1

    def attack(kind, fn, *args):
        """Run fn and label every event it produces as attack `kind`."""
        start = len(log.events)
        try:
            fn(*args)
        except ProtocolError:
            pass
        for i in range(start, len(log.events)):
            truth[i] = kind

    def safe(fn, *args):
        try:
            return fn(*args)
        except ProtocolError:
            return None

    def accessible(u):
        return [f for f, r in cloud.records.items() if u in r["WK"] and r["Meta"]["owner"] != u]

    # ------------------------------------------------------------ normal behaviour
    def deliver(r, req, sigma):
        recent_reqs.append((clock.t, req, sigma))
        safe(rcv[r].process, req, sigma, clock.t)

    def normal_action(u, remaining=0):
        x = rng.random()
        mine = owned[u]
        if x < 0.25 or not mine:                                   # upload
            size = rng.choice([1, 4, 16, 64]) * 1024
            fid = snd[u].upload(os.urandom(size), f"doc_{rng.randrange(10**6)}.bin")
            owned[u].append(fid)
        elif x < 0.60:                                             # share
            fid = rng.choice(mine)
            r = rng.choice([v for v in normal if v != u])
            req, sigma = snd[u].share(fid, r)
            cloud.retrieve(r)
            if rng.random() < cfg["p_offline"]:
                delay = rng.uniform(P.DELTA + 30, 900)            # recipient was offline
            else:
                delay = rng.expovariate(1 / 60)
            at(clock.t + delay, deliver, r, req, sigma)
        elif x < 0.95:                                             # re-open a shared file
            acc = accessible(u)
            if acc:
                safe(rcv[u].open_current, rng.choice(acc))
        else:                                                      # revoke someone
            cand = [(f, v) for f in mine for v in cloud.records[f]["WK"] if v != u]
            if cand:
                f, v = rng.choice(cand)
                safe(snd[u].revoke, f, v)
                if rng.random() < cfg["p_retry_after_revoke"]:     # benign single retry
                    at(clock.t + rng.uniform(60, 1200), lambda v=v, f=f: safe(rcv[v].open_current, f))
        if remaining > 0:                                          # inside a working session
            at(clock.t + rng.uniform(*cfg["session_gap"]), normal_action, u, remaining - 1)
        elif rng.random() < cfg["p_session"]:                      # start a burst of activity
            at(clock.t + rng.uniform(*cfg["session_gap"]), normal_action, u, rng.randint(*cfg["session_len"]))
        else:
            at(clock.t + rng.expovariate(1 / cfg["action_mean"]), normal_action, u)

    for u in normal:
        at(t0 + rng.uniform(0, cfg["action_mean"]), normal_action, u)

    # ------------------------------------------------------------ attack campaigns
    def a_forgery():
        """External attacker forges a sharing request in the name of a real owner."""
        eve = rng.choice(external)
        files = [f for f in cloud.records]
        if not files:
            return
        fid = rng.choice(files)
        owner = cloud.records[fid]["Meta"]["owner"]
        victim = rng.choice([v for v in normal if v != owner])
        for k in range(rng.randint(1, 3)):
            req = {"FileID": fid, "S": owner, "R": victim, "WK_R": os.urandom(384).hex(),
                   "MID": f"forged-{rng.random()}", "TS": clock.t + k}
            sigma = sign(users[eve].sk_sig, req)                  # signed with the WRONG key
            attack("forgery", rcv[victim].process, req, sigma, clock.t + k)

    def a_replay():
        """Attacker re-sends a captured, still-fresh legitimate request."""
        fresh = [x for x in recent_reqs if clock.t - x[1]["TS"] < P.DELTA - 30]
        if not fresh:
            return
        _, req, sigma = rng.choice(fresh)
        for _ in range(rng.randint(1, 2)):
            attack("replay", rcv[req["R"]].process, req, sigma, clock.t)

    def a_tamper():
        """Attacker with storage access flips a ciphertext byte; the next reader detects it."""
        cand = [(f, r) for f, r in cloud.records.items()
                if any(u != r["Meta"]["owner"] for u in r["WK"])]
        if not cand:
            return
        fid, rec = rng.choice(cand)
        original = rec["C"]
        rec["C"] = bytes([original[0] ^ 0xFF]) + original[1:]
        reader = rng.choice([u for u in rec["WK"] if u != rec["Meta"]["owner"]])
        attack("tamper", rcv[reader].open_current, fid)
        rec["C"] = original                                        # integrity restored from backup

    def probe(kind, gap):
        acct = rng.choice(external + rng.sample(normal, 2))
        n = rng.randint(5, 12) if kind == "fast_probe" else rng.randint(6, 14)
        t = clock.t
        for _ in range(n):
            t += rng.uniform(*gap)
            at(t, lambda a=acct: attack(kind, cloud.download,
                                        rng.choice(list(cloud.records)), a, clock.t))

    def a_fast_probe():
        probe("fast_probe", (3, 15))          # several denials per minute -> rule fires

    def a_slow_probe():
        probe("slow_probe", (70, 200))        # spaced out to stay under the N/T rule

    def a_hoarding():
        """Compromised legitimate account bulk-reads every file it can open (all succeed)."""
        u = max(normal, key=lambda v: len(accessible(v)))
        acc = accessible(u)
        if not acc:
            return
        t = clock.t
        for _ in range(rng.randint(20, 50)):
            t += rng.uniform(4, 15)
            at(t, lambda: attack("hoarding", rcv[u].open_current,
                                 rng.choice(accessible(u) or acc)))

    def a_revoked_persistence():
        """An owner revokes a user, who then keeps trying to get back in."""
        cand = [(o, f, v) for o in normal for f in owned[o]
                for v in cloud.records[f]["WK"] if v != o]
        if not cand:
            return
        o, f, v = rng.choice(cand)
        safe(snd[o].revoke, f, v)
        if v in cloud.records[f]["WK"]:                            # revoke did not happen
            return
        t = clock.t
        for _ in range(rng.randint(4, 8)):
            t += rng.uniform(65, 140)
            at(t, lambda: attack("revoked_persistence", rcv[v].open_current, f))

    attacks = {"forgery": a_forgery, "replay": a_replay, "tamper": a_tamper,
               "fast_probe": a_fast_probe, "slow_probe": a_slow_probe,
               "hoarding": a_hoarding, "revoked_persistence": a_revoked_persistence}
    warmup = 1800                                                  # let files and shares accumulate
    for kind, fn in attacks.items():
        for _ in range(cfg["campaigns_per_type"]):
            at(t0 + rng.uniform(warmup, cfg["duration"] - 1200), fn)

    # ------------------------------------------------------------ event loop
    while queue:
        t, _, fn, args = heapq.heappop(queue)
        clock.t = t
        fn(*args)

    for i, e in enumerate(log.events):
        e["t_rel"] = e["time"] - t0
        e["attack"] = truth.get(i, "")
    alerts = [dict(a, t_rel=a["time"] - t0) for a in log.alerts]
    return log.events, alerts, cfg
