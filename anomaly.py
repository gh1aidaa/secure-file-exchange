"""
anomaly.py -- behavioural anomaly detection on the audit log (Isolation Forest).

The same code is used in two places:
  * server.py      : live monitoring of the running system (alerts in the Security Center)
  * evaluation/    : the experiment reported in the paper

Unit of analysis: one user in one 5-minute window (aligned to the clock).
The detector is unsupervised: it learns what normal activity looks like and flags
windows that are unlike it. It complements the rule-based analyzer in protocol.py:
the rules catch cryptographic violations, this detector catches misuse in which
every request is individually valid (bulk reads) or failures are spread out in time.
"""
import csv
import os
from collections import Counter, defaultdict

import numpy as np
from sklearn.ensemble import IsolationForest

WINDOW = 300                 # seconds per window
HISTORY = 6                  # windows of history for the 30-minute features
ALERT_BUDGET = 0.05          # flag the top 5% most anomalous training windows
N_TREES = 200

FAIL = ["access_denied", "invalid_signature", "replay", "expired_request",
        "tamper_detected", "misdirected_request"]
CRYPTO_FAIL = ["invalid_signature", "replay", "expired_request", "tamper_detected", "misdirected_request"]
ADMIN = ["upload", "share_request", "revoke"]
# A compact set of behavioural dimensions. Few, dense features let the random splits of the
# Isolation Forest fall on informative dimensions, so a window that is extreme on one of them
# is isolated quickly.
FEATURES = ["reads", "distinct_files", "reads_per_file", "admin_ops",
            "denied", "crypto_fail", "fail_ratio", "fail_30min"]

HERE = os.path.dirname(os.path.abspath(__file__))
TRAINING_CSV = os.path.join(HERE, "anomaly_training.csv")


# ====================================================================
# Features
# ====================================================================
def window_features(events, window=WINDOW, history=HISTORY):
    """events: dicts with time, event, user, file_id (+ optional 'attack' ground truth).
    Returns one dict per (user, window) that has at least one event."""
    cnt, files, truth = defaultdict(Counter), defaultdict(set), defaultdict(str)
    for e in events:
        k = (e["user"], int(e["time"] // window))
        cnt[k][e["event"]] += 1
        if e.get("file_id"):
            files[k].add(e["file_id"])
        if e.get("attack") and not truth[k]:
            truth[k] = e["attack"]
    fails = {k: sum(c[f] for f in FAIL) for k, c in cnt.items()}
    rows = []
    for (u, w), c in cnt.items():
        n = sum(c.values())
        reads, nf = c["access_success"], len(files[(u, w)])
        row = {"user": u, "win": w, "n_events": n,
               "reads": reads, "distinct_files": nf, "reads_per_file": reads / max(nf, 1),
               "admin_ops": sum(c[x] for x in ADMIN), "denied": c["access_denied"],
               "crypto_fail": sum(c[x] for x in CRYPTO_FAIL), "fail_ratio": fails[(u, w)] / n,
               "fail_30min": sum(fails.get((u, w - i), 0) for i in range(history))}
        row["attack"] = truth[(u, w)]
        rows.append(row)
    rows.sort(key=lambda r: (r["win"], r["user"]))
    return rows


def matrix(rows):
    return np.log1p(np.array([[r[f] for f in FEATURES] for r in rows], dtype=float))


# ====================================================================
# Detector
# ====================================================================
REASON_AR = {
    "reads": "عدد مرات فتح الملفات: {v} خلال 5 دقائق",
    "distinct_files": "عدد الملفات المختلفة: {v} خلال 5 دقائق",
    "reads_per_file": "متوسط مرات فتح الملف الواحد: {v}",
    "admin_ops": "عمليات الرفع والمشاركة والسحب: {v} خلال 5 دقائق",
    "denied": "محاولات الوصول المرفوضة: {v} خلال 5 دقائق",
    "crypto_fail": "طلبات رفضتها الفحوصات التشفيرية: {v}",
    "fail_ratio": "نسبة العمليات الفاشلة: {p}%",
    "fail_30min": "العمليات الفاشلة خلال آخر 30 دقيقة: {v}",
}


class AnomalyDetector:
    def __init__(self, seed=0):
        self.model = IsolationForest(n_estimators=N_TREES, random_state=seed)
        self.threshold = None
        self.ref = None

    def fit(self, rows):
        X = matrix(rows)
        self.model.fit(X)
        self.threshold = float(np.quantile(-self.model.score_samples(X), 1 - ALERT_BUDGET))
        raw = np.array([[r[f] for f in FEATURES] for r in rows], dtype=float)
        self.ref = dict(zip(FEATURES, np.quantile(raw, 0.95, axis=0)))   # "normal" upper range
        return self

    def score(self, rows):
        """Higher = more anomalous. Comparable to self.threshold."""
        return -self.model.score_samples(matrix(rows)) if rows else np.array([])

    def explain(self, row, k=2):
        """Readable reasons: the features that are furthest above what 95% of training windows show."""
        out = []
        for f in FEATURES:
            v, ref = row[f], self.ref[f]
            if f == "fail_ratio":
                if v > max(ref, 0.5):
                    out.append((v - ref, REASON_AR[f].format(p=round(v * 100))))
            elif v > max(ref, 1):
                out.append(((v - ref) / max(ref, 1), REASON_AR[f].format(v=round(v) if v >= 10 or v == int(v) else round(v, 1))))
        out.sort(key=lambda x: -x[0])
        return [t for _, t in out[:k]] or ["مزيج غير معتاد من المؤشرات مقارنة بالنشاط الطبيعي"]

    @classmethod
    def from_csv(cls, path=TRAINING_CSV):
        with open(path, newline="") as f:
            rows = [{k: float(v) for k, v in r.items() if k in FEATURES} for r in csv.DictReader(f)]
        return cls().fit(rows)


def save_training(rows, path=TRAINING_CSV):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FEATURES, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


# ====================================================================
# Live monitoring (used by server.py)
# ====================================================================
class LiveMonitor:
    """Scores the current 5-minute window of every active user and appends an
    'ANOMALY' alert to the audit log's alert list, at most once per user per window."""

    def __init__(self, detector: AnomalyDetector):
        self.det = detector
        self.alerted = set()                       # (user, win)
        self.latest = {}                           # user -> last score info (for the UI)

    def scan(self, events, alerts, now):
        cur = int(now // WINDOW)
        recent = [e for e in events if e["time"] >= (cur - HISTORY + 1) * WINDOW]
        rows = [r for r in window_features(recent) if r["win"] == cur]
        self.latest = {}
        for r, s in zip(rows, self.det.score(rows)):
            flagged = bool(s >= self.det.threshold)
            reasons = self.det.explain(r) if flagged else []
            self.latest[r["user"]] = {"score": round(float(s), 3), "flagged": flagged, "reasons": reasons,
                                      "n_events": r["n_events"]}
            if flagged and (r["user"], cur) not in self.alerted:
                self.alerted.add((r["user"], cur))
                alerts.append({"time": now, "event": "behavioural_anomaly", "user": r["user"], "file_id": None,
                               "detail": " · ".join(reasons), "severity": "ANOMALY", "reasons": reasons,
                               "score": round(float(s), 3),
                               "rule": f"Isolation Forest: anomalous behaviour of {r['user']} "
                                       f"(score {s:.2f} >= {self.det.threshold:.2f})"})
        return self.latest
