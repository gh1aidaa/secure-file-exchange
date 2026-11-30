"""
run.py -- evaluation of the behavioural detector (Section V of the paper).

For each seed: simulate 8 h of activity on the real protocol, split it in time
(first 4 h = training, last 4 h = test), train the Isolation Forest WITHOUT labels,
and compare three detectors on the test half:
  Rules   = alerts of the analyzer in protocol.AuditLog
  IForest = anomaly.AnomalyDetector (the same class the web interface uses)
  Hybrid  = Rules OR IForest

It also writes ../anomaly_training.csv: the unlabelled training windows of all seeds,
from which server.py fits the detector used in the interface.

Usage: python run.py [n_seeds]        (default 5, about 1-2 minutes)
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import numpy as np
import pandas as pd
from sklearn.metrics import (precision_score, recall_score, f1_score, roc_auc_score,
                             average_precision_score, confusion_matrix)

import anomaly
import simulate

OUT = os.path.join(HERE, "results")
os.makedirs(OUT, exist_ok=True)
n_seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 5

metrics, aucs, per_type, training_rows = [], [], [], []
for seed in range(1, n_seeds + 1):
    t_run = time.time()
    events, alerts, cfg = simulate.run(seed)
    rows = anomaly.window_features(events)
    flagged = {(a["user"], int(a["time"] // anomaly.WINDOW)) for a in alerts}
    w0 = min(r["win"] for r in rows)
    split = w0 + (cfg["duration"] / 2) // anomaly.WINDOW
    train = [r for r in rows if r["win"] < split]
    test = [r for r in rows if r["win"] >= split]
    training_rows += train

    det = anomaly.AnomalyDetector(seed=seed)
    t = time.perf_counter(); det.fit(train); fit_ms = (time.perf_counter() - t) * 1000
    t = time.perf_counter(); score = det.score(test); infer_us = (time.perf_counter() - t) * 1e6 / len(test)

    te = pd.DataFrame(test)
    te["label"] = (te["attack"] != "").astype(int)
    te["score"] = score
    te["rule_flag"] = [int((u, w) in flagged) for u, w in zip(te["user"], te["win"])]
    te["if_flag"] = (te["score"] >= det.threshold).astype(int)
    te["hybrid_flag"] = te["rule_flag"] | te["if_flag"]

    y = te["label"]
    for name, col in [("Rules", "rule_flag"), ("IForest", "if_flag"), ("Hybrid", "hybrid_flag")]:
        p = te[col]
        tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
        metrics.append(dict(seed=seed, detector=name, precision=precision_score(y, p, zero_division=0),
                            recall=recall_score(y, p), f1=f1_score(y, p), fpr=fp / (fp + tn),
                            tp=tp, fp=fp, fn=fn, tn=tn))
    aucs.append(dict(seed=seed, roc_auc=roc_auc_score(y, te["score"]),
                     pr_auc=average_precision_score(y, te["score"]), base_rate=y.mean(),
                     n_train=len(train), n_test=len(test), n_pos_test=int(y.sum()),
                     fit_ms=fit_ms, infer_us_per_window=infer_us, n_events=len(events),
                     n_attack_events=sum(1 for e in events if e["attack"]), n_alerts=len(alerts)))
    for a, g in te[te["label"] == 1].groupby("attack"):
        per_type.append(dict(seed=seed, attack_type=a, n=len(g), Rules=g["rule_flag"].mean(),
                             IForest=g["if_flag"].mean(), Hybrid=g["hybrid_flag"].mean()))
    if seed == 1:
        pd.DataFrame(events).to_csv(f"{OUT}/events_seed1.csv", index=False)
        te.to_csv(f"{OUT}/test_windows_seed1.csv", index=False)
    print(f"seed {seed}: {len(events)} events, {len(rows)} windows, "
          f"ROC-AUC={aucs[-1]['roc_auc']:.3f} ({time.time() - t_run:.1f}s)")

anomaly.save_training(training_rows)

m, a, p = pd.DataFrame(metrics), pd.DataFrame(aucs), pd.DataFrame(per_type)
m.to_csv(f"{OUT}/metrics.csv", index=False)
a.to_csv(f"{OUT}/auc.csv", index=False)
p.to_csv(f"{OUT}/per_attack.csv", index=False)
ms = m.groupby("detector", sort=False)[["precision", "recall", "f1", "fpr"]].agg(["mean", "std"])
ms.to_csv(f"{OUT}/metrics_summary.csv")
ps = p.groupby("attack_type")[["n", "Rules", "IForest", "Hybrid"]].agg(["mean", "std"])
ps.to_csv(f"{OUT}/per_attack_summary.csv")

pd.set_option("display.width", 200)
print("\n== Detection metrics (test half, mean ± std over seeds) ==\n", ms.round(3))
print("\n== Recall per attack type ==\n", ps.round(2))
print("\n== Threshold-free & cost ==\n", a.drop(columns="seed").agg(["mean", "std"]).T.round(3))
print(f"\nanomaly_training.csv: {len(training_rows)} unlabelled windows for the live detector")
