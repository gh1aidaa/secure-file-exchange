"""plot.py -- Fig.: detection rate per attack type (mean over seeds, error bar = std)."""
import os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
p = pd.read_csv(os.path.join(HERE, "results", "per_attack.csv"))
order = ["forgery", "replay", "tamper", "fast_probe", "slow_probe", "revoked_persistence", "hoarding"]
names = ["Forgery", "Replay", "Tamper", "Fast\nprobe", "Slow\nprobe", "Revoked\nretry", "Hoarding"]
dets = [("Rules", "#257de0"), ("IForest", "#f47230"), ("Hybrid", "#00b894")]
mean = p.groupby("attack_type")[[d for d, _ in dets]].mean().loc[order]
std = p.groupby("attack_type")[[d for d, _ in dets]].std().loc[order]

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8,
                     "axes.edgecolor": "#c8c8c8", "axes.labelcolor": "#191919",
                     "xtick.color": "#666666", "ytick.color": "#666666"})
fig, ax = plt.subplots(figsize=(7.0, 2.6), dpi=300)
x = np.arange(len(order))
w = 0.26
for i, (d, c) in enumerate(dets):
    ax.bar(x + (i - 1) * w, mean[d], w - 0.03, color=c, label=d, yerr=[np.minimum(std[d], mean[d]), np.minimum(std[d], 1 - mean[d])],
           error_kw=dict(elinewidth=0.7, capsize=1.5, ecolor="#666666"), zorder=3)
ax.set_xticks(x, names)
ax.set_ylim(0, 1.15)
ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
ax.set_ylabel("Detection rate (recall)")
ax.grid(axis="y", color="#e6e6e6", linewidth=0.6, zorder=0)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.axvline(2.5, color="#c8c8c8", linewidth=0.6, linestyle="--")
ax.text(1.0, 1.08, "Cryptographic violations", ha="center", color="#666666", fontsize=7)
ax.text(4.5, 1.08, "Behavioural misuse", ha="center", color="#666666", fontsize=7)
ax.legend(ncol=3, frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.2))
fig.tight_layout()
for ext in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, "results", f"fig_detection_per_attack.{ext}"), bbox_inches="tight")
print("saved")
