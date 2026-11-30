# سِرّ · SIRR — Zero-Trust Secure File Exchange

This is a secure file-sharing platform with threat detection.

- Files are encrypted on the client with AES-256-GCM.
- File keys are wrapped with RSA-OAEP.
- Sharing requests are signed with RSA-PSS + SHA-256 and protected against replay with an MID and a TS.
- Every request passes seven verification checks in a fixed order.
- A rule-based log analyzer raises alerts on cryptographic violations and repeated failures.
- A behavioural detector (Isolation Forest) watches every user's activity and raises alerts on misuse that passes every check, such as a compromised account reading files in bulk.

## Run

```bash
pip install cryptography numpy scikit-learn
python demo.py                   # 18 test scenarios + performance measurements
python server.py                 # the web interface
```

Then open **http://localhost:8000**. Use Chrome or Edge.

The interface loads the IBM Plex Sans Arabic font from Google Fonts. With no internet connection it falls back to the system font, and everything still works.

## Files

| File | Role |
|---|---|
| `crypto_core.py` | AES-256-GCM, RSA-OAEP, RSA-PSS over H(Req), SHA-256 |
| `protocol.py` | Sender, recipient (the seven checks), cloud, public key directory, audit log + analyzer |
| `anomaly.py` | Behavioural detector: features per user per 5-minute window, Isolation Forest, readable reasons, live monitor |
| `anomaly_training.csv` | Unlabelled training windows the server fits the detector on at start-up (about 0.2 s) |
| `demo.py` | 18 scenarios (15–16 test the detector, 17–18 test the platform-side replay and key-version checks) + `performance.csv` + `audit_log.json` |
| `server.py` | Interface server (standard library only); attack simulation with real verification |
| `index.html` | Arabic RTL interface |
| `evaluation/` | The detector experiment for the paper: `simulate.py` (8 h on the real protocol, 7 attack types), `run.py` (5 seeds, metrics, writes `anomaly_training.csv`), `plot.py`, `evaluation_anomaly.tex`, `results/` |

## Demo walkthrough (about 7 minutes)

1. On the login screen choose **alice**. In **ملفاتي** (My Files), click **ملف تجريبي** (sample file). The encryption visualization shows the real ciphertext, IV and tag.
2. Click the file to open its details panel: encryption info, key fingerprints (the key itself is never shown), and the access map.
3. Click **مشاركة** (Share), pick **bob**, then **إرسال طلب موقّع** (Send signed request). Use the button in the notification to log in as bob.
4. In **شورك معي** (Shared With Me), click **Review & Verify**. The seven checks run one by one. The key vault opens only after check 5, and the file only after check 7. You can then download it.
5. Go to **محاكاة الهجمات** (Attack Simulation). Run each of the 8 attacks. The details window shows the attack visually, the stage where it was stopped, the victim's real check results, and the new log lines and alerts.
   - To review a request manually from the victim's account, turn off **تحقق تلقائي** (auto-verify) before running the attack.
6. Open **Cloud Inspector** from the sidebar. It shows the ciphertext, IV, tag and wrapped keys only.
7. Go back to **alice** with the switch-account button at the bottom of the sidebar. Open the file and click **Revoke Access** on bob. The key version moves to v2.
   - If the file was modified by the tampering attack, restore it first by running the tampering attack again.
   - Attack 8, **حساب مخترق يسحب الملفات** (Compromised Account Exfiltration), shows the behavioural detector: every read passes the seven checks and the rules stay silent, but the Isolation Forest raises an ANOMALY alert with its reasons. Choose bob or carol as the victim.
8. Open **مركز الأمان** (Security Center): KPIs, the threat timeline, the detections breakdown, alerts, and the log with the **Rejected Only** filter. The **كاشف السلوك الذكي** (Behavioural Detector) panel shows each user's anomaly score against the threshold for the current 5-minute window.
9. **بدء عرض جديد** (Start new demo) in the sidebar resets everything and generates new keys, without restarting the server.

## Security guarantees in the interface

- Private keys and the plaintext AES key are never sent to the browser. Only SHA-256 fingerprints of the wrapped keys are shown.
- The verification animation replays the actual trace from `protocol.py` and does not invent any results.
- The file key is unwrapped (check 6) only after checks 1–5 pass, and the file opens only after check 7 passes.
- Alerts detect suspicious behaviour but do not block attacks; blocking happens in the checks.
- The behavioural detector scores clock-aligned 5-minute windows, so its panel empties at the start of each window. During the demo, avoid many quick clicks with one account outside the attacks: a burst far faster than normal use can itself look anomalous.
- Revocation protects future versions only. Copies a user already downloaded cannot be recalled.

## Behavioural detector: retraining and evaluation

```bash
cd evaluation
python run.py 5      # simulate 5 x 8 h, evaluate Rules / IForest / Hybrid, rewrite ../anomaly_training.csv
python plot.py       # results/fig_detection_per_attack.{png,pdf}
```

Requires `pandas` and `matplotlib` in addition to the packages above. Results (mean over 5 seeds, test half): Rules recall 0.28, IForest 0.78, Hybrid 0.84 at FPR 0.017; IForest ROC-AUC 0.988. The training data is synthetic, so treat these as a proof of concept.
