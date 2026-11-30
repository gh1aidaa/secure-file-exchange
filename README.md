<div align="center">

# 🔐 سِرّ · SIRR

### Secure File Exchange with Intelligent Threat Detection

**Files that keep their own secrets, and a platform that notices when someone tries to pry.**

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![AES-256-GCM](https://img.shields.io/badge/Encryption-AES--256--GCM-2ea44f)
![RSA](https://img.shields.io/badge/Keys-RSA--3072_OAEP_%2B_PSS-2ea44f)
![Detector](https://img.shields.io/badge/Detector-Isolation_Forest-orange)
![Tests](https://img.shields.io/badge/scenarios-18%2F18_passing-brightgreen)
![Status](https://img.shields.io/badge/status-research_prototype-lightgrey)

[The idea](#-the-idea) ·
[How it works](#-how-it-works) ·
[Threat detection](#-threat-detection) ·
[Quick start](#-quick-start) ·
[Demo walkthrough](#-demo-walkthrough-about-7-minutes) ·
[Results](#-results) ·
[Limitations](#-limitations-honestly) ·
[Paper](paper/Secure_File_Exchange_with_Intelligent_Threat_Detection.pdf)

</div>

---

## 💡 The idea

Most file-sharing tools protect a file while it travels, or while it sits in storage, but not for its whole life. Once a file reaches a server, its safety depends on that server staying honest.

**SIRR assumes the storage server is *not* trusted** and protects the file from the first byte to the last access:

| Stage | What happens | What protects it |
|---|---|---|
| **Upload** | The file is encrypted *before* it leaves the sender | AES-256-GCM |
| **Share** | The file key is wrapped separately for each recipient | RSA-OAEP |
| **Authorize** | Every sharing request is signed and carries a unique ID and timestamp | RSA-PSS + SHA-256, MID + TS |
| **Open** | The recipient verifies the request *before* the key is released | 7 ordered checks |
| **Revoke** | Access is removed and the file is re-encrypted under a new key | Key rotation |
| **Watch** | Every event is logged and analysed, including behaviour that is technically valid | Rules + Isolation Forest |

The platform only ever stores **ciphertext, IVs, authentication tags and wrapped keys**. It never holds a plaintext file or a usable key.

## 🧩 How it works

### Sharing a file

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender (alice)
    participant P as Platform (untrusted)
    participant R as Recipient (bob)

    S->>S: Generate a random K_file, encrypt: C = AES-256-GCM(F)
    S->>P: Store {C, IV, Meta, WK_S} (key wrapped for alice only)
    S->>S: WK_R = RSA-OAEP(PK_R, K_file)
    S->>S: Req = {FileID, S, R, WK_R, MID, TS, KV}, σ = RSA-PSS(H(Req))
    S->>P: Submit {Req, σ}
    P->>P: Check signature + ownership, freshness, unused MID, key version
    P->>R: Deliver {Req, σ}
    R->>R: Run the 7 checks (below)
    R->>R: Unwrap K_file, decrypt, verify the GCM tag
    Note over R: The key is released only after the checks pass
```

### The seven checks the recipient runs, in order

| # | Check | Stops |
|---|---|---|
| 1 | **Signature**: RSA-PSS over H(Req) with the sender's public key | Forgery, impersonation, modified requests |
| 2 | **Recipient**: is the request addressed to me? | Forwarded requests |
| 3 | **Freshness**: is the timestamp within the window? | Delayed and expired requests |
| 4 | **Replay**: has this Message ID been used? | Replayed requests |
| 5 | **Access**: am I still authorized? | Revoked users |
| 6 | **Key unwrap**: recover K_file with my private key | Unauthorized key use |
| 7 | **Decrypt**: verify the AES-GCM tag | Tampered ciphertext |

The checks are a *verify-before-release* design: the file key is unwrapped (check 6) only after checks 1-5 pass, and the file opens only after check 7.

### Revocation with key rotation

When the owner revokes a user, SIRR deletes that user's wrapped key, generates a new file key, re-encrypts the file, and wraps the new key for the remaining users only. The revoked user's old key no longer decrypts the new ciphertext. The platform also remembers used Message IDs, so a revoked user cannot replay an old request to get back in.

## 🛰️ Threat detection

Cryptography answers *"is this request valid?"*. It cannot answer *"is this user behaving normally?"*. SIRR adds two layers on top of the audit log:

1. **Rule-based analyzer.** Raises a `HIGH` alert for every cryptographic violation (invalid signature, replay, tampering) and a `MEDIUM` alert for 3 failed access attempts by one user within 60 seconds.
2. **Behavioural detector (Isolation Forest).** Learns what normal activity looks like and flags what is unlike it. It looks at one user in one 5-minute window, using 8 features: reads, distinct files, reads per file, admin operations, denied accesses, cryptographic failures, failure ratio, and failures in the last 30 minutes. Each alert comes with the features that pushed it over the line.

The two layers are complementary. A **compromised account** that reads all its files in bulk passes every cryptographic check and stays silent for the rules, but the behavioural detector flags it.

## ⚡ Quick start

```bash
git clone https://github.com/gh1aidaa/secure-file-exchange.git
cd secure-file-exchange
pip install -r requirements.txt     # cryptography, numpy, scikit-learn (+ pandas, matplotlib for evaluation/)

python demo.py       # 18 test scenarios + performance measurements
python server.py     # the web interface
```

Then open **http://localhost:8000** in Chrome or Edge.

> `demo.py` also rewrites `performance.csv` and `audit_log.json` with fresh results. Tested on Python 3.13.
>
> The interface is in **Arabic (RTL)** and loads the IBM Plex Sans Arabic font from Google Fonts. Offline, it falls back to the system font and everything still works.

## 🎬 Demo walkthrough (about 7 minutes)

1. **Log in as alice.** In **ملفاتي** (My Files), click **ملف تجريبي** (sample file). The encryption visualization shows the real ciphertext, IV and tag.
2. **Open the file** to see its encryption info, key fingerprints (never the key itself), and the access map.
3. **Share.** Click **مشاركة**, pick **bob**, then **إرسال طلب موقّع** (send signed request). Use the button in the notification to log in as bob.
4. **Verify as bob.** In **شورك معي** (Shared With Me), click **Review & Verify**. The seven checks run one by one. The key vault opens only after check 5 and the file only after check 7. Then download it.
5. **Attack Simulation (محاكاة الهجمات).** Run each of the 8 attacks. For each one you see the attack visually, the stage where it was stopped, the victim's real check results, and the new log lines and alerts.
   - To review a request manually from the victim's account, turn off **تحقق تلقائي** (auto-verify) before running the attack.
6. **Cloud Inspector.** Shows what the platform really holds: ciphertext, IV, tag and wrapped keys only.
7. **Revoke.** Switch back to alice, open the file and click **Revoke Access** on bob. The key version moves to v2.
   - If the file was modified by the tampering attack, restore it first by running that attack again.
   - **Attack 8, Compromised Account Exfiltration (حساب مخترق يسحب الملفات)**, shows the behavioural detector: every read passes the seven checks and the rules stay silent, but the Isolation Forest raises an `ANOMALY` alert with its reasons. Choose bob or carol as the victim.
8. **Security Center (مركز الأمان).** KPIs, the threat timeline, a detections breakdown, alerts, and the log with a **Rejected Only** filter. The **كاشف السلوك الذكي** (Behavioural Detector) panel shows each user's score against the threshold for the current window.
9. **بدء عرض جديد** (Start new demo) resets everything and generates new keys, without restarting the server.

<details>
<summary><b>The 8 attacks in the simulator</b></summary>

| Attack | What the attacker does | Where it is stopped |
|---|---|---|
| Unauthorized download | Eve asks the cloud for a file she has no key for | No wrapped key → `access_denied` |
| Request modification | Changes the recipient or the wrapped key in a signed request | Signature check → `invalid_signature` |
| Sender forgery | Eve signs a request as alice with her own key | Signature check → `invalid_signature` |
| Replay | Re-sends a captured, already processed request | MID already used → `replay` |
| Expired request | Delivers a request held back for 10 minutes | Freshness check → `expired_request` |
| Ciphertext tampering | Flips a byte of the stored ciphertext | GCM tag → `tamper_detected` |
| Repeated failed access | Eve keeps trying to download files she cannot read | Rule: 3 failures in 60 s → `MEDIUM` alert |
| Compromised account | A stolen account reads all its files in bulk | Isolation Forest → `ANOMALY` alert |

</details>

## 📊 Results

### Functionality and security

All **18 scenarios** in `demo.py` behave as expected: a normal run, unauthorized access, forwarded and redirected requests, substituted keys, impersonation, replay, expired requests, tampered ciphertext, revocation (pending requests, old keys, re-granting with an old request), repeated failures, and the compromised account.

### Performance

Measured in a single process, so network latency is not included. The values below are from `performance.csv`, and your numbers will differ by machine.

| Operation | Time (ms) | Size (bytes) |
|---|---:|---:|
| RSA-3072 key pair generation | 170.837 | N/A |
| AES-256-GCM encryption (1 KB) | 0.003 | 1,052 |
| AES-256-GCM encryption (1 MB) | 0.140 | 1,048,604 |
| RSA-OAEP key wrapping | 0.050 | 384 |
| RSA-OAEP key unwrapping | 0.999 | N/A |
| RSA-PSS signing of H(Req) | 0.997 | 384 |
| RSA-PSS verification | 0.047 | N/A |
| Sharing request {Req, σ} | N/A | 1,301 |
| **Full protocol run (1 KB file)** | **2.906** | N/A |

The cost is dominated by the private-key RSA operations (about 1 ms each). The overhead is constant: a ciphertext is 28 bytes longer than the file, and each authorized user adds one 384-byte wrapped key.

### Behavioural detection

Mean over 5 simulated runs (8 hours each, 40 benign users and 4 malicious accounts), evaluated on the test half:

| Detector | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|
| Rules | 1.00 | 0.28 | 0.43 | 0.000 |
| Isolation Forest | 0.72 | 0.76 | 0.73 | 0.020 |
| **Hybrid (either fires)** | 0.73 | **0.80** | 0.76 | 0.020 |

Isolation Forest ROC-AUC: **0.987**. Training takes about 0.2 s, and scoring takes under 30 µs per window.

![Detection rate per attack type](evaluation/results/fig_detection_per_attack.png)

The rules catch every cryptographic violation but almost nothing behavioural. The Isolation Forest catches the behavioural misuse the rules cannot see, so the hybrid takes the best of both.

| Attack type | Rules | Isolation Forest | Hybrid |
|---|---:|---:|---:|
| Forgery | 1.00 | 0.90 | 1.00 |
| Replay | 1.00 | 0.80 | 1.00 |
| Tampering | 1.00 | 0.72 | 1.00 |
| Fast probe | 0.88 | 0.92 | 0.92 |
| Slow probe | 0.00 | 0.71 | 0.71 |
| Revoked-user retries | 0.01 | 0.77 | 0.77 |
| Bulk reading (hoarding) | 0.00 | 0.72 | 0.72 |

> ⚠️ **The training and test data are synthetic.** No public audit-log dataset exists for this protocol, so the logs were generated by running the real protocol with a simulated user population. Treat these numbers as proof that the approach is feasible, not as performance on real traffic.

### Reproduce the detection experiment

```bash
cd evaluation
python run.py 5      # simulate 5 x 8 h, evaluate Rules / IForest / Hybrid, rewrite ../anomaly_training.csv
python plot.py       # results/fig_detection_per_attack.{png,pdf}
```

## 🗂️ Project structure

| File | Role |
|---|---|
| `crypto_core.py` | AES-256-GCM, RSA-OAEP, RSA-PSS over H(Req), SHA-256 |
| `protocol.py` | Sender, recipient (the seven checks), cloud platform, public key directory, audit log + rule analyzer |
| `anomaly.py` | Behavioural detector: features per user per 5-minute window, Isolation Forest, readable reasons, live monitor |
| `anomaly_training.csv` | Unlabelled training windows the server fits the detector on at start-up |
| `demo.py` | The 18 scenarios, plus `performance.csv` and `audit_log.json` |
| `server.py` | Interface server (built on Python's standard `http.server`) with real attack simulation |
| `index.html` | Arabic RTL interface |
| `evaluation/` | The detector experiment: `simulate.py`, `run.py`, `plot.py`, `evaluation_anomaly.tex`, `results/` |
| `paper/` | The project report (PDF) |

## 🛡️ Security properties of the interface

- Private keys and the plaintext AES key are **never sent to the browser**. Only SHA-256 fingerprints of wrapped keys are shown.
- The verification animation **replays the real trace** from `protocol.py`. It does not invent results.
- Alerts detect suspicious behaviour but do not block attacks. Blocking happens in the checks.
- The behavioural detector scores clock-aligned 5-minute windows, so its panel empties at the start of each window. During the demo, avoid many quick clicks with one account outside the attacks, because a burst far faster than normal use can itself look anomalous.

## 🚧 Limitations (honestly)

- **A research prototype, not production software.** Do not use it to protect real data.
- **Clients run inside the server process.** The web demo does not show encryption happening in the browser. A real deployment would run the cryptography in the browser (Web Crypto API) over HTTPS/TLS.
- **Trusted endpoints and keys.** A stolen private key, a compromised device or a malicious public-key directory defeats the protection. There is no PKI and no key recovery.
- **Revocation protects future versions only.** Copies a user already downloaded cannot be recalled.
- **Metadata is visible** to the storage provider (sizes, timestamps, who shares with whom).
- **Scalability.** Wrapping the key per user and re-encrypting on every revocation gets expensive for large files and groups.
- **Detection results are on synthetic data**, with high variance for rare attack types. Windows are aligned to fixed boundaries, so an attack that crosses a boundary may be split across two windows.
- Denial-of-service is out of scope.

## 🔭 Future work

Browser-side cryptography, a full PKI for public keys, hardware-backed key storage, group-based key management to cut re-encryption cost, metadata protection, evaluation on real audit logs, rate limiting, and post-quantum alternatives to RSA.

## 📄 Paper and authors

The full report, including the threat model, protocol specification and security analysis, is in [`paper/`](paper/Secure_File_Exchange_with_Intelligent_Threat_Detection.pdf).

**Ghaidaa Said Algarni**, **Anfal Talaat Alesawi**, **Joory Abdulrahman Alharbi**, **Fajr Faisal Alzahrani**

**References:** NIST SP 800-38D (GCM) · RFC 8017 (PKCS #1) · Plutus (Kallahalla et al., USENIX FAST 2003) · RFC 9421 (HTTP message signatures) · NIST SP 800-92 (log management) · NIST SP 800-94 (intrusion detection).

---

<div dir="rtl" align="right">

## 🇸🇦 نبذة بالعربي

**سِرّ** منصة لتبادل الملفات السرية تفترض أن خادم التخزين **غير موثوق**، فتحمي الملف طوال رحلته: يُشفَّر عند المرسل قبل الرفع بـ AES-256-GCM، ويُغلَّف مفتاحه لكل مستلم بـ RSA-OAEP، وكل طلب مشاركة يُوقَّع بـ RSA-PSS ويحمل معرّفًا فريدًا وختمًا زمنيًا يمنع إعادة الإرسال. لا يُفكّ المفتاح عند المستلم إلا بعد اجتياز سبعة فحوصات بالترتيب. وعند سحب صلاحية مستخدم يُدار المفتاح ويُعاد تشفير الملف.

وفوق التشفير، تراقب المنصة السلوك: محلّل قواعد يلتقط المخالفات التشفيرية، وكاشف **Isolation Forest** يلتقط ما لا تراه القواعد، مثل حساب مخترق يسحب ملفاته دفعة واحدة. والنتائج على بيانات محاكاة، فهي إثبات للفكرة وليست قياسًا على بيانات حقيقية.

للتشغيل: `pip install -r requirements.txt` ثم `python server.py` وافتح `http://localhost:8000`.

</div>
