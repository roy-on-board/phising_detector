# 🛡️ PhishGuard AI — Phishing URL Detection System

**B.Tech Final Year Project | AI in Cybersecurity**

---

## Project Overview

An AI-powered system that analyzes URLs in real-time and classifies them as **Legitimate** or **Phishing**, using a Random Forest classifier trained on 20 hand-crafted URL features.

---

## Project Structure

```
phishing_detector/
├── app.py               ← Streamlit web application (main UI)
├── predictor.py         ← Prediction engine + risk scoring
├── feature_extractor.py ← URL feature engineering (20 features)
├── train_model.py       ← Model training script
├── requirements.txt     ← Python dependencies
└── model.pkl            ← Saved model (generated after training)
```

---

## Setup & Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Train the model
```bash
python train_model.py
```
This generates `model.pkl` — the saved Random Forest + StandardScaler.

### 3. Launch the app
```bash
streamlit run app.py
```

Open http://localhost:8501 in your browser.

---

## Features Extracted (20 total)

| Feature | Description |
|---|---|
| `url_length` | Total character count of URL |
| `domain_length` | Length of the domain part |
| `has_https` | Whether HTTPS is used (1/0) |
| `has_ip_address` | IP address as domain (phishing red flag) |
| `dot_count` | Number of dots (subdomain abuse) |
| `hyphen_count` | Hyphen count (fake domain trick) |
| `at_symbol_count` | @ symbol count (misleads parsing) |
| `subdomain_count` | Depth of subdomain nesting |
| `suspicious_keyword_count` | Count of phishing keywords (login, verify...) |
| `has_suspicious_tld` | Suspicious TLD (.xyz, .tk, .ml, etc.) |
| `url_entropy` | Shannon entropy (randomness) |
| `path_depth` | Directory depth in URL path |
| `has_query_string` | Whether query parameters exist |
| `query_param_count` | Number of query parameters |
| `has_double_slash` | Double slash in path (obfuscation) |
| `digit_ratio_domain` | Ratio of digits in domain |
| `special_char_count` | Count of special characters |
| `is_url_shortener` | URL shortener detected (hides destination) |
| `percent_encoding_count` | % encoding (obfuscation trick) |
| `domain_has_numbers` | Whether domain contains digits |

---

## ML Model

- **Algorithm**: Random Forest Classifier (200 estimators)
- **Preprocessing**: StandardScaler normalization
- **Evaluation**: Train/test split + 5-fold cross-validation
- **Risk Scoring**: Blends model probability (70%) + heuristic red flags (30%)

### Risk Levels
| Score | Level |
|---|---|
| 0–24 | ✅ Safe |
| 25–49 | ⚠️ Low Risk |
| 50–74 | 🚨 High Risk |
| 75–100 | 🔴 Phishing |

---

## Upgrade Path (Future Scope)
- Replace synthetic training data with PhishTank / Kaggle dataset
- Add WHOIS domain age lookup
- Integrate VirusTotal / Google Safe Browsing API
- Export as browser extension
- Deep learning (LSTM/BERT on URL characters)

---

## Dataset Sources (for real training data)
- https://www.phishtank.com/developer_info.php
- https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset
- https://archive.ics.uci.edu/ml/datasets/phishing+websites
