"""
train_model.py
Trains and saves the phishing detection model.
Run once: python train_model.py
"""

import pickle
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from feature_extractor import get_feature_vector, extract_features

# ---------------------------------------------------------------------------
# Synthetic training data (replace with real dataset like PhishTank / DMOZ)
# For production: use datasets from:
#   - https://www.phishtank.com/developer_info.php
#   - https://archive.ics.uci.edu/ml/datasets/phishing+websites
#   - https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset
# ---------------------------------------------------------------------------

PHISHING_URLS = [
    "http://192.168.1.1/login/verify.php",
    "http://paypal-secure-login.xyz/verify?token=abc",
    "http://free-iphone-winner.tk/claim",
    "http://bankofamerica-update.ml/account/verify",
    "http://amazon-account-suspended.gq/login",
    "http://apple-id-verify-now.top/update",
    "http://microsft-support.xyz/alert?ref=urgent",
    "http://signin.ebay.account-verify.com/login",
    "http://update-your-paypal.club/secure",
    "http://bit.ly/2xFakeOffer",
    "http://secure-login-confirm.link/bank",
    "http://login.yahoo.com.phishsite.com/signin",
    "http://verify-account-immediately.work/paypal",
    "http://192.0.2.100/account/password/reset",
    "http://chase-bank-login.xyz/secure/verify",
    "http://confirm-your-details.tk/amazon",
    "http://free-gift-claim.ga/winner?id=1234",
    "http://unusual-activity-detected.ml/login",
    "http://limited-offer-click-here.cf/claim",
    "http://account-suspended-verify.top/update",
    "http://wallet-verification.xyz/crypto",
    "http://invoice-download.ml/open?id=9821",
    "http://payment-confirmation.tk/receipt",
    "http://credential-update.gq/secure",
    "http://warning-account-locked.top/unlock",
    "http://support-ticket-open.xyz/microsoft",
    "http://virus-detected-call-now.tk/clean",
    "http://login-failed-retry.ml/google",
    "http://suspicious-login-attempt.gq/verify",
    "http://your-account-will-be-deleted.cf/save",
]

LEGIT_URLS = [
    "https://www.google.com",
    "https://www.github.com/torvalds/linux",
    "https://www.stackoverflow.com/questions",
    "https://www.wikipedia.org/wiki/Python",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.reddit.com/r/programming",
    "https://www.amazon.com/products/electronics",
    "https://www.linkedin.com/in/username",
    "https://www.twitter.com/home",
    "https://www.microsoft.com/en-us/windows",
    "https://www.apple.com/iphone",
    "https://www.nytimes.com/section/technology",
    "https://www.bbc.com/news",
    "https://docs.python.org/3/library",
    "https://www.coursera.org/learn/machine-learning",
    "https://www.medium.com/@author/article",
    "https://www.npmjs.com/package/react",
    "https://www.cloudflare.com/products",
    "https://www.stripe.com/docs/api",
    "https://www.vercel.com/dashboard",
    "https://www.openai.com/research",
    "https://www.arxiv.org/abs/2301.07041",
    "https://www.kaggle.com/datasets",
    "https://www.docker.com/products",
    "https://www.postgresql.org/docs",
    "https://www.mongodb.com/docs",
    "https://www.nginx.com/resources",
    "https://www.atlassian.com/software/jira",
    "https://www.notion.so/workspace",
    "https://www.figma.com/community",
]

def build_dataset():
    X, y = [], []

    for url in PHISHING_URLS:
        try:
            X.append(get_feature_vector(url))
            y.append(1)
        except Exception:
            pass

    for url in LEGIT_URLS:
        try:
            X.append(get_feature_vector(url))
            y.append(0)
        except Exception:
            pass

    return np.array(X), np.array(y)


def train_and_save():
    print("Building dataset...")
    X, y = build_dataset()
    print(f"Dataset: {len(X)} samples | Phishing: {sum(y)} | Legit: {len(y)-sum(y)}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Random Forest (best for this task — interpretable, handles non-linear features)
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=42,
        class_weight='balanced'
    )

    model.fit(X_train_scaled, y_train)

    y_pred = model.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nTest Accuracy: {acc:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    cv_scores = cross_val_score(model, X_train_scaled, y_train, cv=5, scoring='accuracy')
    print(f"\n5-Fold CV Accuracy: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Save model + scaler
    with open('model.pkl', 'wb') as f:
        pickle.dump({'model': model, 'scaler': scaler}, f)
    print("\nModel saved to model.pkl")

    # Feature importance
    feature_names = [
        'url_length', 'domain_length', 'has_https', 'has_ip_address',
        'dot_count', 'hyphen_count', 'at_symbol_count', 'subdomain_count',
        'suspicious_keyword_count', 'has_suspicious_tld', 'url_entropy',
        'path_depth', 'has_query_string', 'query_param_count', 'has_double_slash',
        'digit_ratio_domain', 'special_char_count', 'is_url_shortener',
        'percent_encoding_count', 'domain_has_numbers'
    ]
    importances = model.feature_importances_
    sorted_idx = importances.argsort()[::-1]
    print("\nTop 10 Feature Importances:")
    for i in sorted_idx[:10]:
        print(f"  {feature_names[i]}: {importances[i]:.4f}")


if __name__ == '__main__':
    train_and_save()
