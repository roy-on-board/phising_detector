"""
predictor.py
Core prediction engine — loads the saved model and returns structured results.
"""

import pickle
import os
import numpy as np
from feature_extractor import get_feature_vector, extract_features


FEATURE_NAMES = [
    'url_length', 'domain_length', 'has_https', 'has_ip_address',
    'dot_count', 'hyphen_count', 'at_symbol_count', 'subdomain_count',
    'suspicious_keyword_count', 'has_suspicious_tld', 'url_entropy',
    'path_depth', 'has_query_string', 'query_param_count', 'has_double_slash',
    'digit_ratio_domain', 'special_char_count', 'is_url_shortener',
    'percent_encoding_count', 'domain_has_numbers'
]


def load_model(model_path: str = 'model.pkl'):
    """Load the trained model and scaler from disk."""
    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model not found at '{model_path}'. "
            "Please run: python train_model.py"
        )
    with open(model_path, 'rb') as f:
        bundle = pickle.load(f)
    return bundle['model'], bundle['scaler']


def compute_risk_score(phishing_prob: float, features: dict) -> float:
    """
    Compute a 0–100 risk score blending model probability with
    heuristic red flags. This makes the score more interpretable.
    """
    base = phishing_prob * 70  # 70% weight on model

    bonuses = 0
    if features.get('has_ip_address'): bonuses += 10
    if features.get('has_suspicious_tld'): bonuses += 8
    if features.get('at_symbol_count', 0) > 0: bonuses += 6
    if features.get('is_url_shortener'): bonuses += 5
    if features.get('suspicious_keyword_count', 0) >= 2: bonuses += 5
    if features.get('has_https') == 0: bonuses += 4
    if features.get('hyphen_count', 0) >= 3: bonuses += 4
    if features.get('subdomain_count', 0) >= 3: bonuses += 4
    if features.get('percent_encoding_count', 0) >= 2: bonuses += 4

    return min(100.0, round(base + bonuses, 1))


def get_risk_level(score: float) -> tuple:
    """Return (level, color_code, emoji) based on risk score."""
    if score < 25:
        return ('Safe', 'green', '✅')
    elif score < 50:
        return ('Low Risk', 'yellow', '⚠️')
    elif score < 75:
        return ('High Risk', 'orange', '🚨')
    else:
        return ('Phishing', 'red', '🔴')


def get_red_flags(features: dict) -> list:
    """Extract human-readable warnings from features."""
    flags = []

    if features.get('has_ip_address'):
        flags.append("Domain is a raw IP address (unusual for legit sites)")
    if features.get('has_suspicious_tld'):
        flags.append("Uses a suspicious TLD (.xyz, .tk, .ml, etc.)")
    if features.get('at_symbol_count', 0) > 0:
        flags.append("URL contains '@' symbol (can mislead domain parsing)")
    if features.get('is_url_shortener'):
        flags.append("URL shortener detected (hides true destination)")
    if features.get('suspicious_keyword_count', 0) >= 2:
        flags.append(f"Contains {features['suspicious_keyword_count']} suspicious keywords (login, verify, secure, etc.)")
    if not features.get('has_https'):
        flags.append("Not using HTTPS (no encryption / certificate)")
    if features.get('hyphen_count', 0) >= 3:
        flags.append(f"Excessive hyphens ({features['hyphen_count']}) — common in phishing domains")
    if features.get('subdomain_count', 0) >= 3:
        flags.append(f"Deep subdomain nesting ({features['subdomain_count']} levels)")
    if features.get('percent_encoding_count', 0) >= 2:
        flags.append("Heavy percent-encoding — may indicate URL obfuscation")
    if features.get('url_length', 0) > 100:
        flags.append(f"Unusually long URL ({features['url_length']} chars)")
    if features.get('dot_count', 0) > 5:
        flags.append(f"Many dots in URL ({features['dot_count']}) — possible subdomain abuse")

    return flags


def predict(url: str, model_path: str = 'model.pkl') -> dict:
    """
    Full prediction pipeline. Returns a rich result dict.
    """
    model, scaler = load_model(model_path)

    features = extract_features(url)
    vector = get_feature_vector(url)
    vector_scaled = scaler.transform([vector])

    prediction = model.predict(vector_scaled)[0]
    probabilities = model.predict_proba(vector_scaled)[0]
    phishing_prob = float(probabilities[1])
    legit_prob = float(probabilities[0])

    risk_score = compute_risk_score(phishing_prob, features)
    risk_level, color, emoji = get_risk_level(risk_score)
    red_flags = get_red_flags(features)

    return {
        'url': url,
        'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
        'is_phishing': bool(prediction == 1),
        'risk_score': risk_score,
        'risk_level': risk_level,
        'color': color,
        'emoji': emoji,
        'phishing_probability': round(phishing_prob * 100, 1),
        'legit_probability': round(legit_prob * 100, 1),
        'red_flags': red_flags,
        'features': features,
    }


if __name__ == '__main__':
    test_urls = [
        "https://www.google.com",
        "http://paypal-secure-login.xyz/verify?token=abc123&user=admin",
        "http://192.168.1.1/login/account-verify.php",
    ]

    for url in test_urls:
        try:
            result = predict(url)
            print(f"\n{'='*60}")
            print(f"URL: {url}")
            print(f"Prediction : {result['emoji']} {result['prediction']}")
            print(f"Risk Score : {result['risk_score']}/100 ({result['risk_level']})")
            print(f"Confidence : Phishing={result['phishing_probability']}% | Legit={result['legit_probability']}%")
            if result['red_flags']:
                print("Red Flags  :")
                for flag in result['red_flags']:
                    print(f"  - {flag}")
        except FileNotFoundError as e:
            print(f"Error: {e}")
