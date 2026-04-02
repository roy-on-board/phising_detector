import re
import urllib.parse
from urllib.parse import urlparse
import math


SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'account', 'verify', 'update', 'confirm', 'secure',
    'banking', 'paypal', 'ebay', 'amazon', 'apple', 'microsoft', 'google',
    'password', 'credential', 'wallet', 'invoice', 'payment', 'suspend',
    'unusual', 'activity', 'click', 'here', 'free', 'lucky', 'winner',
    'urgent', 'immediately', 'alert', 'warning', 'limited', 'offer'
]

TRUSTED_TLDS = ['.com', '.org', '.net', '.edu', '.gov', '.io']
SUSPICIOUS_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.club', '.work', '.link']

IP_PATTERN = re.compile(
    r'^(\d{1,3}\.){3}\d{1,3}$'
)

def extract_features(url: str) -> dict:
    features = {}

    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        domain = parsed.netloc or parsed.path.split('/')[0]
        path = parsed.path
        query = parsed.query
        full_url = url.lower()

        # 1. URL Length
        features['url_length'] = len(url)

        # 2. Domain Length
        features['domain_length'] = len(domain)

        # 3. Has HTTPS
        features['has_https'] = 1 if url.startswith('https') else 0

        # 4. IP address used as domain
        clean_domain = domain.replace('www.', '').split(':')[0]
        features['has_ip_address'] = 1 if IP_PATTERN.match(clean_domain) else 0

        # 5. Number of dots in domain
        features['dot_count'] = domain.count('.')

        # 6. Number of hyphens
        features['hyphen_count'] = url.count('-')

        # 7. Number of @ symbols
        features['at_symbol_count'] = url.count('@')

        # 8. Number of subdomains
        parts = clean_domain.split('.')
        features['subdomain_count'] = max(0, len(parts) - 2)

        # 9. Suspicious keywords in URL
        keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full_url)
        features['suspicious_keyword_count'] = keyword_count

        # 10. Has suspicious TLD
        tld = '.' + domain.split('.')[-1] if '.' in domain else ''
        features['has_suspicious_tld'] = 1 if tld in SUSPICIOUS_TLDS else 0

        # 11. URL Entropy (randomness)
        features['url_entropy'] = calculate_entropy(url)

        # 12. Path depth
        path_parts = [p for p in path.split('/') if p]
        features['path_depth'] = len(path_parts)

        # 13. Has query string
        features['has_query_string'] = 1 if query else 0

        # 14. Query param count
        features['query_param_count'] = len(query.split('&')) if query else 0

        # 15. Has double slash in path
        features['has_double_slash'] = 1 if '//' in path else 0

        # 16. Digit ratio in domain
        digits_in_domain = sum(c.isdigit() for c in clean_domain)
        features['digit_ratio_domain'] = round(digits_in_domain / len(clean_domain), 4) if clean_domain else 0

        # 17. Special char count
        special_chars = re.findall(r'[!$%^*()+=\[\]{};\'":,<>?\\|`~]', url)
        features['special_char_count'] = len(special_chars)

        # 18. Has URL shortener pattern
        shorteners = ['bit.ly', 'goo.gl', 'tinyurl', 'ow.ly', 't.co', 'short.link', 'rb.gy']
        features['is_url_shortener'] = 1 if any(s in full_url for s in shorteners) else 0

        # 19. Percent encoding count (obfuscation)
        features['percent_encoding_count'] = full_url.count('%')

        # 20. Domain has numbers
        features['domain_has_numbers'] = 1 if any(c.isdigit() for c in clean_domain.replace('.', '')) else 0

    except Exception as e:
        features['parse_error'] = 1
        print(f"Feature extraction error: {e}")

    return features


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 4)


def get_feature_vector(url: str) -> list:
    features = extract_features(url)
    ordered_keys = [
        'url_length', 'domain_length', 'has_https', 'has_ip_address',
        'dot_count', 'hyphen_count', 'at_symbol_count', 'subdomain_count',
        'suspicious_keyword_count', 'has_suspicious_tld', 'url_entropy',
        'path_depth', 'has_query_string', 'query_param_count', 'has_double_slash',
        'digit_ratio_domain', 'special_char_count', 'is_url_shortener',
        'percent_encoding_count', 'domain_has_numbers'
    ]
    return [features.get(k, 0) for k in ordered_keys]


if __name__ == '__main__':
    test_urls = [
        'https://www.google.com',
        'http://192.168.1.1/login/account-verify.php?user=admin',
        'https://paypal-secure-login.xyz/verify/account?token=abc123',
        'https://github.com/torvalds/linux',
        'http://free-winner-click-here.tk/claim?id=7739281'
    ]

    for url in test_urls:
        feats = extract_features(url)
        print(f"\nURL: {url}")
        for k, v in feats.items():
            print(f"  {k}: {v}")
