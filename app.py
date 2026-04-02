"""
app.py  —  AI-Based Phishing URL Detection System
Run with: streamlit run app.py
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import time

from predictor import predict
from feature_extractor import extract_features, SUSPICIOUS_KEYWORDS

# ── Page Config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono&display=swap');

    html, body, [class*="css"] {
        font-family: 'Space Grotesk', sans-serif;
    }

    .main-header {
        background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
        padding: 2rem;
        border-radius: 16px;
        margin-bottom: 2rem;
        text-align: center;
    }
    .main-header h1 {
        color: #ffffff;
        font-size: 2.5rem;
        font-weight: 700;
        margin: 0;
        letter-spacing: -1px;
    }
    .main-header p {
        color: #a0aec0;
        margin: 0.5rem 0 0;
    }

    .risk-card {
        border-radius: 16px;
        padding: 1.5rem;
        text-align: center;
        font-weight: 700;
        font-size: 1.8rem;
        margin-bottom: 1rem;
    }
    .risk-safe     { background: #d4edda; color: #155724; }
    .risk-low      { background: #fff3cd; color: #856404; }
    .risk-high     { background: #fde8d8; color: #7d3e00; }
    .risk-phishing { background: #f8d7da; color: #721c24; }

    .flag-item {
        background: #fff5f5;
        border-left: 4px solid #e53e3e;
        padding: 0.5rem 1rem;
        border-radius: 4px;
        margin: 0.3rem 0;
        font-size: 0.9rem;
        color: #742a2a;
    }

    .metric-box {
        background: #f7fafc;
        border: 1px solid #e2e8f0;
        border-radius: 12px;
        padding: 1rem;
        text-align: center;
    }
    .metric-label { font-size: 0.75rem; color: #718096; text-transform: uppercase; letter-spacing: 0.05em; }
    .metric-value { font-size: 1.5rem; font-weight: 700; color: #2d3748; }

    .url-display {
        background: #1a202c;
        color: #68d391;
        padding: 0.75rem 1rem;
        border-radius: 8px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        word-break: break-all;
        margin-bottom: 1rem;
    }

    .section-title {
        font-size: 1rem;
        font-weight: 600;
        color: #4a5568;
        margin-bottom: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }

    div[data-testid="stButton"] button {
        background: linear-gradient(90deg, #667eea, #764ba2);
        color: white;
        border: none;
        border-radius: 8px;
        font-weight: 600;
        font-size: 1rem;
        padding: 0.6rem 2rem;
        transition: all 0.2s;
    }
    div[data-testid="stButton"] button:hover {
        opacity: 0.9;
        transform: translateY(-1px);
    }
</style>
""", unsafe_allow_html=True)


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ PhishGuard AI")
    st.markdown("---")
    st.markdown("**About**")
    st.info(
        "This system uses a **Random Forest** classifier trained on "
        "20 URL-based features to detect phishing attempts with high accuracy."
    )
    st.markdown("---")
    st.markdown("**Risk Score Guide**")
    st.success("0–24 → Safe")
    st.warning("25–49 → Low Risk")
    st.error("50–74 → High Risk")
    st.error("75–100 → Phishing 🔴")
    st.markdown("---")
    st.markdown("**Example Phishing URLs**")
    for ex in [
        "http://paypal-secure-login.xyz/verify",
        "http://192.168.1.1/login/verify.php",
        "http://free-iphone-winner.tk/claim",
    ]:
        if st.button(f"Try: {ex[:38]}...", key=ex):
            st.session_state['test_url'] = ex

    st.markdown("---")
    st.caption("B.Tech Final Year Project · AI in Cybersecurity")


# ── Main Header ───────────────────────────────────────────────────────────────
st.markdown("""
<div class="main-header">
    <h1>🛡️ PhishGuard AI</h1>
    <p>AI-Powered Phishing URL Detection System · Real-time threat analysis</p>
</div>
""", unsafe_allow_html=True)


# ── Input ─────────────────────────────────────────────────────────────────────
col_input, col_btn = st.columns([5, 1])
with col_input:
    default_url = st.session_state.get('test_url', '')
    url_input = st.text_input(
        "Enter URL to analyze",
        value=default_url,
        placeholder="e.g. https://www.google.com  or  http://suspicious-site.xyz/login",
        label_visibility="collapsed"
    )
with col_btn:
    analyze = st.button("🔍 Analyze", use_container_width=True)


# ── Results ───────────────────────────────────────────────────────────────────
if analyze and url_input.strip():
    with st.spinner("Analyzing URL..."):
        time.sleep(0.4)  # small UX pause
        try:
            result = predict(url_input.strip())
        except FileNotFoundError:
            st.error("⚠️ Model not found. Please run `python train_model.py` first.")
            st.stop()
        except Exception as e:
            st.error(f"Analysis failed: {e}")
            st.stop()

    st.markdown(f'<div class="url-display">🔗 {result["url"]}</div>', unsafe_allow_html=True)

    # ── Risk Level Banner
    score = result['risk_score']
    level = result['risk_level']
    emoji = result['emoji']
    css_class = {
        'Safe': 'risk-safe',
        'Low Risk': 'risk-low',
        'High Risk': 'risk-high',
        'Phishing': 'risk-phishing',
    }.get(level, 'risk-safe')

    st.markdown(
        f'<div class="risk-card {css_class}">{emoji} {level} — Risk Score: {score}/100</div>',
        unsafe_allow_html=True
    )

    # ── Metrics Row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(f"""
        <div class="metric-box">
            <div class="metric-label">Risk Score</div>
            <div class="metric-value">{score}/100</div>
        </div>""", unsafe_allow_html=True)
    with c2:
        st.markdown(f"""
        <div class="metric-box">
            <div class="metric-label">Phishing Prob</div>
            <div class="metric-value">{result['phishing_probability']}%</div>
        </div>""", unsafe_allow_html=True)
    with c3:
        st.markdown(f"""
        <div class="metric-box">
            <div class="metric-label">Legit Prob</div>
            <div class="metric-value">{result['legit_probability']}%</div>
        </div>""", unsafe_allow_html=True)
    with c4:
        flags_count = len(result['red_flags'])
        st.markdown(f"""
        <div class="metric-box">
            <div class="metric-label">Red Flags</div>
            <div class="metric-value">{flags_count}</div>
        </div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    col_left, col_right = st.columns([1, 1])

    # ── Gauge Chart
    with col_left:
        st.markdown('<div class="section-title">Risk Gauge</div>', unsafe_allow_html=True)
        gauge_color = {
            'Safe': '#38a169',
            'Low Risk': '#d69e2e',
            'High Risk': '#dd6b20',
            'Phishing': '#e53e3e',
        }.get(level, '#38a169')

        fig_gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            domain={'x': [0, 1], 'y': [0, 1]},
            title={'text': "Risk Score", 'font': {'size': 14}},
            gauge={
                'axis': {'range': [0, 100], 'tickwidth': 1},
                'bar': {'color': gauge_color},
                'steps': [
                    {'range': [0, 25], 'color': '#c6f6d5'},
                    {'range': [25, 50], 'color': '#faf089'},
                    {'range': [50, 75], 'color': '#fbd38d'},
                    {'range': [75, 100], 'color': '#fed7d7'},
                ],
                'threshold': {
                    'line': {'color': 'black', 'width': 3},
                    'thickness': 0.75,
                    'value': score,
                }
            }
        ))
        fig_gauge.update_layout(height=280, margin=dict(l=20, r=20, t=40, b=10))
        st.plotly_chart(fig_gauge, use_container_width=True)

    # ── Red Flags
    with col_right:
        st.markdown('<div class="section-title">🚩 Red Flags Detected</div>', unsafe_allow_html=True)
        if result['red_flags']:
            for flag in result['red_flags']:
                st.markdown(f'<div class="flag-item">⚠️ {flag}</div>', unsafe_allow_html=True)
        else:
            st.success("✅ No red flags detected. URL appears safe.")

    # ── Feature Table
    st.markdown("---")
    st.markdown('<div class="section-title">📊 Feature Analysis</div>', unsafe_allow_html=True)

    features = result['features']
    feature_display = {
        'URL Length': features.get('url_length', 0),
        'Domain Length': features.get('domain_length', 0),
        'HTTPS': '✅ Yes' if features.get('has_https') else '❌ No',
        'IP as Domain': '🔴 Yes' if features.get('has_ip_address') else '✅ No',
        'Suspicious TLD': '🔴 Yes' if features.get('has_suspicious_tld') else '✅ No',
        'Suspicious Keywords': features.get('suspicious_keyword_count', 0),
        'Subdomains': features.get('subdomain_count', 0),
        'Hyphens': features.get('hyphen_count', 0),
        'URL Entropy': features.get('url_entropy', 0),
        'URL Shortener': '🔴 Yes' if features.get('is_url_shortener') else '✅ No',
        'Percent Encoding': features.get('percent_encoding_count', 0),
        '@ Symbols': features.get('at_symbol_count', 0),
    }

    df = pd.DataFrame(feature_display.items(), columns=['Feature', 'Value'])
    col_fa, col_fb = st.columns(2)
    half = len(df) // 2
    with col_fa:
        st.dataframe(df.iloc[:half].reset_index(drop=True), use_container_width=True, hide_index=True)
    with col_fb:
        st.dataframe(df.iloc[half:].reset_index(drop=True), use_container_width=True, hide_index=True)

    # ── Probability bar
    st.markdown("---")
    st.markdown('<div class="section-title">Model Confidence</div>', unsafe_allow_html=True)
    prob_df = pd.DataFrame({
        'Class': ['Legitimate', 'Phishing'],
        'Probability (%)': [result['legit_probability'], result['phishing_probability']]
    })
    fig_bar = px.bar(
        prob_df, x='Probability (%)', y='Class', orientation='h',
        color='Class',
        color_discrete_map={'Legitimate': '#38a169', 'Phishing': '#e53e3e'},
        range_x=[0, 100],
    )
    fig_bar.update_layout(height=160, margin=dict(l=0, r=0, t=10, b=10), showlegend=False)
    st.plotly_chart(fig_bar, use_container_width=True)

elif analyze and not url_input.strip():
    st.warning("Please enter a URL to analyze.")


# ── Footer stats ──────────────────────────────────────────────────────────────
st.markdown("---")
fc1, fc2, fc3 = st.columns(3)
with fc1:
    st.metric("Features Analyzed", "20")
with fc2:
    st.metric("Model", "Random Forest (200 trees)")
with fc3:
    st.metric("Detection Categories", "4 Risk Levels")
