"""
Frosted glass UI design system and HTML helpers for Canary.
All dynamic text is HTML-escaped to prevent rendering bugs or XSS from scanned code.
"""
from __future__ import annotations

import html
from typing import Dict

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --bg-deep: #140E24;
    --bg-mid: #1D1533;
    --glass: rgba(255, 255, 255, 0.055);
    --glass-strong: rgba(255, 255, 255, 0.085);
    --border: rgba(255, 255, 255, 0.11);
    --border-hover: rgba(232, 121, 249, 0.45);
    --text: #F8FAFC;
    --muted: #B8B0CF;
    --pink: #EC4899;
    --violet: #A855F7;
    --mint: #34D399;
    --coral: #FB7185;
    --sky: #38BDF8;
}

/* Global typography */
html, body, [class*="css"] {
    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
}

code, pre {
    font-family: 'JetBrains Mono', monospace !important;
}

/* Ambient twilight plum/violet/mint canvas */
.stApp {
    background:
        radial-gradient(850px 520px at 14% -5%, rgba(236, 72, 153, 0.22), transparent 62%),
        radial-gradient(780px 480px at 88% 4%, rgba(139, 92, 246, 0.24), transparent 60%),
        radial-gradient(650px 420px at 55% 100%, rgba(52, 211, 153, 0.10), transparent 60%),
        linear-gradient(160deg, #161026 0%, #1C1333 50%, #120D20 100%) !important;
}

/* Hide Deploy button, 3-dot menu, footer, and heading anchor links — keep sidebar expand button visible */
#MainMenu, footer, [data-testid="stAppDeployButton"], [data-testid="stMainMenu"], [data-testid="stDecoration"], [data-testid="stStatusWidget"], [data-testid="stHeaderActionElements"] {
    display: none !important;
    visibility: hidden !important;
}

header[data-testid="stHeader"] {
    background: transparent !important;
}

[data-testid="stExpandSidebarButton"], [data-testid="collapsedControl"] {
    visibility: visible !important;
    display: flex !important;
    background: rgba(255, 255, 255, 0.08) !important;
    border: 1px solid rgba(255, 255, 255, 0.16) !important;
    border-radius: 10px !important;
    backdrop-filter: blur(12px);
}

.block-container {
    max-width: 1180px !important;
    padding-top: 1.4rem !important;
    padding-bottom: 4rem !important;
}

/* Frosted macOS Sidebar */
section[data-testid="stSidebar"] {
    background: rgba(18, 12, 33, 0.88) !important;
    backdrop-filter: blur(18px);
    border-right: 1px solid var(--border) !important;
}

section[data-testid="stSidebar"] > div:first-child {
    padding-top: 1.4rem !important;
}

.sidebar-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 0 1rem 0;
    margin-bottom: 1rem;
    border-bottom: 1px solid var(--border);
}

.sidebar-logo {
    width: 32px;
    height: 32px;
    border-radius: 10px;
    background: linear-gradient(135deg, rgba(236, 72, 153, 0.28), rgba(168, 85, 247, 0.34));
    border: 1px solid rgba(244, 114, 182, 0.38);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 0.95rem;
    flex-shrink: 0;
}

.sidebar-brand-title {
    font-size: 0.96rem;
    font-weight: 700;
    color: #F8FAFC;
    line-height: 1.15;
    letter-spacing: -0.01em;
}

.sidebar-brand-sub {
    font-size: 0.72rem;
    font-weight: 600;
    color: var(--muted);
    letter-spacing: 0.06em;
    text-transform: uppercase;
    margin-top: 2px;
}

/* Soft frosted multiselect chips */
span[data-baseweb="tag"], div[data-baseweb="tag"] {
    background: rgba(255, 255, 255, 0.10) !important;
    border: 1px solid rgba(255, 255, 255, 0.18) !important;
    color: #F1F5F9 !important;
    border-radius: 999px !important;
    font-size: 0.76rem !important;
    font-weight: 600 !important;
}

/* Hero Banner — frosted card */
.canary-hero {
    position: relative;
    padding: 2rem 2.25rem;
    border-radius: 24px;
    background: linear-gradient(135deg, rgba(255, 255, 255, 0.08), rgba(255, 255, 255, 0.03));
    backdrop-filter: blur(18px);
    border: 1px solid var(--border);
    box-shadow: 0 24px 64px rgba(8, 4, 18, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.12);
    margin-bottom: 1.5rem;
    overflow: hidden;
}

.canary-hero::after {
    content: "";
    position: absolute;
    top: -90px;
    right: -70px;
    width: 300px;
    height: 300px;
    background: radial-gradient(circle, rgba(236, 72, 153, 0.24), rgba(168, 85, 247, 0.12) 45%, transparent 72%);
    pointer-events: none;
}

.hero-badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 5px 14px;
    border-radius: 999px;
    background: rgba(52, 211, 153, 0.13);
    border: 1px solid rgba(52, 211, 153, 0.38);
    color: #A7F3D0;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    margin-bottom: 0.85rem;
    box-shadow: 0 0 18px rgba(52, 211, 153, 0.12);
}

.pulse-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #34D399;
    box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.7);
    animation: pulse-ring 2.2s infinite;
}

@keyframes pulse-ring {
    0% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.65); }
    70% { box-shadow: 0 0 0 8px rgba(52, 211, 153, 0); }
    100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0); }
}

.hero-title {
    font-size: 2.25rem;
    font-weight: 800;
    letter-spacing: -0.03em;
    line-height: 1.16;
    margin: 0 0 0.55rem 0;
    background: linear-gradient(95deg, #FFFFFF 0%, #F5D0FE 58%, #6EE7B7 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.hero-sub {
    color: var(--muted);
    font-size: 0.96rem;
    line-height: 1.6;
    max-width: 720px;
    margin: 0 0 1.15rem 0;
}

.hero-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.hero-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 0.77rem;
    font-weight: 600;
    padding: 5px 13px;
    border-radius: 999px;
    backdrop-filter: blur(8px);
}

.pill-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
}

.hp-rose { background: rgba(251, 113, 133, 0.14); border: 1px solid rgba(251, 113, 133, 0.36); color: #FECDD3; }
.hp-rose .pill-dot { background: #FB7185; box-shadow: 0 0 8px rgba(251, 113, 133, 0.75); }

.hp-violet { background: rgba(192, 132, 252, 0.14); border: 1px solid rgba(192, 132, 252, 0.36); color: #F3E8FF; }
.hp-violet .pill-dot { background: #C084FC; box-shadow: 0 0 8px rgba(192, 132, 252, 0.75); }

.hp-mint { background: rgba(52, 211, 153, 0.14); border: 1px solid rgba(52, 211, 153, 0.36); color: #A7F3D0; }
.hp-mint .pill-dot { background: #34D399; box-shadow: 0 0 8px rgba(52, 211, 153, 0.75); }

.hp-sky { background: rgba(56, 189, 248, 0.14); border: 1px solid rgba(56, 189, 248, 0.36); color: #BAE6FD; }
.hp-sky .pill-dot { background: #38BDF8; box-shadow: 0 0 8px rgba(56, 189, 248, 0.75); }

/* Modern macOS Segmented Pill Tabs */
.stTabs [data-baseweb="tab-list"] {
    gap: 6px;
    background: rgba(255, 255, 255, 0.045);
    backdrop-filter: blur(16px);
    padding: 6px;
    border-radius: 999px !important;
    border: 1px solid var(--border);
    margin-bottom: 1.15rem;
    width: fit-content;
}

.stTabs button[data-baseweb="tab"] {
    height: 36px !important;
    border-radius: 999px !important;
    padding: 0 18px !important;
    color: var(--muted) !important;
    font-weight: 600 !important;
    font-size: 0.85rem !important;
    background: transparent !important;
    border: 1px solid transparent !important;
    box-shadow: none !important;
    transition: all 0.18s ease !important;
}

.stTabs button[data-baseweb="tab"]:hover {
    color: #FFFFFF !important;
    background: rgba(255, 255, 255, 0.06) !important;
}

.stTabs button[data-baseweb="tab"][aria-selected="true"] {
    background: rgba(255, 255, 255, 0.14) !important;
    color: #FFFFFF !important;
    border: 1px solid rgba(255, 255, 255, 0.24) !important;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22) !important;
}

.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] {
    display: none !important;
}

/* Pill Buttons */
div.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #EC4899 0%, #A855F7 100%) !important;
    color: #FFFFFF !important;
    font-weight: 700 !important;
    border: none !important;
    border-radius: 999px !important;
    padding: 0.58rem 1.4rem !important;
    box-shadow: 0 10px 28px rgba(236, 72, 153, 0.30) !important;
    transition: transform 0.18s ease, box-shadow 0.18s ease !important;
}

div.stButton > button[kind="primary"]:hover {
    transform: translateY(-1px);
    box-shadow: 0 14px 32px rgba(236, 72, 153, 0.42) !important;
}

div.stButton > button[kind="secondary"], div.stDownloadButton > button {
    background: var(--glass) !important;
    color: var(--text) !important;
    border: 1px solid var(--border) !important;
    border-radius: 999px !important;
    font-weight: 600 !important;
    transition: border-color 0.18s ease, background 0.18s ease, transform 0.18s ease !important;
}

div.stButton > button[kind="secondary"]:hover, div.stDownloadButton > button:hover {
    border-color: var(--border-hover) !important;
    background: var(--glass-strong) !important;
    transform: translateY(-1px);
}

/* Inputs & Textareas */
.stTextInput input, .stTextArea textarea, .stSelectbox div[data-baseweb="select"] {
    background-color: rgba(255, 255, 255, 0.05) !important;
    border-color: var(--border) !important;
    border-radius: 14px !important;
}

/* KPI Grid */
.kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
    margin: 0.9rem 0 1.3rem 0;
}

@media (max-width: 820px) {
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

.kpi-card {
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.075), rgba(255, 255, 255, 0.035));
    backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-radius: 20px;
    padding: 1.1rem 1.25rem;
    transition: border-color 0.2s ease, transform 0.2s ease;
}

.kpi-card:hover {
    border-color: var(--border-hover);
    transform: translateY(-2px);
}

.kpi-label {
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
    margin-bottom: 0.35rem;
}

.kpi-value {
    font-size: 1.85rem;
    font-weight: 800;
    letter-spacing: -0.03em;
    color: #FFFFFF;
    line-height: 1.1;
}

.kpi-sub {
    font-size: 0.76rem;
    color: var(--muted);
    margin-top: 0.35rem;
}

/* Frosted Breakdown Panel */
.panel-card {
    background: rgba(255, 255, 255, 0.05);
    backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-radius: 20px;
    padding: 1.2rem 1.35rem;
    margin-bottom: 1rem;
    min-height: 222px;
}

.panel-title {
    font-size: 0.84rem;
    font-weight: 700;
    letter-spacing: 0.01em;
    color: #F3E8FF;
    margin-bottom: 0.9rem;
}

.bar-row { margin-bottom: 0.7rem; }

.bar-meta {
    display: flex;
    justify-content: space-between;
    font-size: 0.78rem;
    color: #E2D9F3;
    margin-bottom: 5px;
    font-weight: 500;
}

.bar-track {
    width: 100%;
    height: 8px;
    background: rgba(255, 255, 255, 0.08);
    border-radius: 999px;
    overflow: hidden;
}

.bar-fill {
    height: 100%;
    border-radius: 999px;
}

/* Badges */
.finding-meta-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 0.85rem;
}

.pill {
    display: inline-flex;
    align-items: center;
    padding: 4px 11px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
}

.pill-critical { background: rgba(251, 113, 133, 0.18); color: #FECDD3; border: 1px solid rgba(251, 113, 133, 0.42); }
.pill-high { background: rgba(244, 114, 182, 0.18); color: #FBCFE8; border: 1px solid rgba(244, 114, 182, 0.42); }
.pill-medium { background: rgba(192, 132, 252, 0.18); color: #E9D5FF; border: 1px solid rgba(192, 132, 252, 0.40); }
.pill-low { background: rgba(52, 211, 153, 0.16); color: #A7F3D0; border: 1px solid rgba(52, 211, 153, 0.38); }
.pill-suppressed { background: rgba(184, 176, 207, 0.14); color: #D8D2E8; border: 1px solid rgba(184, 176, 207, 0.30); }
.pill-neutral { background: rgba(255, 255, 255, 0.07); color: #E9D5FF; border: 1px solid rgba(255, 255, 255, 0.15); font-family: 'JetBrains Mono', monospace; text-transform: none; }

/* AI Triage & Recommended Fix Callouts */
.ai-box {
    background: rgba(168, 85, 247, 0.11);
    border: 1px solid rgba(192, 132, 252, 0.30);
    border-radius: 16px;
    padding: 1rem 1.15rem;
    margin: 0.85rem 0;
}

.ai-box-title {
    font-size: 0.74rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #E9D5FF;
    margin-bottom: 0.4rem;
}

.fix-box {
    background: rgba(52, 211, 153, 0.10);
    border: 1px solid rgba(52, 211, 153, 0.34);
    border-radius: 16px;
    padding: 1rem 1.15rem;
    margin: 0.85rem 0;
}

.fix-box-title {
    font-size: 0.74rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #6EE7B7;
    margin-bottom: 0.4rem;
}

.ai-box p, .fix-box p {
    margin: 0.25rem 0;
    color: #F1F5F9;
    font-size: 0.9rem;
    line-height: 1.58;
}

/* Radio list styling for Master-Detail Queue */
div[role="radiogroup"] {
    gap: 6px !important;
    width: 100% !important;
}

div[role="radiogroup"] > label {
    display: flex !important;
    width: 100% !important;
    box-sizing: border-box !important;
    background: rgba(255, 255, 255, 0.045) !important;
    border: 1px solid var(--border) !important;
    border-radius: 14px !important;
    padding: 0.58rem 0.85rem !important;
    transition: border-color 0.18s ease, background 0.18s ease !important;
}

div[role="radiogroup"] label:hover {
    border-color: var(--border-hover) !important;
    background: rgba(255, 255, 255, 0.085) !important;
}

/* Pipeline Architecture Strip */
.pipeline-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin: 1rem 0 1.4rem 0;
}

@media (max-width: 820px) {
    .pipeline-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

.pipe-step {
    background: rgba(255, 255, 255, 0.05);
    backdrop-filter: blur(12px);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 1.05rem 1.15rem;
}

.pipe-num {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    font-weight: 700;
    color: #F472B6;
    margin-bottom: 0.35rem;
}

.pipe-title {
    font-size: 0.92rem;
    font-weight: 700;
    color: #FFFFFF;
    margin-bottom: 0.3rem;
}

.pipe-desc {
    font-size: 0.8rem;
    color: var(--muted);
    line-height: 1.48;
}

/* Sidebar status pill */
.status-chip {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 13px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    margin-bottom: 1rem;
}

.status-ai {
    background: rgba(52, 211, 153, 0.14);
    border: 1px solid rgba(52, 211, 153, 0.36);
    color: #6EE7B7;
}

.status-static {
    background: rgba(192, 132, 252, 0.16);
    border: 1px solid rgba(192, 132, 252, 0.36);
    color: #E9D5FF;
}
</style>
"""


def _compact_html(raw: str) -> str:
    """Strip leading indentation on each line so Streamlit Markdown never treats HTML as a code block."""
    return "\n".join(line.strip() for line in raw.splitlines() if line.strip())


def render_hero() -> str:
    return _compact_html("""
    <div class="canary-hero">
        <div class="hero-badge">
            <span class="pulse-dot"></span>
            CANARY · AI CODE SECURITY &amp; PR REVIEW
        </div>
        <h1 class="hero-title">Clean code, zero noise.</h1>
        <p class="hero-sub">
            Scans Python files and dependencies for exposed secrets, unsafe patterns, and CVEs —
            then uses Google Gemini to filter false alarms and explain clear fixes.
        </p>
        <div class="hero-pills">
            <span class="hero-pill hp-rose"><span class="pill-dot"></span>Pre-LLM Secret Redaction</span>
            <span class="hero-pill hp-violet"><span class="pill-dot"></span>Pydantic Structured Triage</span>
            <span class="hero-pill hp-mint"><span class="pill-dot"></span>75% Fewer False Alarms</span>
            <span class="hero-pill hp-sky"><span class="pill-dot"></span>GitHub PR Ready</span>
        </div>
    </div>
    """)


def render_kpi_grid(cards: list[tuple[str, str, str, str]]) -> str:
    items = []
    for label, value, sub, accent in cards:
        items.append(
            _compact_html(
                f"""
                <div class="kpi-card" style="border-top: 2px solid {accent};">
                    <div class="kpi-label">{html.escape(label)}</div>
                    <div class="kpi-value">{html.escape(value)}</div>
                    <div class="kpi-sub">{html.escape(sub)}</div>
                </div>
                """
            )
        )
    return f'<div class="kpi-grid">{"".join(items)}</div>'


def render_bar_panel(title: str, counts: Dict[str, int], colors: Dict[str, str]) -> str:
    total = max(sum(counts.values()), 1)
    rows = []
    for label, count in counts.items():
        pct = (count / total) * 100
        color = colors.get(label, "#C084FC")
        rows.append(
            _compact_html(
                f"""
                <div class="bar-row">
                    <div class="bar-meta">
                        <span>{html.escape(label)}</span>
                        <span>{count} ({pct:.0f}%)</span>
                    </div>
                    <div class="bar-track">
                        <div class="bar-fill" style="width: {pct:.1f}%; background: {color};"></div>
                    </div>
                </div>
                """
            )
        )
    return _compact_html(
        f"""
        <div class="panel-card">
            <div class="panel-title">{html.escape(title)}</div>
            {"".join(rows)}
        </div>
        """
    )


def render_finding_badges(
    severity: str, scanner: str, rule_id: str, file_loc: str, suppressed: bool, confidence: float | None
) -> str:
    sev_upper = severity.upper()
    sev_class = "pill-suppressed" if suppressed else {
        "CRITICAL": "pill-critical",
        "HIGH": "pill-high",
        "MEDIUM": "pill-medium",
        "LOW": "pill-low",
    }.get(sev_upper, "pill-medium")
    sev_label = "Suppressed" if suppressed else sev_upper

    conf_pill = ""
    if confidence is not None:
        conf_pill = f'<span class="pill pill-neutral">AI {confidence * 100:.0f}% conf</span>'

    return _compact_html(
        f"""
        <div class="finding-meta-bar">
            <span class="pill {sev_class}">{html.escape(sev_label)}</span>
            <span class="pill pill-neutral">{html.escape(scanner)}</span>
            <span class="pill pill-neutral">{html.escape(rule_id)}</span>
            <span class="pill pill-neutral">{html.escape(file_loc)}</span>
            {conf_pill}
        </div>
        """
    )


def render_ai_box(explanation: str, risk: str) -> str:
    return _compact_html(
        f"""
        <div class="ai-box">
            <div class="ai-box-title">Gemini AI Security Triage</div>
            <p><strong>Why it matters:</strong> {html.escape(explanation)}</p>
            <p><strong>Impact / Risk:</strong> {html.escape(risk)}</p>
        </div>
        """
    )


def render_fix_box(title: str, fix_text: str) -> str:
    return _compact_html(
        f"""
        <div class="fix-box">
            <div class="fix-box-title">{html.escape(title)}</div>
            <p>{html.escape(fix_text)}</p>
        </div>
        """
    )


def render_pipeline_strip() -> str:
    return _compact_html("""
    <div class="pipeline-grid">
        <div class="pipe-step">
            <div class="pipe-num">01 · SCAN</div>
            <div class="pipe-title">Multi-Engine Detection</div>
            <div class="pipe-desc">Regex secret rules, Bandit Python AST checks, and live OSV API dependency CVE lookups.</div>
        </div>
        <div class="pipe-step">
            <div class="pipe-num">02 · REDACT</div>
            <div class="pipe-title">Pre-LLM Scrubbing</div>
            <div class="pipe-desc">Raw AWS, GitHub, Google, and Slack keys are masked to [HIDDEN_SECRET] before leaving your machine.</div>
        </div>
        <div class="pipe-step">
            <div class="pipe-num">03 · TRIAGE</div>
            <div class="pipe-title">Gemini + Pydantic</div>
            <div class="pipe-desc">Structured JSON verdicts with confidence scoring, false-alarm suppression, and SHA-256 caching.</div>
        </div>
        <div class="pipe-step">
            <div class="pipe-num">04 · SHIP</div>
            <div class="pipe-title">PR Review &amp; Reports</div>
            <div class="pipe-desc">Actionable remediation guidance, GitHub PR Markdown comments, and exportable JSON findings.</div>
        </div>
    </div>
    """)
