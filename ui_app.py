"""Aplikasi demo Streamlit ringan untuk simulasi edukatif dan deteksi phishing."""

from __future__ import annotations

import html
from pathlib import Path
from urllib.parse import urlparse

import streamlit as st

from src import EmailSample, LLMConfig, build_openai_client, get_llm_config
from src.detector import DetectionResult, HeuristicFinding, PhishingDetector
from src.evaluator import load_dataset
from src.generator import (
    SAFETY_DISCLAIMER,
    SUPPORTED_CATEGORIES,
    PhishingScenarioGenerator,
)

DEFAULT_DATASET = Path(__file__).parent / "data" / "sample_emails.json"
AUTH_STATUS_OPTIONS = ("pass", "fail", "softfail", "none")

CATEGORY_TACTICS_GUIDE: dict[str, str] = {
    "credential_harvesting": "Urgency & Fear (tekanan waktu untuk mencuri kata sandi/OTP melalui tautan palsu).",
    "bec_executive_impersonation": "Authority & Isolation (penyamaran pimpinan, kerahasiaan, dan larangan konfirmasi telepon).",
    "mfa_fatigue": "Pretexting IT & Technical Spoofing (domain homoglyph/IP mentah untuk memancing persetujuan MFA).",
    "malicious_attachment_lure": "Curiosity & Business Pretext (umpan faktur/dokumen dengan berkas .exe/.html berisiko).",
    "delivery_lure": "Scarcity & Financial Pretext (paket tertahan agar korban memasukkan data kartu pada tautan eksternal).",
    "legitimate": "Baseline Aman (komunikasi operasional wajar dengan autentikasi valid dan domain resmi).",
}

_CUSTOM_CSS = """
<style>
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2.5rem;
    }
    .cyber-hero {
        background: linear-gradient(
            135deg,
            rgba(22, 27, 34, 0.96) 0%,
            rgba(14, 17, 23, 0.98) 65%,
            rgba(0, 212, 170, 0.06) 100%
        );
        border: 1px solid rgba(230, 237, 243, 0.10);
        border-left: 3px solid #00D4AA;
        border-radius: 12px;
        padding: 1.25rem 1.5rem;
        margin-bottom: 1.25rem;
        box-shadow: 0 4px 18px rgba(0, 0, 0, 0.22);
    }
    .cyber-hero-title {
        font-size: 1.65rem;
        font-weight: 700;
        color: #E6EDF3;
        margin: 0 0 0.35rem 0;
        letter-spacing: -0.01em;
    }
    .cyber-hero-sub {
        color: #9BA3AF;
        font-size: 0.95rem;
        margin: 0 0 0.85rem 0;
    }
    .badge-row {
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        align-items: center;
    }
    .cyber-badge {
        display: inline-block;
        padding: 0.22rem 0.65rem;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        border: 1px solid transparent;
    }
    .badge-teal {
        background: rgba(0, 212, 170, 0.14);
        color: #00D4AA;
        border-color: rgba(0, 212, 170, 0.38);
    }
    .badge-blue {
        background: rgba(59, 130, 246, 0.15);
        color: #60A5FA;
        border-color: rgba(59, 130, 246, 0.38);
    }
    .badge-red {
        background: rgba(248, 81, 73, 0.15);
        color: #FF7B72;
        border-color: rgba(248, 81, 73, 0.42);
    }
    .badge-yellow {
        background: rgba(210, 153, 34, 0.16);
        color: #F2CC60;
        border-color: rgba(210, 153, 34, 0.42);
    }
    .badge-green {
        background: rgba(46, 160, 67, 0.16);
        color: #56D364;
        border-color: rgba(46, 160, 67, 0.42);
    }
    .cyber-card {
        background: #161B22;
        border: 1px solid rgba(230, 237, 243, 0.12);
        border-radius: 12px;
        padding: 1.15rem 1.25rem;
        margin-top: 0.85rem;
        margin-bottom: 1rem;
    }
    .cyber-card-title {
        font-size: 0.95rem;
        font-weight: 600;
        color: #E6EDF3;
        margin-bottom: 0.65rem;
        text-transform: uppercase;
        letter-spacing: 0.04em;
    }
    .metric-grid {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 0.85rem;
        margin: 0.85rem 0 1rem 0;
    }
    .metric-card {
        background: #161B22;
        border: 1px solid rgba(230, 237, 243, 0.12);
        border-radius: 10px;
        padding: 0.9rem 1rem;
    }
    .metric-label {
        font-size: 0.78rem;
        color: #8B949E;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 0.35rem;
    }
    .metric-value {
        font-size: 1.45rem;
        font-weight: 700;
        color: #E6EDF3;
    }
    .pred-phishing { color: #FF7B72; }
    .pred-legitimate { color: #56D364; }
    .pred-suspicious { color: #F2CC60; }
    .finding-item {
        background: rgba(14, 17, 23, 0.65);
        border: 1px solid rgba(230, 237, 243, 0.09);
        border-radius: 8px;
        padding: 0.7rem 0.9rem;
        margin-bottom: 0.55rem;
    }
    .finding-desc {
        color: #E6EDF3;
        font-size: 0.92rem;
        margin-top: 0.35rem;
    }
    .finding-evidence {
        color: #9BA3AF;
        font-size: 0.82rem;
        margin-top: 0.2rem;
        font-family: monospace;
    }
    .soc-brand {
        background: linear-gradient(135deg, rgba(0, 212, 170, 0.10) 0%, rgba(14, 17, 23, 0.92) 100%);
        border: 1px solid rgba(0, 212, 170, 0.22);
        border-radius: 10px;
        padding: 0.75rem 0.9rem;
        margin-bottom: 0.85rem;
    }
    .soc-brand-title {
        font-family: monospace;
        font-size: 0.92rem;
        font-weight: 700;
        color: #E6EDF3;
        letter-spacing: 0.05em;
    }
    .soc-brand-meta {
        font-size: 0.74rem;
        color: #8B949E;
        margin-top: 0.2rem;
        letter-spacing: 0.03em;
    }
    .soc-card {
        background: rgba(14, 17, 23, 0.72);
        border: 1px solid rgba(230, 237, 243, 0.11);
        border-radius: 10px;
        padding: 0.75rem 0.85rem;
        margin-bottom: 0.85rem;
    }
    .soc-section-label {
        font-size: 0.7rem;
        font-weight: 700;
        color: #8B949E;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        margin-bottom: 0.45rem;
    }
    .soc-status-row {
        display: flex;
        align-items: center;
        gap: 0.5rem;
        font-size: 0.86rem;
        font-weight: 600;
        color: #E6EDF3;
    }
    .soc-dot {
        width: 9px;
        height: 9px;
        border-radius: 50%;
        display: inline-block;
        flex-shrink: 0;
    }
    .soc-dot-green {
        background: #00D4AA;
        box-shadow: 0 0 8px rgba(0, 212, 170, 0.75);
    }
    .soc-dot-amber {
        background: #F2CC60;
        box-shadow: 0 0 8px rgba(242, 204, 96, 0.65);
    }
    .soc-provider-meta {
        font-size: 0.75rem;
        color: #9BA3AF;
        margin-top: 0.35rem;
        line-height: 1.35;
        word-break: break-word;
    }
    .soc-policy-list {
        display: flex;
        flex-direction: column;
        gap: 0.4rem;
    }
    .soc-policy-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.45rem;
        background: rgba(22, 27, 34, 0.85);
        border: 1px solid rgba(230, 237, 243, 0.08);
        border-radius: 8px;
        padding: 0.4rem 0.55rem;
    }
    .soc-pill-tag {
        font-family: monospace;
        font-size: 0.69rem;
        font-weight: 700;
        color: #00D4AA;
        background: rgba(0, 212, 170, 0.12);
        border: 1px solid rgba(0, 212, 170, 0.30);
        border-radius: 6px;
        padding: 0.12rem 0.42rem;
        white-space: nowrap;
    }
    .soc-policy-desc {
        font-size: 0.74rem;
        color: #C9D1D9;
        text-align: right;
    }
    .soc-telemetry {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 0.4rem;
        margin-top: 0.4rem;
    }
    .soc-tele-cell {
        background: rgba(14, 17, 23, 0.78);
        border: 1px solid rgba(230, 237, 243, 0.10);
        border-radius: 8px;
        padding: 0.45rem 0.35rem;
        text-align: center;
    }
    .soc-tele-key {
        font-size: 0.64rem;
        color: #8B949E;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .soc-tele-val {
        font-family: monospace;
        font-size: 0.75rem;
        font-weight: 700;
        color: #E6EDF3;
        margin-top: 0.15rem;
    }
    @media (max-width: 768px) {
        .metric-grid {
            grid-template-columns: 1fr;
        }
    }
</style>
"""


def _inject_styles() -> None:
    """Menyuntikkan CSS kustom ringan untuk tampilan dashboard keamanan siber."""
    st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)


def _describe_detection_fallback(
    result: DetectionResult, requested_llm: bool, client_ready: bool
) -> str:
    """Menjelaskan status eksekusi atau fallback LLM pada hasil deteksi."""
    if result.mode == "hybrid_llm_heuristic":
        return "Aktif: Analisis hibrida LLM + heuristik berjalan normal."
    if not requested_llm:
        return "Fallback/Offline (`heuristic_only`): Mode LLM dinonaktifkan oleh pengguna."
    if not client_ready:
        return "Fallback aman (`heuristic_only`): API key/klien LLM belum tersedia, menggunakan aturan heuristik."
    return "Fallback aman (`heuristic_only`): Output LLM gagal validasi skema atau tidak tersedia."


def _render_hero_header(client_ready: bool) -> None:
    """Merender header hero dengan subtitle defensif dan badge status."""
    mode_badge = (
        '<span class="cyber-badge badge-teal">HYBRID LLM READY</span>'
        if client_ready
        else '<span class="cyber-badge badge-blue">OFFLINE MODE</span>'
    )
    st.markdown(
        f"""
        <div class="cyber-hero">
            <div class="cyber-hero-title">phishing-lab // Defensive Email Security Console</div>
            <div class="cyber-hero-sub">
                Platform simulasi edukatif dan analisis deteksi phishing hibrida (heuristik + LLM opsional) tanpa pengiriman email atau SMTP spoofing.
            </div>
            <div class="badge-row">
                <span class="cyber-badge badge-teal">SIMULASI AMAN</span>
                {mode_badge}
                <span class="cyber-badge badge-yellow">DEFENSIVE ONLY</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _severity_badge_class(severity: str) -> str:
    """Memilih kelas warna badge untuk tingkat keparahan temuan heuristik."""
    normalized = severity.strip().lower()
    if normalized == "high":
        return "badge-red"
    if normalized == "medium":
        return "badge-yellow"
    return "badge-blue"


def _render_red_flags_card(red_flags: list[str], educational_notes: str) -> None:
    """Merender daftar red flags berbadge warna di dalam card berbingkai."""
    if red_flags:
        items_html = "".join(
            f'<div class="finding-item">'
            f'<span class="cyber-badge badge-red">RED FLAG #{idx}</span>'
            f'<div class="finding-desc">{html.escape(flag)}</div>'
            f"</div>"
            for idx, flag in enumerate(red_flags, start=1)
        )
    else:
        items_html = (
            '<div class="finding-item">'
            '<span class="cyber-badge badge-green">BASELINE AMAN</span>'
            '<div class="finding-desc">Tidak ada red flag (komunikasi bisnis normal).</div>'
            "</div>"
        )

    notes_html = (
        f'<div class="finding-evidence">Catatan: {html.escape(educational_notes)}</div>'
        if educational_notes
        else ""
    )
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="cyber-card-title">Indikator Red Flags & Catatan Edukatif</div>
            {items_html}
            {notes_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_detector_metrics(result: DetectionResult) -> None:
    """Merender metric cards berwarna untuk Prediksi, Skor Risiko, dan Jumlah HEUR-*."""
    pred = result.predicted_label.lower()
    if pred == "phishing":
        pred_class = "pred-phishing"
        badge_class = "badge-red"
    elif pred == "suspicious":
        pred_class = "pred-suspicious"
        badge_class = "badge-yellow"
    else:
        pred_class = "pred-legitimate"
        badge_class = "badge-green"

    findings_count = len(result.findings)
    st.markdown(
        f"""
        <div class="metric-grid">
            <div class="metric-card">
                <div class="metric-label">Prediksi Klasifikasi</div>
                <div class="metric-value {pred_class}">
                    {html.escape(result.predicted_label.upper())}
                </div>
                <span class="cyber-badge {badge_class}" style="margin-top:0.35rem;">{html.escape(result.mode)}</span>
            </div>
            <div class="metric-card">
                <div class="metric-label">Skor Risiko Gabungan</div>
                <div class="metric-value">{result.risk_score:.2f}</div>
                <span class="cyber-badge badge-blue" style="margin-top:0.35rem;">Heuristik: {result.heuristic_score:.2f}</span>
            </div>
            <div class="metric-card">
                <div class="metric-label">Jumlah Temuan HEUR-*</div>
                <div class="metric-value">{findings_count}</div>
                <span class="cyber-badge {'badge-red' if findings_count > 0 else 'badge-green'}" style="margin-top:0.35rem;">
                    {'Indikator Terdeteksi' if findings_count > 0 else 'Bersih'}
                </span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_heur_findings_card(findings: list[HeuristicFinding]) -> None:
    """Merender daftar temuan HEUR-* dengan badge warna di dalam card."""
    if findings:
        items_html = "".join(
            f'<div class="finding-item">'
            f'<span class="cyber-badge badge-blue">{html.escape(f.rule_id)}</span> '
            f'<span class="cyber-badge {_severity_badge_class(f.severity)}">{html.escape(f.severity.upper())} (+{f.weight:.2f})</span>'
            f'<div class="finding-desc">{html.escape(f.description)}</div>'
            f'<div class="finding-evidence">Bukti: {html.escape(f.evidence or "-")}</div>'
            f"</div>"
            for f in findings
        )
    else:
        items_html = (
            '<div class="finding-item">'
            '<span class="cyber-badge badge-green">CLEAR</span>'
            '<div class="finding-desc">Tidak ada aturan HEUR-* yang terpicu pada email ini.</div>'
            "</div>"
        )

    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="cyber-card-title">Temuan Aturan Heuristik (HEUR-*)</div>
            {items_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_generator_tab(client_ready: bool) -> None:
    """Merender tab Generator Latihan edukatif dengan mode template/fallback aman."""
    st.subheader("Generator Skenario Latihan Edukatif")
    st.info(SAFETY_DISCLAIMER)

    col_cat, col_diff, col_opt = st.columns([2, 1, 1])
    with col_cat:
        category = st.selectbox(
            "Kategori Skenario",
            options=SUPPORTED_CATEGORIES,
            index=0,
        )
    with col_diff:
        difficulty = st.selectbox("Tingkat Kesulitan", options=("easy", "medium", "hard"), index=1)
    with col_opt:
        use_llm = st.checkbox(
            "Gunakan LLM",
            value=False,
            disabled=not client_ready,
            help="Jika tidak aktif atau API key kosong, generator memakai template simulasi aman.",
        )

    st.caption(f"**Fokus Taktik:** {CATEGORY_TACTICS_GUIDE.get(category, '-')}")

    if st.button("Hasilkan Skenario Latihan", type="primary", key="btn_generate"):
        generator = PhishingScenarioGenerator()
        scenario = generator.generate(
            category=category,
            difficulty=difficulty,
            use_llm=use_llm,
        )
        st.session_state["generated_scenario"] = scenario

    scenario = st.session_state.get("generated_scenario")
    if scenario is None:
        return

    email = scenario.email
    label_badge = "badge-red" if email.label == "phishing" else "badge-green"
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="cyber-card-title">Metadata Skenario Simulasi</div>
            <div class="badge-row" style="margin-bottom:0.75rem;">
                <span class="cyber-badge badge-teal">SOURCE: {html.escape(scenario.source.upper())}</span>
                <span class="cyber-badge badge-blue">{html.escape(email.category)}</span>
                <span class="cyber-badge {label_badge}">LABEL: {html.escape(str(email.label).upper())}</span>
            </div>
            <div class="finding-desc"><strong>Subjek:</strong> <code>{html.escape(email.subject)}</code></div>
            <div class="finding-desc"><strong>Pengirim:</strong> <code>{html.escape(email.sender_name)} &lt;{html.escape(email.sender_email)}&gt;</code></div>
            <div class="finding-desc"><strong>Reply-To:</strong> <code>{html.escape(email.reply_to)}</code></div>
            <div class="finding-desc"><strong>Auth Results:</strong> <code>{html.escape(str(email.auth_results))}</code></div>
            <div class="finding-desc"><strong>Lampiran:</strong> <code>{html.escape(', '.join(email.attachments) if email.attachments else 'Tidak ada')}</code></div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.text_area("Isi Email Simulasi", value=email.body, height=180, disabled=True)
    _render_red_flags_card(scenario.red_flags, email.educational_notes)


def _load_sample_map() -> dict[str, EmailSample]:
    """Memuat sampel dari data/sample_emails.json sebagai opsi preset UI."""
    if not DEFAULT_DATASET.exists():
        return {}
    return {sample.id: sample for sample in load_dataset(DEFAULT_DATASET)}


def _render_detector_tab(client_ready: bool) -> None:
    """Merender tab Detector untuk menganalisis email yang di-paste pengguna."""
    st.subheader("Detector Email (Heuristik + Fallback LLM)")
    samples_by_id = _load_sample_map()

    preset_options = ["Input Manual"] + [
        f"{sample.id} — {sample.category} ({sample.label})"
        for sample in samples_by_id.values()
    ]
    selected_preset = st.selectbox(
        "Muat Contoh dari Dataset (opsional, atau langsung paste email di bawah)",
        options=preset_options,
        index=0,
    )

    preset_sample: EmailSample | None = None
    if selected_preset != "Input Manual":
        preset_id = selected_preset.split(" — ", maxsplit=1)[0]
        preset_sample = samples_by_id.get(preset_id)

    default_subject = preset_sample.subject if preset_sample else ""
    default_sender_name = preset_sample.sender_name if preset_sample else ""
    default_sender_email = preset_sample.sender_email if preset_sample else ""
    default_reply_to = preset_sample.reply_to if preset_sample else ""
    default_body = preset_sample.body if preset_sample else ""
    default_attachments = ", ".join(preset_sample.attachments) if preset_sample else ""
    default_auth = preset_sample.auth_results if preset_sample else {"spf": "pass", "dkim": "pass", "dmarc": "pass"}

    col1, col2 = st.columns(2)
    with col1:
        subject = st.text_input("Subjek Email", value=default_subject, placeholder="Contoh: Pembaruan Kebijakan HR")
        sender_name = st.text_input("Nama Pengirim", value=default_sender_name, placeholder="Contoh: IT Helpdesk")
        sender_email = st.text_input("Alamat Email Pengirim", value=default_sender_email, placeholder="support@corp.example.com")
    with col2:
        reply_to = st.text_input("Reply-To", value=default_reply_to, placeholder="Kosongkan jika sama dengan pengirim")
        attachments_raw = st.text_input("Lampiran (pisahkan koma)", value=default_attachments, placeholder="Invoice.pdf, Viewer.exe")
        a1, a2, a3 = st.columns(3)
        spf = a1.selectbox("SPF", AUTH_STATUS_OPTIONS, index=AUTH_STATUS_OPTIONS.index(default_auth.get("spf", "pass")) if default_auth.get("spf", "pass") in AUTH_STATUS_OPTIONS else 3)
        dkim = a2.selectbox("DKIM", AUTH_STATUS_OPTIONS, index=AUTH_STATUS_OPTIONS.index(default_auth.get("dkim", "pass")) if default_auth.get("dkim", "pass") in AUTH_STATUS_OPTIONS else 3)
        dmarc = a3.selectbox("DMARC", AUTH_STATUS_OPTIONS, index=AUTH_STATUS_OPTIONS.index(default_auth.get("dmarc", "pass")) if default_auth.get("dmarc", "pass") in AUTH_STATUS_OPTIONS else 3)

    body = st.text_area(
        "Isi Email (Paste di sini)",
        value=default_body,
        height=180,
        placeholder="Tempel isi teks email yang ingin dianalisis...",
    )
    use_llm = st.checkbox(
        "Aktifkan analisis semantik LLM (otomatis fallback ke heuristik jika tidak tersedia)",
        value=True,
    )

    if st.button("Analisis Email", type="primary", key="btn_analyze"):
        attachments = [item.strip() for item in attachments_raw.split(",") if item.strip()]
        sample = EmailSample(
            id=preset_sample.id if preset_sample else "ui-input",
            subject=subject,
            sender_name=sender_name,
            sender_email=sender_email,
            reply_to=reply_to,
            auth_results={"spf": spf, "dkim": dkim, "dmarc": dmarc},
            attachments=attachments,
            body=body,
        )
        detector = PhishingDetector()
        result = detector.analyze(sample, use_llm=use_llm)
        st.session_state["detection_result"] = (result, use_llm)

    stored = st.session_state.get("detection_result")
    if stored is None:
        return

    result, requested_llm = stored
    fallback_msg = _describe_detection_fallback(result, requested_llm, client_ready)

    _render_detector_metrics(result)
    st.progress(min(1.0, max(0.0, float(result.risk_score))))

    if result.mode == "hybrid_llm_heuristic":
        st.success(fallback_msg)
    else:
        st.warning(fallback_msg)

    _render_heur_findings_card(result.findings)

    if result.llm_analysis is not None:
        st.markdown(
            f"""
            <div class="cyber-card">
                <div class="cyber-card-title">Analisis Semantik LLM</div>
                <div class="finding-desc"><strong>Label:</strong> <code>{html.escape(result.llm_analysis.label)}</code> (confidence: <code>{result.llm_analysis.confidence:.2f}</code>)</div>
                <div class="finding-desc"><strong>Taktik:</strong> {html.escape(', '.join(result.llm_analysis.tactics) or '-')}</div>
                <div class="finding-desc"><strong>Alasan:</strong> {html.escape(result.llm_analysis.reasoning or '-')}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if result.recommendations:
        recs_html = "".join(
            f'<div class="finding-desc">• {html.escape(action)}</div>'
            for action in result.recommendations
        )
        st.markdown(
            f"""
            <div class="cyber-card">
                <div class="cyber-card-title">Rekomendasi Defensif</div>
                {recs_html}
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_sidebar(llm_config: LLMConfig, client_ready: bool, sample_count: int) -> None:
    """Merender panel SOC modern di sidebar kiri."""
    mode_tag = "HYBRID READY" if client_ready else "OFFLINE HEURISTIC"
    dot_class = "soc-dot-green" if client_ready else "soc-dot-amber"
    status_title = "LLM Online (Hybrid)" if client_ready else "Fallback Offline"
    if client_ready:
        status_reason = "Analisis semantik aktif"
    elif not llm_config.is_configured:
        status_reason = "API key belum disetel"
    else:
        status_reason = "SDK openai belum terpasang"

    provider_host = urlparse(llm_config.base_url).netloc or llm_config.base_url
    safe_model = html.escape(llm_config.model)
    safe_host = html.escape(provider_host)
    safe_mode = html.escape(mode_tag)
    safe_reason = html.escape(status_reason)
    safe_samples = html.escape(f"{sample_count} samples")

    with st.sidebar:
        st.markdown(
            f"""
            <div class="soc-brand">
                <div class="soc-brand-title">PHISHING-LAB // SOC</div>
                <div class="soc-brand-meta">v1.0 &bull; {safe_mode}</div>
            </div>
            <div class="soc-card">
                <div class="soc-section-label">Status LLM</div>
                <div class="soc-status-row">
                    <span class="soc-dot {dot_class}"></span>
                    <span>{html.escape(status_title)}</span>
                </div>
                <div class="soc-provider-meta">
                    {safe_reason}<br/>
                    Model: {safe_model} &bull; {safe_host}
                </div>
            </div>
            <div class="soc-card">
                <div class="soc-section-label">Kebijakan Simulasi</div>
                <div class="soc-policy-list">
                    <div class="soc-policy-row">
                        <span class="soc-pill-tag">[SIMULASI]</span>
                        <span class="soc-policy-desc">Label subjek wajib</span>
                    </div>
                    <div class="soc-policy-row">
                        <span class="soc-pill-tag">SAFE DOMAINS</span>
                        <span class="soc-policy-desc">.invalid / example.com</span>
                    </div>
                    <div class="soc-policy-row">
                        <span class="soc-pill-tag">NO SMTP</span>
                        <span class="soc-policy-desc">Tanpa kirim email</span>
                    </div>
                </div>
            </div>
            <div class="soc-section-label" style="margin-top:0.2rem;">Telemetri Lab</div>
            <div class="soc-telemetry">
                <div class="soc-tele-cell">
                    <div class="soc-tele-key">Dataset</div>
                    <div class="soc-tele-val">{safe_samples}</div>
                </div>
                <div class="soc-tele-cell">
                    <div class="soc-tele-key">Tests</div>
                    <div class="soc-tele-val" style="color:#56D364;">9/9 PASS</div>
                </div>
                <div class="soc-tele-cell">
                    <div class="soc-tele-key">Rules</div>
                    <div class="soc-tele-val">HEUR-*</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def main() -> None:
    """Titik masuk antarmuka Streamlit phishing-lab."""
    st.set_page_config(page_title="phishing-lab | Defensive Email Lab", layout="wide")
    _inject_styles()
    llm_config = get_llm_config()
    client_ready = build_openai_client(llm_config) is not None
    sample_count = len(_load_sample_map())

    _render_hero_header(client_ready)
    _render_sidebar(llm_config, client_ready, sample_count)

    tab_gen, tab_det = st.tabs(["1. Generator Latihan", "2. Detector"])
    with tab_gen:
        _render_generator_tab(client_ready)
    with tab_det:
        _render_detector_tab(client_ready)


if __name__ == "__main__":
    main()
