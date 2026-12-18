"""Modul detektor phishing defensif berbasis aturan heuristik dan LLM."""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from src import (
    EmailSample,
    LLMConfig,
    build_openai_client,
    get_llm_config,
    parse_json_object,
)

URL_PATTERN = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
IP_HOST_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

DANGEROUS_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".jse",
    ".hta",
    ".iso",
    ".img",
    ".lnk",
    ".html",
    ".htm",
)

URGENCY_KEYWORDS = (
    "urgent",
    "segera",
    "dalam 2 jam",
    "dalam 12 jam",
    "sebelum jam",
    "terkunci",
    "dinonaktifkan",
    "ditahan",
    "dicabut",
    "jatuh tempo hari ini",
    "peringatan terakhir",
    "immediately",
    "suspended",
    "last warning",
    "wajib",
)

SENSITIVE_REQUEST_KEYWORDS = (
    "kata sandi",
    "password",
    "kode otp",
    "otp",
    "pin",
    "kartu anda",
    "kartu kredit",
    "verifikasi akun",
    "verify your account",
    "transfer",
    "rekening baru",
    "rahasia",
    "jangan diskusikan",
    "tidak bisa dihubungi",
    "setujui notifikasi mfa",
    "biaya administrasi",
)

URL_SHORTENER_HINTS = ("bit.ly", "tinyurl", "t.co", "bit.example", "shorturl")


@dataclass(frozen=True)
class HeuristicFinding:
    """Temuan tunggal dari mesin aturan heuristik."""

    rule_id: str
    severity: str
    weight: float
    description: str
    evidence: str = ""


@dataclass
class LLMAnalysis:
    """Hasil analisis semantik dari model LLM."""

    label: str
    confidence: float
    tactics: list[str] = field(default_factory=list)
    reasoning: str = ""
    recommended_actions: list[str] = field(default_factory=list)


@dataclass
class DetectionResult:
    """Hasil gabungan analisis heuristik dan LLM untuk satu email."""

    email_id: str
    predicted_label: str
    risk_score: float
    heuristic_score: float
    llm_score: Optional[float]
    mode: str
    findings: list[HeuristicFinding] = field(default_factory=list)
    llm_analysis: Optional[LLMAnalysis] = None
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Mengonversi hasil deteksi menjadi dictionary."""
        return asdict(self)


def _extract_domain(email_address: str) -> str:
    """Mengekstrak domain huruf kecil dari alamat email."""
    if "@" not in email_address:
        return ""
    return email_address.split("@", maxsplit=1)[1].strip().lower()


def _extract_urls(text: str) -> list[str]:
    """Menemukan semua URL HTTP/HTTPS dari isi teks."""
    return URL_PATTERN.findall(text)


def _find_keyword_matches(text: str, keywords: tuple[str, ...]) -> list[str]:
    """Mencari kata kunci yang muncul di teks tanpa duplikasi."""
    lowered = text.lower()
    return [kw for kw in keywords if kw in lowered]


class PhishingDetector:
    """Detektor email phishing yang menggabungkan heuristik statis dan LLM."""

    def __init__(self, llm_config: Optional[LLMConfig] = None) -> None:
        """Inisialisasi detektor dengan konfigurasi LLM opsional."""
        self.llm_config = llm_config or get_llm_config()
        self.client = build_openai_client(self.llm_config)

    def evaluate_heuristics(self, email: EmailSample) -> tuple[float, list[HeuristicFinding]]:
        """Menjalankan aturan heuristik pada metadata, tautan, lampiran, dan teks."""
        findings: list[HeuristicFinding] = []
        sender_domain = _extract_domain(email.sender_email)
        reply_domain = _extract_domain(email.reply_to)

        self._check_auth_headers(email, findings)
        self._check_sender_and_reply(email, sender_domain, reply_domain, findings)
        self._check_urls(email, sender_domain, findings)
        self._check_attachments(email, findings)
        self._check_social_engineering_cues(email, findings)

        total_weight = sum(item.weight for item in findings)
        normalized_score = min(1.0, round(total_weight, 4))
        return normalized_score, findings

    def _check_auth_headers(
        self, email: EmailSample, findings: list[HeuristicFinding]
    ) -> None:
        """Memeriksa hasil autentikasi SPF, DKIM, dan DMARC."""
        failed_checks = [
            f"{proto.upper()}={status}"
            for proto, status in email.auth_results.items()
            if str(status).lower() in {"fail", "softfail", "none", "permerror", "temperror"}
        ]
        if failed_checks:
            weight = 0.25 if len(failed_checks) >= 2 else 0.15
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-AUTH-01",
                    severity="high" if len(failed_checks) >= 2 else "medium",
                    weight=weight,
                    description="Autentikasi pengirim (SPF/DKIM/DMARC) gagal atau tidak tersedia.",
                    evidence=", ".join(failed_checks),
                )
            )

    def _check_sender_and_reply(
        self,
        email: EmailSample,
        sender_domain: str,
        reply_domain: str,
        findings: list[HeuristicFinding],
    ) -> None:
        """Memeriksa ketidakcocokan domain pengirim, reply-to, dan punycode."""
        if reply_domain and sender_domain and reply_domain != sender_domain:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-HEADER-01",
                    severity="high",
                    weight=0.22,
                    description="Domain Reply-To berbeda dengan domain pengirim.",
                    evidence=f"sender={sender_domain}, reply_to={reply_domain}",
                )
            )

        if "xn--" in sender_domain:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-HEADER-02",
                    severity="high",
                    weight=0.25,
                    description="Domain pengirim menggunakan punycode (potensi homoglyph).",
                    evidence=sender_domain,
                )
            )

        if sender_domain.endswith(".invalid"):
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-HEADER-03",
                    severity="low",
                    weight=0.10,
                    description="Domain pengirim menggunakan TLD simulasi/tidak valid (.invalid).",
                    evidence=sender_domain,
                )
            )

    def _check_urls(
        self, email: EmailSample, sender_domain: str, findings: list[HeuristicFinding]
    ) -> None:
        """Menganalisis URL dalam badan email untuk pola berisiko."""
        urls = _extract_urls(email.body)
        if not urls:
            return

        ip_urls: list[str] = []
        punycode_urls: list[str] = []
        insecure_http: list[str] = []
        mismatched_domains: list[str] = []

        for url in urls:
            try:
                parsed = urlparse(url)
            except ValueError:
                continue
            host = (parsed.hostname or "").lower()
            if IP_HOST_PATTERN.match(host):
                ip_urls.append(url)
            if "xn--" in host:
                punycode_urls.append(url)
            if parsed.scheme == "http":
                insecure_http.append(url)
            if sender_domain and host and host != sender_domain and not host.endswith(f".{sender_domain}"):
                mismatched_domains.append(host)
            elif any(hint in host for hint in URL_SHORTENER_HINTS):
                mismatched_domains.append(host)

        if ip_urls:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-URL-01",
                    severity="high",
                    weight=0.30,
                    description="Tautan mengarah langsung ke alamat IP mentah.",
                    evidence=", ".join(ip_urls),
                )
            )
        if punycode_urls:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-URL-02",
                    severity="high",
                    weight=0.25,
                    description="Tautan menggunakan domain punycode mencurigakan.",
                    evidence=", ".join(punycode_urls),
                )
            )
        if insecure_http:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-URL-03",
                    severity="medium",
                    weight=0.12,
                    description="Tautan menggunakan HTTP tanpa enkripsi TLS.",
                    evidence=", ".join(insecure_http),
                )
            )
        if mismatched_domains:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-URL-04",
                    severity="medium",
                    weight=0.18,
                    description="Domain tautan tidak cocok dengan domain pengirim atau memakai pemendek URL.",
                    evidence=", ".join(sorted(set(mismatched_domains))),
                )
            )

    def _check_attachments(
        self, email: EmailSample, findings: list[HeuristicFinding]
    ) -> None:
        """Memeriksa ekstensi lampiran berbahaya atau berisiko tinggi."""
        risky = [
            name
            for name in email.attachments
            if name.lower().strip().endswith(DANGEROUS_EXTENSIONS)
        ]
        if risky:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-ATTACH-01",
                    severity="high",
                    weight=0.35,
                    description="Lampiran memiliki ekstensi berisiko tinggi (eksekusi/skrip/HTML).",
                    evidence=", ".join(risky),
                )
            )

    def _check_social_engineering_cues(
        self, email: EmailSample, findings: list[HeuristicFinding]
    ) -> None:
        """Mendeteksi kata kunci urgensi dan permintaan data sensitif."""
        combined_text = f"{email.subject}\n{email.body}"
        urgency_hits = _find_keyword_matches(combined_text, URGENCY_KEYWORDS)
        sensitive_hits = _find_keyword_matches(combined_text, SENSITIVE_REQUEST_KEYWORDS)

        if urgency_hits:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-TEXT-01",
                    severity="medium",
                    weight=min(0.24, 0.08 * len(urgency_hits)),
                    description="Mengandung frasa tekanan waktu atau ancaman penonaktifan.",
                    evidence=", ".join(urgency_hits[:5]),
                )
            )

        if sensitive_hits:
            findings.append(
                HeuristicFinding(
                    rule_id="HEUR-TEXT-02",
                    severity="high",
                    weight=min(0.32, 0.12 * len(sensitive_hits)),
                    description="Meminta kredensial, OTP, pembayaran, atau kerahasiaan tidak wajar.",
                    evidence=", ".join(sensitive_hits[:5]),
                )
            )

    @staticmethod
    def _validate_llm_payload(payload: dict[str, Any]) -> LLMAnalysis:
        """Memvalidasi skema output JSON dari analisis LLM."""
        raw_label = payload.get("label")
        if not isinstance(raw_label, str):
            raise ValueError("Field 'label' harus berupa string.")
        normalized_label = raw_label.strip().lower()
        if normalized_label not in {"phishing", "suspicious", "legitimate"}:
            raise ValueError("Field 'label' tidak valid.")

        raw_confidence = payload.get("confidence")
        if isinstance(raw_confidence, bool) or not isinstance(raw_confidence, (int, float)):
            raise ValueError("Field 'confidence' harus berupa angka.")
        confidence = float(raw_confidence)
        if not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
            raise ValueError("Field 'confidence' harus berada di rentang 0.0 hingga 1.0.")

        tactics_raw = payload.get("tactics", [])
        if not isinstance(tactics_raw, list) or not all(
            isinstance(item, str) for item in tactics_raw
        ):
            raise ValueError("Field 'tactics' harus berupa list string.")

        actions_raw = payload.get("recommended_actions", [])
        if not isinstance(actions_raw, list) or not all(
            isinstance(item, str) for item in actions_raw
        ):
            raise ValueError("Field 'recommended_actions' harus berupa list string.")

        reasoning_raw = payload.get("reasoning", "")
        if not isinstance(reasoning_raw, str):
            raise ValueError("Field 'reasoning' harus berupa string.")

        return LLMAnalysis(
            label=normalized_label,
            confidence=confidence,
            tactics=[item.strip() for item in tactics_raw if item.strip()],
            reasoning=reasoning_raw.strip(),
            recommended_actions=[item.strip() for item in actions_raw if item.strip()],
        )

    def analyze_with_llm(self, email: EmailSample) -> Optional[LLMAnalysis]:
        """Menganalisis konteks rekayasa sosial email menggunakan LLM jika tersedia."""
        if self.client is None:
            return None

        system_prompt = (
            "Anda adalah analis keamanan email defensif (SOC Analyst). "
            "Evaluasi email berikut untuk mendeteksi indikasi phishing atau rekayasa sosial. "
            "Balas HANYA dalam JSON valid dengan kunci: "
            "label ('phishing' | 'suspicious' | 'legitimate'), "
            "confidence (angka 0.0-1.0), "
            "tactics (daftar string singkat taktik social engineering), "
            "reasoning (penjelasan singkat bahasa Indonesia), "
            "recommended_actions (daftar langkah defensif)."
        )
        user_payload = {
            "subject": email.subject,
            "sender_name": email.sender_name,
            "sender_email": email.sender_email,
            "reply_to": email.reply_to,
            "auth_results": email.auth_results,
            "attachments": email.attachments,
            "body": email.body,
        }

        try:
            response = self.client.chat.completions.create(
                model=self.llm_config.model,
                temperature=0.1,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
                ],
            )
            content = response.choices[0].message.content or ""
            parsed = parse_json_object(content)
            if parsed is None:
                return None
            return self._validate_llm_payload(parsed)
        except Exception:
            return None

    def analyze(self, email: EmailSample, use_llm: bool = True) -> DetectionResult:
        """Menjalankan deteksi hibrida (heuristik + opsional LLM) dan mengembalikan keputusan."""
        heuristic_score, findings = self.evaluate_heuristics(email)
        llm_result = self.analyze_with_llm(email) if use_llm else None

        llm_score: Optional[float] = None
        if llm_result is not None:
            if llm_result.label == "phishing":
                llm_score = llm_result.confidence
            elif llm_result.label == "suspicious":
                llm_score = 0.4 + (0.3 * llm_result.confidence)
            else:
                llm_score = max(0.0, 1.0 - llm_result.confidence)

            risk_score = round((0.45 * heuristic_score) + (0.55 * llm_score), 4)
            mode = "hybrid_llm_heuristic"
        else:
            risk_score = heuristic_score
            mode = "heuristic_only"

        if risk_score >= 0.60:
            predicted_label = "phishing"
        elif risk_score >= 0.35:
            predicted_label = "suspicious"
        else:
            predicted_label = "legitimate"

        recommendations = self._build_recommendations(predicted_label, findings, llm_result)
        return DetectionResult(
            email_id=email.id,
            predicted_label=predicted_label,
            risk_score=risk_score,
            heuristic_score=heuristic_score,
            llm_score=round(llm_score, 4) if llm_score is not None else None,
            mode=mode,
            findings=findings,
            llm_analysis=llm_result,
            recommendations=recommendations,
        )

    def _build_recommendations(
        self,
        predicted_label: str,
        findings: list[HeuristicFinding],
        llm_result: Optional[LLMAnalysis],
    ) -> list[str]:
        """Menyusun rekomendasi mitigasi defensif berdasarkan temuan."""
        if predicted_label == "legitimate" and not findings:
            return ["Email tampak aman, namun tetap terapkan verifikasi wajar terhadap tautan."]

        actions: list[str] = [
            "Jangan mengklik tautan atau membuka lampiran sebelum memverifikasi pengirim melalui kanal resmi terpisah.",
            "Jangan pernah membagikan kata sandi, kode OTP, atau menyetujui prompt MFA yang tidak Anda inisiasi.",
        ]
        rule_ids = {finding.rule_id for finding in findings}
        if "HEUR-ATTACH-01" in rule_ids:
            actions.append("Karantina email dan pindai lampiran di lingkungan sandbox sebelum interaksi apa pun.")
        if "HEUR-AUTH-01" in rule_ids:
            actions.append("Laporkan ke tim SOC/IT untuk memeriksa kebijakan SPF, DKIM, dan DMARC domain pengirim.")
        if llm_result and llm_result.recommended_actions:
            for item in llm_result.recommended_actions:
                if item not in actions:
                    actions.append(item)
        return actions
