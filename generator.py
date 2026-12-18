"""Generator skenario email sintetis untuk edukasi dan pengujian detektor."""

from __future__ import annotations

import re
import uuid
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

SAFETY_DISCLAIMER = (
    "SIMULASI EDUKATIF: Dihasilkan hanya untuk pelatihan kesadaran keamanan "
    "dan pengujian detektor defensif menggunakan domain placeholder (.invalid/.example)."
)

SUPPORTED_CATEGORIES = (
    "credential_harvesting",
    "bec_executive_impersonation",
    "mfa_fatigue",
    "malicious_attachment_lure",
    "delivery_lure",
    "legitimate",
)

_URL_PATTERN = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_SAFE_DOMAINS = ("example.com", "example.org", "example.net")
_SAFE_TEST_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")
_VALID_LABELS = {"phishing", "legitimate"}
_VALID_AUTH_KEYS = {"spf", "dkim", "dmarc"}


@dataclass
class GeneratedScenario:
    """Keluaran skenario simulasi email beserta indikator edukatifnya."""

    email: EmailSample
    red_flags: list[str] = field(default_factory=list)
    source: str = "template"
    safety_disclaimer: str = SAFETY_DISCLAIMER

    def to_dict(self) -> dict[str, Any]:
        """Mengonversi skenario menjadi dictionary JSON-serializable."""
        return asdict(self)


def _is_safe_placeholder_host(host: str) -> bool:
    """Memastikan host hanya memakai domain placeholder aman atau IP dokumentasi RFC 5737."""
    normalized = host.strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized == "invalid" or normalized.endswith(".invalid"):
        return True
    if any(
        normalized == domain or normalized.endswith(f".{domain}")
        for domain in _SAFE_DOMAINS
    ):
        return True
    return any(normalized.startswith(prefix) for prefix in _SAFE_TEST_IP_PREFIXES)


def _extract_email_host(address: str) -> str:
    """Mengekstrak domain dari alamat email apabila valid."""
    if "@" not in address:
        return ""
    local, domain = address.rsplit("@", maxsplit=1)
    if not local.strip() or not domain.strip():
        return ""
    return domain.strip().lower()


def _validate_string_list(value: Any, field_name: str) -> list[str]:
    """Memvalidasi bahwa nilai adalah list berisi string."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Field '{field_name}' harus berupa list string.")
    return [item.strip() for item in value if item.strip()]


def validate_llm_scenario_payload(
    payload: dict[str, Any], expected_category: str
) -> tuple[EmailSample, list[str]]:
    """Memvalidasi skema dan batasan defensif output JSON dari LLM generator."""
    required_fields = (
        "label",
        "subject",
        "sender_name",
        "sender_email",
        "body",
        "red_flags",
    )
    for key in required_fields:
        if key not in payload:
            raise ValueError(f"Field wajib '{key}' tidak ditemukan.")

    label = payload["label"]
    if not isinstance(label, str) or label.strip().lower() not in _VALID_LABELS:
        raise ValueError("Field 'label' harus bernilai 'phishing' atau 'legitimate'.")
    normalized_label = label.strip().lower()

    subject = payload["subject"]
    sender_name = payload["sender_name"]
    sender_email = payload["sender_email"]
    body = payload["body"]
    for name, val in (
        ("subject", subject),
        ("sender_name", sender_name),
        ("sender_email", sender_email),
        ("body", body),
    ):
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Field '{name}' harus berupa string tidak kosong.")

    sender_host = _extract_email_host(sender_email)
    if not _is_safe_placeholder_host(sender_host):
        raise ValueError("Domain sender_email wajib menggunakan domain placeholder aman.")

    reply_to_raw = payload.get("reply_to", sender_email)
    if not isinstance(reply_to_raw, str):
        raise ValueError("Field 'reply_to' harus berupa string.")
    reply_to = reply_to_raw.strip() or sender_email.strip()
    if not _is_safe_placeholder_host(_extract_email_host(reply_to)):
        raise ValueError("Domain reply_to wajib menggunakan domain placeholder aman.")

    for url in _URL_PATTERN.findall(body):
        try:
            url_host = urlparse(url).hostname or ""
        except ValueError as exc:
            raise ValueError("URL pada body tidak valid.") from exc
        if not _is_safe_placeholder_host(url_host):
            raise ValueError("Seluruh tautan simulasi wajib memakai domain placeholder aman.")

    auth_raw = payload.get("auth_results", {})
    if not isinstance(auth_raw, dict):
        raise ValueError("Field 'auth_results' harus berupa object/dict.")
    auth_results: dict[str, str] = {}
    for proto, status in auth_raw.items():
        if not isinstance(proto, str) or not isinstance(status, str):
            raise ValueError("Isi 'auth_results' harus pasangan string.")
        proto_key = proto.strip().lower()
        if proto_key in _VALID_AUTH_KEYS:
            auth_results[proto_key] = status.strip().lower()
    if not auth_results:
        auth_results = (
            {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
            if normalized_label == "legitimate"
            else {"spf": "fail", "dkim": "none", "dmarc": "fail"}
        )

    attachments = _validate_string_list(payload.get("attachments", []), "attachments")
    red_flags = _validate_string_list(payload["red_flags"], "red_flags")
    if normalized_label == "phishing" and not red_flags:
        raise ValueError("Skenario phishing wajib menyertakan minimal satu red_flag edukatif.")

    educational_notes_raw = payload.get("educational_notes", "")
    if not isinstance(educational_notes_raw, str):
        raise ValueError("Field 'educational_notes' harus berupa string.")

    clean_subject = subject.strip()
    if not clean_subject.upper().startswith("[SIMULASI]"):
        clean_subject = f"[SIMULASI] {clean_subject}"

    email = EmailSample(
        id=f"gen-{uuid.uuid4().hex[:8]}",
        subject=clean_subject,
        sender_name=sender_name.strip(),
        sender_email=sender_email.strip(),
        reply_to=reply_to,
        auth_results=auth_results,
        attachments=attachments,
        body=body.strip(),
        label=normalized_label,
        category=expected_category,
        educational_notes=educational_notes_raw.strip() or "; ".join(red_flags),
    )
    return email, red_flags


_OFFLINE_TEMPLATES: dict[str, dict[str, Any]] = {
    "credential_harvesting": {
        "label": "phishing",
        "subject": "[SIMULASI] Peringatan Batas Kuota Kotak Masuk - Verifikasi Segera",
        "sender_name": "Admin Mail Server",
        "sender_email": "postmaster@mail-quota-alert.invalid",
        "reply_to": "collect@external-helpdesk.invalid",
        "auth_results": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
        "attachments": [],
        "body": (
            "Pengguna Yth.,\n\n"
            "Kapasitas kotak masuk Anda mencapai 99%. Akun akan dinonaktifkan dalam 2 jam "
            "apabila Anda tidak melakukan konfirmasi kata sandi dan kode OTP.\n\n"
            "Tautan simulasi: https://portal-reset.example.invalid/login\n\n"
            "Admin Sistem"
        ),
        "red_flags": [
            "Menggunakan domain simulasi tidak resmi (.invalid) dan gagal autentikasi SPF/DKIM/DMARC.",
            "Ketidaksesuaian antara domain pengirim dan Reply-To.",
            "Tekanan waktu mendesak (2 jam) untuk memancing input kata sandi dan OTP.",
        ],
    },
    "bec_executive_impersonation": {
        "label": "phishing",
        "subject": "[SIMULASI] Arahan Pembayaran Vendor Mendesak",
        "sender_name": "Direktur Keuangan",
        "sender_email": "finance.director.urgent@mail-relay.invalid",
        "reply_to": "finance.director.urgent@mail-relay.invalid",
        "auth_results": {"spf": "softfail", "dkim": "fail", "dmarc": "fail"},
        "attachments": [],
        "body": (
            "Halo,\n\n"
            "Saya masih berada di luar kantor dan tidak bisa menerima panggilan telepon. "
            "Mohon segera proses transfer pembayaran faktur ke rekening baru sebelum jam 16.00. "
            "Harap jaga kerahasiaan ini dan jangan diskusikan dengan rekan lain.\n\n"
            "Terima kasih."
        ),
        "red_flags": [
            "Penyamaran figur otoritas menggunakan alamat email eksternal non-korporat.",
            "Melarang konfirmasi lewat telepon (menghindari verifikasi out-of-band).",
            "Mendesak transfer dana dengan klaim kerahasiaan.",
        ],
    },
    "mfa_fatigue": {
        "label": "phishing",
        "subject": "[SIMULASI] Sinkronisasi Token MFA Diperlukan",
        "sender_name": "SSO Operations",
        "sender_email": "sso-ops@corp.xn--p1ai.invalid",
        "reply_to": "sso-ops@corp.xn--p1ai.invalid",
        "auth_results": {"spf": "none", "dkim": "none", "dmarc": "fail"},
        "attachments": [],
        "body": (
            "Halo,\n\n"
            "Sistem mendeteksi sinkronisasi token tertunda. Silakan akses portal sementara "
            "di http://192.0.2.10/mfa-sync dan setujui notifikasi MFA di perangkat Anda "
            "agar akses tidak dicabut.\n\nTim SSO"
        ),
        "red_flags": [
            "Domain pengirim mengandung punycode (xn--).",
            "Tautan memakai alamat IP mentah dan protokol HTTP tanpa TLS.",
            "Meminta persetujuan MFA yang tidak diinisiasi oleh pengguna.",
        ],
    },
    "malicious_attachment_lure": {
        "label": "phishing",
        "subject": "[SIMULASI] Lampiran Slip Perubahan Kontrak Kerja",
        "sender_name": "HR Portal",
        "sender_email": "hr-update@docs-portal.invalid",
        "reply_to": "hr-update@docs-portal.invalid",
        "auth_results": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
        "attachments": ["Rincian_Kontrak.html", "Dokumen_Viewer.exe"],
        "body": (
            "Yth. Karyawan,\n\n"
            "Terdapat pembaruan klausul yang wajib ditinjau hari ini. "
            "Buka lampiran Dokumen_Viewer.exe atau Rincian_Kontrak.html untuk membaca detailnya."
        ),
        "red_flags": [
            "Melampirkan berkas eksekusi (.exe) dan HTML yang berisiko malware/credential lure.",
            "Autentikasi SPF/DKIM/DMARC tidak valid.",
        ],
    },
    "delivery_lure": {
        "label": "phishing",
        "subject": "[SIMULASI] Konfirmasi Alamat Pengiriman Paket Tertahan",
        "sender_name": "Ekspedisi Nasional",
        "sender_email": "info@parcel-notice.invalid",
        "reply_to": "refund@pay-collect.invalid",
        "auth_results": {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
        "attachments": [],
        "body": (
            "Paket Anda ditahan di gudang transit karena kekurangan biaya administrasi. "
            "Selesaikan pembayaran dalam 12 jam melalui https://bit.example.invalid/paket "
            "dan masukkan detail kartu Anda."
        ),
        "red_flags": [
            "Meminta detail kartu pembayaran via tautan pemendek/eksternal.",
            "Reply-To berbeda dari alamat pengirim.",
            "Memanfaatkan rasa panik kehilangan paket.",
        ],
    },
    "legitimate": {
        "label": "legitimate",
        "subject": "[SIMULASI] Jadwal Pemeliharaan Terjadwal Sistem Internal",
        "sender_name": "Tim Infrastruktur TI",
        "sender_email": "infra@corp.example.com",
        "reply_to": "infra@corp.example.com",
        "auth_results": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        "attachments": [],
        "body": (
            "Halo Tim,\n\n"
            "Akan dilakukan pemeliharaan server internal pada hari Sabtu pukul 22.00-23.00 WIB. "
            "Tidak ada tindakan yang diperlukan dari pengguna dan kami tidak pernah meminta kata sandi.\n\n"
            "Salam,\nTim Infrastruktur TI"
        ),
        "red_flags": [],
    },
}


class PhishingScenarioGenerator:
    """Generator skenario simulasi email sintetis berbasis LLM dan template offline."""

    def __init__(self, llm_config: Optional[LLMConfig] = None) -> None:
        """Inisialisasi generator dengan konfigurasi LLM opsional."""
        self.llm_config = llm_config or get_llm_config()
        self.client = build_openai_client(self.llm_config)

    def generate(
        self,
        category: str = "credential_harvesting",
        difficulty: str = "medium",
        use_llm: bool = True,
    ) -> GeneratedScenario:
        """Menghasilkan satu skenario simulasi email edukatif sintetis."""
        normalized_category = (
            category if category in _OFFLINE_TEMPLATES else "credential_harvesting"
        )

        if use_llm and self.client is not None:
            llm_scenario = self._generate_with_llm(normalized_category, difficulty)
            if llm_scenario is not None:
                return llm_scenario

        return self._generate_from_template(normalized_category)

    def _generate_with_llm(
        self, category: str, difficulty: str
    ) -> Optional[GeneratedScenario]:
        """Menghasilkan skenario sintetis aman dengan validasi skema ketat."""
        if self.client is None:
            return None

        system_prompt = (
            "Anda adalah instruktur pelatihan keamanan siber defensif. "
            "Buatlah SATU contoh skenario simulasi email sintetis berbahasa Indonesia "
            "untuk edukasi kesadaran phishing dan pengujian detektor.\n"
            "ATURAN KEAMANAN WAJIB:\n"
            "1. Gunakan HANYA domain placeholder aman seperti example.com, example.org, atau *.invalid.\n"
            "2. JANGAN gunakan merek nyata, tautan berbahaya nyata, atau data pribadi nyata.\n"
            "3. Tandai subjek dengan awalan '[SIMULASI] '.\n"
            "4. Balas HANYA JSON valid dengan kunci: "
            "label ('phishing' atau 'legitimate'), subject, sender_name, sender_email, "
            "reply_to, auth_results (dict spf/dkim/dmarc), attachments (list), body, "
            "educational_notes (string), red_flags (list string)."
        )
        user_prompt = (
            f"Buat skenario kategori '{category}' dengan tingkat kesulitan '{difficulty}'."
        )

        try:
            response = self.client.chat.completions.create(
                model=self.llm_config.model,
                temperature=0.6,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
            content = response.choices[0].message.content or ""
            raw = parse_json_object(content)
            if raw is None:
                return None
            email, red_flags = validate_llm_scenario_payload(raw, category)
            return GeneratedScenario(email=email, red_flags=red_flags, source="llm")
        except Exception:
            return None

    def _generate_from_template(self, category: str) -> GeneratedScenario:
        """Menghasilkan skenario sintetis dari template offline bawaan."""
        template = _OFFLINE_TEMPLATES[category]
        sample_id = f"tpl-{uuid.uuid4().hex[:8]}"
        red_flags = list(template["red_flags"])
        email = EmailSample(
            id=sample_id,
            subject=template["subject"],
            sender_name=template["sender_name"],
            sender_email=template["sender_email"],
            reply_to=template["reply_to"],
            auth_results=dict(template["auth_results"]),
            attachments=list(template["attachments"]),
            body=template["body"],
            label=template["label"],
            category=category,
            educational_notes="; ".join(red_flags) if red_flags else "Contoh email sah untuk baseline.",
        )
        return GeneratedScenario(email=email, red_flags=red_flags, source="template")
