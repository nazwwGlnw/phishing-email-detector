"""Paket inti phishing-lab untuk simulasi edukatif dan deteksi defensif email."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any, Optional


def parse_json_object(raw_text: str) -> Optional[dict[str, Any]]:
    """Mem-parse teks JSON (termasuk blok kode markdown) menjadi dictionary."""
    if not isinstance(raw_text, str):
        return None
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    if not cleaned:
        return None
    try:
        parsed = json.loads(cleaned)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def load_environment() -> None:
    """Memuat environment variable dari berkas .env jika python-dotenv tersedia."""
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:
        pass


@dataclass(frozen=True)
class LLMConfig:
    """Konfigurasi klien LLM yang dibaca dari environment variable."""

    api_key: Optional[str]
    base_url: str
    model: str

    @property
    def is_configured(self) -> bool:
        """Mengembalikan True apabila API key valid telah dikonfigurasi."""
        if not self.api_key:
            return False
        placeholder_values = {"your_api_key_here", "changeme", "none", "null"}
        return self.api_key.strip().lower() not in placeholder_values


def get_llm_config() -> LLMConfig:
    """Membaca konfigurasi LLM dari environment variable."""
    load_environment()
    api_key = os.getenv("OPENAI_API_KEY") or os.getenv("LLM_API_KEY")
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    model = os.getenv("LLM_MODEL", "gpt-4o-mini")
    return LLMConfig(api_key=api_key, base_url=base_url, model=model)


def build_openai_client(config: Optional[LLMConfig] = None) -> Optional[Any]:
    """Membangun instance klien OpenAI jika API key dan pustaka tersedia."""
    resolved = config or get_llm_config()
    if not resolved.is_configured:
        return None
    try:
        from openai import OpenAI

        return OpenAI(api_key=resolved.api_key, base_url=resolved.base_url)
    except ImportError:
        return None


@dataclass
class EmailSample:
    """Representasi data email untuk simulasi edukatif dan analisis deteksi."""

    id: str
    subject: str
    sender_name: str
    sender_email: str
    body: str
    reply_to: str = ""
    auth_results: dict[str, str] = field(default_factory=dict)
    attachments: list[str] = field(default_factory=list)
    label: Optional[str] = None
    category: str = "general"
    educational_notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Mengonversi EmailSample menjadi dictionary JSON-serializable."""
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> EmailSample:
        """Membuat EmailSample dari dictionary."""
        return cls(
            id=str(payload.get("id", "unknown")),
            subject=str(payload.get("subject", "")),
            sender_name=str(payload.get("sender_name", "")),
            sender_email=str(payload.get("sender_email", "")),
            body=str(payload.get("body", "")),
            reply_to=str(payload.get("reply_to", "")),
            auth_results=dict(payload.get("auth_results") or {}),
            attachments=[str(item) for item in (payload.get("attachments") or [])],
            label=payload.get("label"),
            category=str(payload.get("category", "general")),
            educational_notes=str(payload.get("educational_notes", "")),
        )
