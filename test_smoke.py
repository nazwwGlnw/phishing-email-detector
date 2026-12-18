"""Smoke test untuk CLI (analyze, generate, evaluate) dan validasi skema LLM."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import app
from src import EmailSample, LLMConfig
from src.detector import PhishingDetector
from src.generator import SUPPORTED_CATEGORIES, PhishingScenarioGenerator


class _StubCompletions:
    """Stub minimal untuk mensimulasikan chat.completions.create."""

    def __init__(self, content: str) -> None:
        self._content = content

    def create(self, **_: object) -> SimpleNamespace:
        message = SimpleNamespace(content=self._content)
        choice = SimpleNamespace(message=message)
        return SimpleNamespace(choices=[choice])


class _StubOpenAIClient:
    """Stub klien OpenAI untuk pengujian offline."""

    def __init__(self, content: str) -> None:
        self.chat = SimpleNamespace(completions=_StubCompletions(content))


def _run_cli(argv: list[str]) -> tuple[int, str]:
    """Menjalankan CLI app.main dan menangkap stdout."""
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        exit_code = app.main(argv)
    return exit_code, buffer.getvalue()


class SmokeCLITests(unittest.TestCase):
    """Menguji subperintah CLI app.py dalam mode --no-llm."""

    def test_analyze_dataset_sample_no_llm(self) -> None:
        """Subperintah analyze --no-llm menghasilkan JSON valid untuk sampel dataset."""
        code_safe, out_safe = _run_cli(
            ["analyze", "--id", "sim-001", "--no-llm", "--json"]
        )
        self.assertEqual(code_safe, 0)
        safe_data = json.loads(out_safe)
        self.assertEqual(safe_data["mode"], "heuristic_only")
        self.assertEqual(safe_data["predicted_label"], "legitimate")

        code_phish, out_phish = _run_cli(
            ["analyze", "--id", "sim-007", "--no-llm", "--json"]
        )
        self.assertEqual(code_phish, 0)
        phish_data = json.loads(out_phish)
        self.assertEqual(phish_data["mode"], "heuristic_only")
        self.assertEqual(phish_data["predicted_label"], "phishing")

    def test_analyze_inline_input_no_llm(self) -> None:
        """Subperintah analyze mendukung input inline tanpa LLM."""
        code, out = _run_cli(
            [
                "analyze",
                "--subject",
                "URGENT: Verify your account",
                "--sender",
                "help@portal.invalid",
                "--reply-to",
                "collect@other.invalid",
                "--body",
                "Masukkan kata sandi dan kode OTP segera di http://192.0.2.5/login",
                "--no-llm",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["mode"], "heuristic_only")
        self.assertEqual(data["predicted_label"], "phishing")
        self.assertGreaterEqual(data["risk_score"], 0.60)

    def test_generate_offline_templates_no_llm(self) -> None:
        """Subperintah generate --no-llm selalu memakai [SIMULASI] dan domain aman."""
        for category in SUPPORTED_CATEGORIES:
            code, out = _run_cli(
                ["generate", "--category", category, "--no-llm", "--json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["source"], "template")
            self.assertTrue(payload["email"]["subject"].startswith("[SIMULASI]"))
            sender_domain = payload["email"]["sender_email"].split("@")[1]
            self.assertTrue(
                sender_domain.endswith(".invalid")
                or sender_domain.endswith(".example.com")
                or sender_domain.endswith(".example.org")
            )

    def test_evaluate_dataset_no_llm(self) -> None:
        """Subperintah evaluate --no-llm mengevaluasi seluruh 18 sampel dataset."""
        code, out = _run_cli(["evaluate", "--no-llm", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["mode"], "heuristic_only")
        self.assertEqual(report["total"], 18)
        self.assertGreaterEqual(report["accuracy"], 0.9)
        self.assertEqual(len(report["samples"]), 18)


class LLMSchemaAndFallbackTests(unittest.TestCase):
    """Menguji validasi skema LLM serta fallback aman saat output tidak valid."""

    def test_empty_api_key_falls_back_safely(self) -> None:
        """API key kosong atau placeholder tidak memecah detector maupun generator."""
        config = LLMConfig(
            api_key="your_api_key_here",
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
        )
        detector = PhishingDetector(llm_config=config)
        generator = PhishingScenarioGenerator(llm_config=config)

        sample = EmailSample(
            id="t-1",
            subject="Meeting tomorrow",
            sender_name="Colleague",
            sender_email="colleague@corp.example.com",
            body="See you at 10 AM.",
        )
        result = detector.analyze(sample, use_llm=True)
        self.assertEqual(result.mode, "heuristic_only")
        self.assertIsNone(result.llm_analysis)

        scenario = generator.generate(category="credential_harvesting", use_llm=True)
        self.assertEqual(scenario.source, "template")
        self.assertTrue(scenario.email.subject.startswith("[SIMULASI]"))

    def test_detector_rejects_invalid_json_and_bad_schema(self) -> None:
        """Detector fallback ke heuristic_only jika LLM mengembalikan JSON/skema rusak."""
        sample = EmailSample(
            id="t-2",
            subject="Monthly Update",
            sender_name="Team",
            sender_email="team@corp.example.com",
            body="Everything is on track.",
        )
        bad_payloads = [
            "bukan json sama sekali",
            json.dumps({"label": "unknown", "confidence": 0.9}),
            json.dumps({"label": "phishing", "confidence": True, "tactics": []}),
            json.dumps({"label": "phishing", "confidence": 0.8, "tactics": "urgency"}),
        ]
        for raw_payload in bad_payloads:
            detector = PhishingDetector(
                llm_config=LLMConfig(api_key=None, base_url="https://api.openai.com/v1", model="test")
            )
            detector.client = _StubOpenAIClient(raw_payload)
            result = detector.analyze(sample, use_llm=True)
            self.assertEqual(result.mode, "heuristic_only")
            self.assertIsNone(result.llm_analysis)

    def test_detector_accepts_valid_fenced_llm_json(self) -> None:
        """Detector memvalidasi JSON LLM yang valid termasuk jika dibungkus blok markdown."""
        fenced_json = """```json
{
  "label": "suspicious",
  "confidence": 0.75,
  "tactics": ["authority", "urgency"],
  "reasoning": "Meminta tindakan mendesak tanpa verifikasi.",
  "recommended_actions": ["Verifikasi lewat telepon internal."]
}
```"""
        detector = PhishingDetector(
            llm_config=LLMConfig(api_key=None, base_url="https://api.openai.com/v1", model="test")
        )
        detector.client = _StubOpenAIClient(fenced_json)
        sample = EmailSample(
            id="t-3",
            subject="Quick check",
            sender_name="Mgr",
            sender_email="mgr@corp.example.com",
            body="Please confirm.",
        )
        result = detector.analyze(sample, use_llm=True)
        self.assertEqual(result.mode, "hybrid_llm_heuristic")
        self.assertIsNotNone(result.llm_analysis)
        assert result.llm_analysis is not None
        self.assertEqual(result.llm_analysis.label, "suspicious")
        self.assertEqual(result.llm_analysis.tactics, ["authority", "urgency"])

    def test_generator_rejects_unsafe_domain_or_invalid_schema_and_falls_back(self) -> None:
        """Generator menolak domain non-placeholder atau skema rusak dan fallback ke template."""
        unsafe_domain_json = json.dumps(
            {
                "label": "phishing",
                "subject": "Verifikasi Akun",
                "sender_name": "IT Support",
                "sender_email": "support@real-company.com",
                "reply_to": "support@real-company.com",
                "auth_results": {"spf": "fail"},
                "attachments": [],
                "body": "Klik https://evil-real-site.com/login",
                "red_flags": ["Domain tidak resmi."],
            }
        )
        bad_types_json = json.dumps(
            {
                "label": "phishing",
                "subject": "[SIMULASI] Tes",
                "sender_name": "IT",
                "sender_email": "it@sim.example.invalid",
                "body": "Isi simulasi",
                "red_flags": "seharusnya list bukan string",
            }
        )
        for raw_payload in ("invalid json", unsafe_domain_json, bad_types_json):
            generator = PhishingScenarioGenerator(
                llm_config=LLMConfig(api_key=None, base_url="https://api.openai.com/v1", model="test")
            )
            generator.client = _StubOpenAIClient(raw_payload)
            scenario = generator.generate(category="credential_harvesting", use_llm=True)
            self.assertEqual(scenario.source, "template")
            self.assertTrue(scenario.email.subject.startswith("[SIMULASI]"))

    def test_generator_accepts_valid_llm_json_and_enforces_simulasi_prefix(self) -> None:
        """Generator menerima payload LLM valid dan menambahkan awalan [SIMULASI]."""
        valid_json = json.dumps(
            {
                "label": "phishing",
                "subject": "Pembaruan Kata Sandi Portal",
                "sender_name": "Helpdesk Simulasi",
                "sender_email": "helpdesk@training.example.invalid",
                "reply_to": "collect@audit.example.invalid",
                "auth_results": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
                "attachments": [],
                "body": "Silakan tinjau simulasi di https://portal.example.invalid/check",
                "educational_notes": "Contoh pelatihan.",
                "red_flags": ["Domain .invalid dan reply-to berbeda."],
            }
        )
        with patch("src.generator.build_openai_client", return_value=_StubOpenAIClient(valid_json)):
            generator = PhishingScenarioGenerator(
                llm_config=LLMConfig(api_key="sk-test", base_url="https://api.openai.com/v1", model="test")
            )
        scenario = generator.generate(category="credential_harvesting", use_llm=True)
        self.assertEqual(scenario.source, "llm")
        self.assertTrue(scenario.email.subject.startswith("[SIMULASI] "))


if __name__ == "__main__":
    unittest.main()
