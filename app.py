"""Titik masuk CLI untuk simulasi edukatif dan analisis defensif phishing-lab."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from src import EmailSample
from src.detector import DetectionResult, PhishingDetector
from src.evaluator import evaluate_detector, format_evaluation_report, load_dataset
from src.generator import SUPPORTED_CATEGORIES, PhishingScenarioGenerator

DEFAULT_DATASET = Path(__file__).parent / "data" / "sample_emails.json"


def _print_detection_result(result: DetectionResult) -> None:
    """Mencetak hasil analisis deteksi email dalam format teks ringkas."""
    print(f"=== Hasil Deteksi ({result.email_id}) ===")
    print(f"Mode            : {result.mode}")
    print(f"Prediksi        : {result.predicted_label.upper()}")
    print(f"Skor Risiko     : {result.risk_score:.2f} (Heuristik={result.heuristic_score:.2f}, LLM={result.llm_score})")

    if result.findings:
        print("\nTemuan Heuristik:")
        for finding in result.findings:
            print(f"- [{finding.rule_id} | {finding.severity}] {finding.description}")
            if finding.evidence:
                print(f"  Bukti: {finding.evidence}")
    else:
        print("\nTemuan Heuristik: Tidak ada indikator mencurigakan.")

    if result.llm_analysis:
        print("\nAnalisis Semantik LLM:")
        print(f"- Label LLM : {result.llm_analysis.label} (confidence={result.llm_analysis.confidence:.2f})")
        if result.llm_analysis.tactics:
            print(f"- Taktik    : {', '.join(result.llm_analysis.tactics)}")
        if result.llm_analysis.reasoning:
            print(f"- Alasan    : {result.llm_analysis.reasoning}")

    if result.recommendations:
        print("\nRekomendasi Defensif:")
        for action in result.recommendations:
            print(f"- {action}")


def _handle_analyze(args: argparse.Namespace) -> int:
    """Menangani subperintah analyze."""
    detector = PhishingDetector()

    if args.subject or args.body or args.sender:
        sample = EmailSample(
            id="cli-input",
            subject=args.subject or "",
            sender_name=args.sender_name or "",
            sender_email=args.sender or "",
            reply_to=args.reply_to or "",
            body=args.body or "",
        )
    else:
        samples = load_dataset(args.dataset)
        target_id = args.id or (samples[0].id if samples else None)
        sample = next((item for item in samples if item.id == target_id), None)
        if sample is None:
            print(f"Sampel dengan id '{target_id}' tidak ditemukan.", file=sys.stderr)
            return 1

    result = detector.analyze(sample, use_llm=not args.no_llm)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        _print_detection_result(result)
    return 0


def _handle_generate(args: argparse.Namespace) -> int:
    """Menangani subperintah generate untuk skenario edukatif sintetis."""
    generator = PhishingScenarioGenerator()
    scenario = generator.generate(
        category=args.category,
        difficulty=args.difficulty,
        use_llm=not args.no_llm,
    )

    if args.save:
        output_path = Path(args.save)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            json.dump(scenario.to_dict(), handle, indent=2, ensure_ascii=False)

    if args.json:
        print(json.dumps(scenario.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"=== Skenario Simulasi ({scenario.source}) ===")
        print(scenario.safety_disclaimer)
        print(f"ID       : {scenario.email.id}")
        print(f"Kategori : {scenario.email.category} | Label: {scenario.email.label}")
        print(f"Pengirim : {scenario.email.sender_name} <{scenario.email.sender_email}>")
        print(f"Subjek   : {scenario.email.subject}")
        print("\nIsi Email:")
        print(scenario.email.body)
        if scenario.red_flags:
            print("\nIndikator Red Flag (Edukasi):")
            for flag in scenario.red_flags:
                print(f"- {flag}")
    return 0


def _handle_evaluate(args: argparse.Namespace) -> int:
    """Menangani subperintah evaluate."""
    samples = load_dataset(args.dataset)
    detector = PhishingDetector()
    use_llm = bool(args.use_llm and not args.no_llm)
    report = evaluate_detector(
        samples=samples,
        detector=detector,
        use_llm=use_llm,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_evaluation_report(report))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Membangun parser argumen CLI."""
    parser = argparse.ArgumentParser(
        prog="phishing-lab",
        description="Simulasi edukatif dan analisis defensif keamanan email (tanpa pengiriman email).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="Analisis satu email (dataset atau input langsung).")
    analyze_parser.add_argument("--dataset", default=str(DEFAULT_DATASET), help="Path berkas dataset JSON.")
    analyze_parser.add_argument("--id", help="ID sampel email di dataset.")
    analyze_parser.add_argument("--subject", help="Subjek email untuk analisis langsung.")
    analyze_parser.add_argument("--sender", help="Alamat email pengirim untuk analisis langsung.")
    analyze_parser.add_argument("--sender-name", default="", help="Nama tampilan pengirim.")
    analyze_parser.add_argument("--reply-to", default="", help="Alamat Reply-To.")
    analyze_parser.add_argument("--body", help="Isi teks email untuk analisis langsung.")
    analyze_parser.add_argument("--no-llm", action="store_true", help="Gunakan aturan heuristik saja.")
    analyze_parser.add_argument("--json", action="store_true", help="Tampilkan keluaran JSON.")
    analyze_parser.set_defaults(func=_handle_analyze)

    generate_parser = subparsers.add_parser("generate", help="Hasilkan skenario simulasi edukatif sintetis.")
    generate_parser.add_argument(
        "--category",
        default="credential_harvesting",
        choices=SUPPORTED_CATEGORIES,
        help="Kategori skenario edukasi.",
    )
    generate_parser.add_argument(
        "--difficulty",
        default="medium",
        choices=("easy", "medium", "hard"),
        help="Tingkat kesulitan skenario.",
    )
    generate_parser.add_argument("--no-llm", action="store_true", help="Gunakan template offline saja.")
    generate_parser.add_argument("--save", help="Simpan skenario JSON ke berkas target.")
    generate_parser.add_argument("--json", action="store_true", help="Tampilkan keluaran JSON.")
    generate_parser.set_defaults(func=_handle_generate)

    evaluate_parser = subparsers.add_parser("evaluate", help="Evaluasi performa detektor pada dataset berlabel.")
    evaluate_parser.add_argument("--dataset", default=str(DEFAULT_DATASET), help="Path berkas dataset JSON.")
    evaluate_parser.add_argument("--use-llm", action="store_true", help="Aktifkan LLM saat evaluasi.")
    evaluate_parser.add_argument("--no-llm", action="store_true", help="Gunakan aturan heuristik saja tanpa LLM.")
    evaluate_parser.add_argument("--json", action="store_true", help="Tampilkan keluaran JSON.")
    evaluate_parser.set_defaults(func=_handle_evaluate)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Menjalankan aplikasi CLI phishing-lab."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
