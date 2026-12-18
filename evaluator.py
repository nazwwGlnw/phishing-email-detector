"""Modul evaluator untuk mengukur akurasi dan metrik deteksi phishing."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from src import EmailSample
from src.detector import PhishingDetector


@dataclass
class SampleEvaluation:
    """Hasil evaluasi satu sampel email terhadap label kebenaran dasar."""

    email_id: str
    category: str
    true_label: str
    predicted_label: str
    risk_score: float
    correct: bool


@dataclass
class EvaluationReport:
    """Ringkasan metrik performa detektor terhadap dataset uji."""

    total: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    mode: str
    samples: list[SampleEvaluation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Mengonversi laporan evaluasi menjadi dictionary."""
        return asdict(self)


def load_dataset(dataset_path: str | Path) -> list[EmailSample]:
    """Memuat daftar EmailSample dari berkas JSON."""
    path = Path(dataset_path)
    with path.open("r", encoding="utf-8") as handle:
        raw_items = json.load(handle)
    return [EmailSample.from_dict(item) for item in raw_items]


def _safe_divide(numerator: float, denominator: float) -> float:
    """Membagi angka dengan aman untuk menghindari ZeroDivisionError."""
    if denominator == 0:
        return 0.0
    return round(numerator / denominator, 4)


def evaluate_detector(
    samples: list[EmailSample],
    detector: PhishingDetector,
    use_llm: bool = False,
    treat_suspicious_as_phishing: bool = True,
) -> EvaluationReport:
    """Mengevaluasi performa PhishingDetector pada kumpulan sampel berlabel."""
    tp = fp = tn = fn = 0
    evaluated_samples: list[SampleEvaluation] = []
    observed_mode = "heuristic_only"

    for sample in samples:
        if sample.label not in {"phishing", "legitimate"}:
            continue

        result = detector.analyze(sample, use_llm=use_llm)
        observed_mode = result.mode

        predicted_positive = result.predicted_label == "phishing" or (
            treat_suspicious_as_phishing and result.predicted_label == "suspicious"
        )
        actual_positive = sample.label == "phishing"

        if actual_positive and predicted_positive:
            tp += 1
        elif not actual_positive and predicted_positive:
            fp += 1
        elif not actual_positive and not predicted_positive:
            tn += 1
        else:
            fn += 1

        evaluated_samples.append(
            SampleEvaluation(
                email_id=sample.id,
                category=sample.category,
                true_label=sample.label,
                predicted_label=result.predicted_label,
                risk_score=result.risk_score,
                correct=(actual_positive == predicted_positive),
            )
        )

    total = tp + fp + tn + fn
    accuracy = _safe_divide(tp + tn, total)
    precision = _safe_divide(tp, tp + fp)
    recall = _safe_divide(tp, tp + fn)
    f1_score = _safe_divide(2 * precision * recall, precision + recall)

    return EvaluationReport(
        total=total,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        mode=observed_mode,
        samples=evaluated_samples,
    )


def format_evaluation_report(report: EvaluationReport) -> str:
    """Memformat EvaluationReport menjadi ringkasan teks yang mudah dibaca."""
    lines = [
        "=== Laporan Evaluasi Detektor Phishing ===",
        f"Mode Analisis : {report.mode}",
        f"Total Sampel  : {report.total}",
        f"Confusion     : TP={report.true_positives} | FP={report.false_positives} | TN={report.true_negatives} | FN={report.false_negatives}",
        f"Accuracy      : {report.accuracy:.2%}",
        f"Precision     : {report.precision:.2%}",
        f"Recall        : {report.recall:.2%}",
        f"F1-Score      : {report.f1_score:.2%}",
        "",
        "Rincian Per Sampel:",
    ]
    for item in report.samples:
        status = "OK" if item.correct else "MISS"
        lines.append(
            f"- [{status}] {item.email_id} ({item.category}): "
            f"actual={item.true_label}, predicted={item.predicted_label}, score={item.risk_score:.2f}"
        )
    return "\n".join(lines)
