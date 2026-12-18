# Ringkasan Evaluasi & Perbandingan Mode Deteksi (`phishing-lab`)

## 1. Pemeriksaan Konfigurasi LLM
Pemeriksaan terhadap `.env.example` dan `src/__init__.py` (`get_llm_config`, `LLMConfig.is_configured`, `build_openai_client`):
- **Variabel environment yang didukung:**
  - `OPENAI_API_KEY` (atau alias `LLM_API_KEY`)
  - `OPENAI_BASE_URL` (default: `https://api.openai.com/v1`)
  - `LLM_MODEL` (default: `gpt-4o-mini`)
- **Status lingkungan saat evaluasi dijalankan:**
  - Berkas `.env`: tidak ditemukan (`False`).
  - `LLMConfig.is_configured`: `False` (API key belum disetel / masih placeholder).
  - `build_openai_client()`: `None` (API key belum tersedia dan paket `openai` belum terpasang di Python environment).

---

## 2. Perbandingan Evaluasi `--no-llm` vs `--use-llm`

| Parameter | `python app.py evaluate --no-llm` | `python app.py evaluate --use-llm` (Dry-Run / Fallback) |
| :--- | :--- | :--- |
| **Mode Aktual** | `heuristic_only` | `heuristic_only` *(skip panggilan LLM; fallback aman karena API key & klien LLM belum tersedia)* |
| **Total Sampel** | `18` (`data/sample_emails.json`) | `18` (`data/sample_emails.json`) |
| **TP (True Positive)** | `12` | `12` |
| **FP (False Positive)** | `0` | `0` |
| **TN (True Negative)** | `6` | `6` |
| **FN (False Negative)** | `0` | `0` |
| **Accuracy** | `100.00%` | `100.00%` |
| **Precision** | `100.00%` | `100.00%` |
| **Recall** | `100.00%` | `100.00%` |
| **F1-Score** | `100.00%` | `100.00%` |

> **Catatan Dry-Run / Skip LLM:** Evaluasi perbandingan hibrida (`hybrid_llm_heuristic` dengan bobot `0.45 * heuristic_score + 0.55 * llm_score`) **tidak dapat mengukur skor LLM riil** pada environment ini karena belum ada API key valid. Namun, eksekusi `python app.py evaluate --use-llm` telah diverifikasi tetap berjalan tanpa error dan melakukan *fallback* bersih ke `heuristic_only`.

---

## 3. Kasus *Misclassified* pada `data/sample_emails.json`
- **Jumlah kasus misclassified:** `0` dari `18` sampel.
- **Sebaran skor heuristik:**
  - Sampel `legitimate` (`sim-001` s.d. `sim-006`): seluruhnya memperoleh skor `0.00` (`predicted=legitimate`).
  - Sampel phishing klasik (`sim-007` s.d. `sim-012`): skor `0.86`–`1.00` (`predicted=phishing`).
  - Sampel phishing bernuansa AI-generated (`sim-013` s.d. `sim-018`): skor `0.65`–`1.00` (`predicted=phishing`).

---

## 4. Batas Kegagalan Heuristik (*Failure Boundaries*)

Meskipun aturan heuristik statis mencapai `100.00%` pada `data/sample_emails.json`, seluruh 12 sampel phishing pada dataset tersebut masih memiliki jejak metadata (seperti kegagalan `SPF/DKIM/DMARC`, perbedaan `Reply-To`, atau TLD simulasi `.invalid`). Heuristik statis memiliki batas kegagalan berikut:

### A. Risiko *False Negative* (Phishing Rapi Lolos Heuristik)
Terjadi ketika penyerang memakai infrastruktur pengirim sah/terkompromi atau domain *lookalike* yang memiliki rekor DNS valid sehingga:
1. `SPF`, `DKIM`, dan `DMARC` semuanya berstatus `pass` (`HEUR-AUTH-01` tidak aktif).
2. Domain `sender_email`, `reply_to`, dan URL pada `body` konsisten serta tidak memakai IP mentah, punycode (`xn--`), maupun `.invalid` (`HEUR-HEADER-*` dan `HEUR-URL-*` tidak aktif).
3. Tidak ada lampiran berbahaya (`HEUR-ATTACH-01` tidak aktif).
4. Teks disusun secara halus oleh AI (parafrase bisnis sopan) tanpa memuat string persis pada `URGENCY_KEYWORDS` atau `SENSITIVE_REQUEST_KEYWORDS`.

**Verifikasi Empiris (*Boundary Probe* via `app.py analyze --no-llm`):**
```powershell
python app.py analyze `
  --subject "Penyesuaian Jadwal Pembayaran Vendor Q1" `
  --sender "finance@mitra-corp.example.com" `
  --reply-to "finance@mitra-corp.example.com" `
  --body "Selamat pagi tim keuangan, mohon bantuannya meninjau pembaruan nomor rekening operasional kami untuk penyelesaian tagihan bulan ini melalui portal mitra di https://mitra-corp.example.com/billing-update sebelum penutupan buku sore ini." `
  --no-llm
```
- **Hasil aktual:** `Prediksi: LEGITIMATE`, `Skor Risiko: 0.00` (`Temuan Heuristik: Tidak ada indikator mencurigakan`).
- Kasus ini memperlihatkan bahwa *Business Email Compromise (BEC)* / pengalihan rekening yang rapi dengan autentikasi valid akan lolos dari deteksi heuristik murni dan memerlukan analisis konteks semantik LLM (`--use-llm`) serta verifikasi *out-of-band*.

### B. Risiko *False Positive* (Email Aman Terpicu Kata Kunci)
- Pencocokan substring di `src/detector.py` bersifat *context-blind*. Email edukasi atau kebijakan internal yang sah tetapi memuat frasa seperti `"kata sandi"`, `"kode otp"`, atau `"wajib"` (misalnya *"Jangan pernah membagikan kode OTP atau kata sandi Anda"*) dapat memicu `HEUR-TEXT-01` / `HEUR-TEXT-02` dan mendorong skor mendekati atau melewati ambang `suspicious` (`0.35`).
- Analisis semantik LLM (`--use-llm`) membantu membedakan kalimat instruksi defensif (*"jangan bagikan"*) dari permintaan rekayasa sosial (*"segera kirimkan"*).
