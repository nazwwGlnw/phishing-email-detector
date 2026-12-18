# phishing-lab

Proyek Python untuk **simulasi edukatif dan analisis pertahanan keamanan email** (*defensive security*). Proyek ini menggabungkan **mesin aturan heuristik (`HEUR-*`)** dan **analisis semantik LLM opsional** dengan validasi skema ketat serta *fallback* offline yang aman.

## Batasan Keamanan & Fokus Defensif

- **Hanya untuk edukasi dan pertahanan:** Seluruh skenario simulasi ditandai awalan `[SIMULASI]` dan dibatasi pada domain placeholder aman (`*.invalid`, `example.com`, `example.org`, `example.net`, atau IP dokumentasi RFC 5737).
- **Penegakan skema output LLM:** Output JSON dari LLM divalidasi skema dan domainnya; apabila API key kosong, JSON gagal di-parse, atau domain tidak aman, sistem otomatis *fallback* ke template offline / mode `heuristic_only`.
- **Tanpa fitur ofensif:** Proyek ini **tidak** memiliki fitur pengiriman email, SMTP *spoofing*, pengiriman massal, ataupun formulir penangkapan kredensial.

## Arsitektur Singkat

```text
+-----------------------+       +---------------------------+
|  CLI (app.py)         |       |  Streamlit UI (ui_app.py) |
|  analyze/gen/evaluate |       |  Tab 1: Generator Latihan |
+-----------+-----------+       |  Tab 2: Detector          |
            |                   +-------------+-------------+
            +----------------+----------------+
                             |
                             v
+-----------------------------------------------------------+
|                       src/ (Core)                         |
|  - __init__.py  : EmailSample, LLMConfig, JSON parser     |
|  - generator.py : Template offline + LLM schema validator |
|  - detector.py  : Mesin HEUR-* + LLM analyzer + fusion    |
|  - evaluator.py : Confusion matrix & metrik evaluasi      |
+----------------------------+------------------------------+
                             |
            +----------------+----------------+
            v                                 v
+-----------------------+         +-------------------------+
| data/sample_emails.json|        | reports/eval_summary.md |
| (18 sampel dwibahasa) |         | & tests/test_smoke.py   |
+-----------------------+         +-------------------------+
```

## Struktur Proyek

```text
phishing-lab/
├── data/
│   └── sample_emails.json   # 18 sampel berlabel (6 aman, 6 phishing klasik, 6 AI-style)
├── src/
│   ├── __init__.py          # EmailSample, LLMConfig, dan parse_json_object
│   ├── generator.py         # Generator skenario simulasi ([SIMULASI] + validasi skema)
│   ├── detector.py          # Detektor hibrida (aturan HEUR-* + LLM opsional)
│   └── evaluator.py         # Evaluator metrik akurasi, precision, recall, F1-score
├── tests/
│   └── test_smoke.py        # Smoke test CLI (--no-llm) & validasi skema/fallback LLM
├── reports/
│   └── eval_summary.md      # Ringkasan evaluasi perbandingan & batas kegagalan heuristik
├── app.py                   # Antarmuka CLI
├── ui_app.py                # Antarmuka demo Streamlit ringan (2 tab)
├── requirements.txt         # Dependensi Python
├── .env.example             # Contoh konfigurasi environment variable API key
└── README.md
```

## Instalasi & Konfigurasi

1. Buat *virtual environment* dan pasang dependensi:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

2. (Opsional) Salin `.env.example` menjadi `.env` jika ingin mengaktifkan mode LLM hibrida:

```powershell
Copy-Item .env.example .env
```

Variabel environment yang didukung:
- `OPENAI_API_KEY` (atau `LLM_API_KEY`): API key penyedia LLM yang kompatibel dengan SDK OpenAI.
- `OPENAI_BASE_URL`: URL endpoint API (default: `https://api.openai.com/v1`).
- `LLM_MODEL`: Nama model (default: `gpt-4o-mini`).

## Cara Menjalankan

### 1. CLI (`app.py`)
Evaluasi dataset (mode heuristik offline):
```powershell
python app.py evaluate --no-llm
```
Evaluasi mode hibrida (otomatis *fallback* ke `heuristic_only` jika API key belum tersedia):
```powershell
python app.py evaluate --use-llm
```
Analisis satu sampel dari dataset atau teks langsung:
```powershell
python app.py analyze --id sim-001 --no-llm
python app.py analyze --subject "URGENT: Verifikasi Akun" --sender "help@unknown.invalid" --body "Masukkan kata sandi Anda di http://192.0.2.10/login" --no-llm
```
Hasilkan skenario simulasi edukatif:
```powershell
python app.py generate --category bec_executive_impersonation --no-llm
```

### 2. Demo Streamlit UI (`ui_app.py`)
```powershell
streamlit run ui_app.py
```
Antarmuka terdiri dari 2 tab:
1. **Generator Latihan**: Memilih kategori & tingkat kesulitan untuk menampilkan email `[SIMULASI]`, fokus taktik, dan daftar *red flags* dari mode template/fallback aman.
2. **Detector**: Menempelkan (*paste*) email atau memuat preset dari dataset untuk melihat skor risiko, tabel temuan `HEUR-*`, rekomendasi defensif, serta status *fallback* LLM.

### 3. Pengujian (`unittest`)
```powershell
python -m unittest discover -s tests -v
```
**Hasil pengujian terbaru:** `9/9` test lulus (`Ran 9 tests in 0.042s — OK`), mencakup:
- `SmokeCLITests` (4 test): `analyze --no-llm` (dataset & input inline), `generate --no-llm` seluruh kategori (`[SIMULASI]` & domain placeholder), serta `evaluate --no-llm` pada 18 sampel.
- `LLMSchemaAndFallbackTests` (5 test): *fallback* aman saat API key kosong/placeholder, penolakan JSON rusak/skema salah pada `detector.py` dan `generator.py`, penolakan domain non-placeholder, serta validasi payload LLM valid (termasuk JSON berblok markdown dan penegakan awalan `[SIMULASI]`).

## Ringkasan Evaluasi (`reports/eval_summary.md`)

Evaluasi pada 18 sampel di `data/sample_emails.json` (detail lengkap di [reports/eval_summary.md](reports/eval_summary.md)):

| Mode Perintah | Mode Aktual | Total | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `evaluate --no-llm` | `heuristic_only` | 18 | 12 | 0 | 6 | 0 | 100.00% | 100.00% | 100.00% | 100.00% |
| `evaluate --use-llm` | `heuristic_only` *(dry-run fallback)* | 18 | 12 | 0 | 6 | 0 | 100.00% | 100.00% | 100.00% | 100.00% |

- **Kasus *misclassified* pada dataset:** `0` dari `18` sampel (API key belum terkonfigurasi di environment uji sehingga `--use-llm` melakukan *dry-run fallback* ke `heuristic_only`).
- **Batas kegagalan heuristik (*Boundary Probe* BEC):** Pengujian langsung via `app.py analyze --no-llm` terhadap skenario BEC pengalihan rekening vendor yang ditulis rapi dalam bahasa bisnis sopan (domain `sender`, `reply_to`, dan tautan konsisten di `.example.com`, autentikasi `SPF/DKIM/DMARC` lulus, serta tanpa frasa statis pada daftar kata kunci) menghasilkan **`Prediksi: LEGITIMATE` dengan `Skor Risiko: 0.00`**. Hal ini menegaskan pentingnya analisis semantik LLM (`--use-llm`) serta verifikasi *out-of-band* untuk menambal celah *false negative* pada serangan BEC/AI-crafted yang lolos pemeriksaan autentikasi email.
