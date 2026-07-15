# 🛡 Guardian Link AI — Fase 1 (MVP)

Pemindai keamanan link: tempel URL apa pun → sistem membersihkan, meng-expand redirect, memeriksa domain/SSL/blacklist, lalu memberi **risk score + penjelasan alasan** dalam bahasa Indonesia.

> Prinsip inti: **tidak pernah mengklaim 100% akurat**. Kalau bukti kurang, sistem jujur berkata "Belum Dapat Dipastikan" lengkap dengan confidence score.

---

## Arsitektur

```
URL mentah dari user
   ↓
url_utils.py    → bersihkan, decode, parse (siapa host aslinya?)
   ↓
heuristics.py   → OFFLINE: typosquat, homograph, @-trick, kata umpan, TLD berisiko
   ↓
network.py      → ONLINE: expand redirect satu-per-satu, DNS, sertifikat SSL
   ↓  (bila short link → analisis ulang URL tujuan akhir)
reputation.py   → ONLINE: umur domain (WHOIS), blacklist URLhaus + Google Safe Browsing
   ↓
scoring.py      → agregasi bobot → risk 0–100, status, confidence, rekomendasi
   ↓
engine.py       → orkestrator yang merangkai semuanya
   ↓
main.py (FastAPI) + database.py (SQLite riwayat) + static/index.html (UI)
```

## Menjalankan

```bash
cd guardian-link-ai
pip install -r requirements.txt
uvicorn main:app --reload
```

Buka **http://127.0.0.1:8000** — Swagger API docs di **/docs**.

Opsional: salin `.env.example` → `.env` dan isi `GSB_API_KEY` (gratis dari
Google Cloud Console) untuk mengaktifkan Google Safe Browsing. Tanpa key,
aplikasi tetap berjalan penuh — GSB dilewati otomatis.

## Endpoint

| Method | Path | Fungsi |
|---|---|---|
| POST | `/api/scan` | Body `{"url": "..."}` → laporan lengkap |
| GET | `/api/history` | 50 riwayat terakhir |
| GET | `/api/stats` | Agregat untuk dashboard |
| GET | `/health` | Cek server hidup |

## Cara Kerja Penilaian

**Risk score** = jumlah bobot semua temuan (cap 100):

| Contoh temuan | Bobot | Kenapa |
|---|---|---|
| URL masuk blacklist URLhaus/GSB | +60 | Konfirmasi eksternal — bukti terkuat |
| Typosquat brand (`tokopedla`) | +40 | Indikasi pemalsuan yang disengaja |
| Brand asli di subdomain domain lain | +35 | `tokopedia.penipu.xyz` |
| Simbol `@` di alamat | +30 | Browser mengabaikan teks sebelum `@` |
| Domain berumur ≤ 30 hari | +30 | Mayoritas domain phishing sangat muda |
| Host berupa IP / punycode | +25 | Menyembunyikan identitas |

**Confidence** ≠ risk. Confidence mengukur *kelengkapan bukti*: tiap sumber
(lexical, DNS, SSL, redirect, WHOIS, blacklist) yang berhasil dijalankan
menambah keyakinan. Confidence < 45 tanpa temuan kritis → status
**UNDETERMINED**, bukan pura-pura "Aman".

## Yang BELUM ada (dan itu disengaja)

Fase 1 fokus pada mesin inti yang bisa dipahami menyeluruh. Roadmap:

- **Fase 2 — ML**: satu model (mis. XGBoost) dilatih dari dataset URL phishing
  publik, menggantikan sebagian bobot statis. *Belajar: feature engineering,
  training, evaluasi.*
- **Fase 3 — Konten**: ambil HTML halaman tujuan, deteksi form login/payment
  palsu. *Butuh kehati-hatian: jangan pernah mengeksekusi JS situs jahat.*
- **Fase 4 — Distribusi**: bulk scan CSV, export PDF, QR scanner, baru
  kemudian pertimbangkan extension/mobile.

## Keterbatasan Jujur

- Daftar brand & TLD berisiko bersifat statis — mudah kamu tambah sendiri
  di `heuristics.py`.
- WHOIS tidak selalu tersedia (registrar tertentu memblokir query).
- Bukan pengganti antivirus/penilaian manusia. Alat bantu, bukan hakim.

---
*Dibangun sebagai proyek pembelajaran "From Ledger to Pipeline".*
