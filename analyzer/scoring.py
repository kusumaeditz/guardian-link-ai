"""
scoring.py — Mesin Penilaian Risiko
====================================
Analogi laporan keuangan: setiap temuan adalah "jurnal" dengan nilai
tertentu; modul ini menyusun "neraca akhir" berupa:

  risk_score  (0–100) : akumulasi bobot temuan
  status               : SAFE / SUSPICIOUS / DANGEROUS / UNDETERMINED
  category             : label bahasa Indonesia sesuai rentang skor
  confidence  (0–100)  : seberapa yakin kita pada penilaian ini

KONSEP PENTING — confidence ≠ risk:
  - Risk   = seberapa berbahaya (berdasarkan bukti yang ADA)
  - Confidence = seberapa LENGKAP bukti yang berhasil dikumpulkan.
  Kalau WHOIS gagal, blacklist tidak terhubung, dan situs tak merespons,
  risk boleh saja rendah TAPI confidence juga rendah →
  status jujur: "Belum Dapat Dipastikan".
"""

from dataclasses import dataclass, field
from .heuristics import Finding


@dataclass
class Verdict:
    risk_score: int
    status: str
    category: str
    confidence: int
    recommendation: str
    findings: list[Finding] = field(default_factory=list)


# ── Bobot sumber bukti untuk menghitung confidence ──
# Total 100. Tiap pemeriksaan yang BERHASIL dijalankan menambah keyakinan.
EVIDENCE_WEIGHTS = {
    "lexical":   20,  # heuristik offline selalu jalan
    "dns":       10,
    "ssl":       10,
    "redirect":  15,
    "whois":     20,
    "blacklist": 25,
}


def categorize(score: int) -> str:
    """Rentang kategori sesuai spesifikasi."""
    if score <= 20: return "Aman"
    if score <= 40: return "Waspada"
    if score <= 60: return "Mencurigakan"
    if score <= 80: return "Berbahaya"
    return "Sangat Berbahaya"


def recommend(status: str, findings: list[Finding]) -> str:
    codes = {f.code for f in findings}
    if status == "UNDETERMINED":
        return ("⚠ Belum Dapat Dipastikan — bukti yang terkumpul belum cukup. "
                "Jangan memasukkan data pribadi/keuangan sebelum ada verifikasi lain.")
    if status == "SAFE":
        return "✔ Tidak ditemukan indikator berbahaya. Tetap waspada saat memasukkan data sensitif."
    if status == "SUSPICIOUS":
        return "⚠ Gunakan dengan sangat hati-hati. Jangan login atau melakukan pembayaran di situs ini."
    # DANGEROUS
    msg = "❌ Jangan kunjungi link ini."
    if {"TYPOSQUAT", "BRAND_IN_SUBDOMAIN"} & codes:
        msg += " Terindikasi kuat memalsukan brand — jangan pernah login atau memasukkan data rekening."
    if {"URLHAUS_BLACKLIST", "GSB_BLACKLIST"} & codes:
        msg += " URL sudah masuk daftar hitam ancaman global."
    return msg


def build_verdict(findings: list[Finding], evidence: dict[str, bool]) -> Verdict:
    """
    INPUT:
      findings : semua temuan dari heuristics + network + reputation
      evidence : dict {nama_sumber: berhasil_dijalankan?}
    PROCESS:
      1. Jumlahkan bobot → risk_score (cap di 100)
      2. Jumlahkan bobot sumber yang berhasil → confidence
      3. Tentukan status dari kombinasi keduanya
    OUTPUT: Verdict lengkap
    """
    raw = sum(f.weight for f in findings)
    risk = min(raw, 100)

    confidence = sum(w for src, w in EVIDENCE_WEIGHTS.items() if evidence.get(src))

    # Blacklist hit = bukti definitif → status berbahaya berapapun confidence
    has_blacklist_hit = any(f.code.endswith("_BLACKLIST") for f in findings)
    has_critical = any(f.severity == "critical" for f in findings)

    if has_blacklist_hit or risk > 60:
        status = "DANGEROUS"
    elif confidence < 45 and not has_critical:
        # Bukti terlalu sedikit dan tidak ada temuan kritis → JUJUR
        status = "UNDETERMINED"
    elif risk > 20 or has_critical:
        status = "SUSPICIOUS"
    else:
        status = "SAFE"

    # Urutkan temuan: paling parah dulu, supaya penjelasan enak dibaca
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings_sorted = sorted(findings, key=lambda f: order.get(f.severity, 9))

    # Kategori harus konsisten dgn status: skor rendah karena BUKTI KURANG
    # tidak boleh diberi label "Aman".
    category = "Belum Dapat Dipastikan" if status == "UNDETERMINED" else categorize(risk)

    return Verdict(
        risk_score=risk,
        status=status,
        category=category,
        confidence=confidence,
        recommendation=recommend(status, findings_sorted),
        findings=findings_sorted,
    )
