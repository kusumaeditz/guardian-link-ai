"""
heuristics.py — Deteksi Berbasis Aturan (Rule-Based)
=====================================================
Analogi kasir: sebelum menerima uang, kasir memeriksa ciri-ciri fisik
uang palsu — tanpa perlu mesin. Modul ini memeriksa "ciri fisik" URL
yang lazim ada pada link phishing, TANPA koneksi internet sama sekali.

Setiap pemeriksaan menghasilkan Finding:
  - kode      : identitas unik temuan
  - deskripsi : penjelasan dalam bahasa manusia
  - bobot     : kontribusi ke risk score (0–100)
"""

from dataclasses import dataclass
from .url_utils import ParsedURL

@dataclass
class Finding:
    code: str
    description: str
    weight: int          # positif = menambah risiko
    severity: str        # info / low / medium / high / critical


# ── Daftar brand yang sering dipalsukan (fokus Indonesia + global) ──
# Ini "daftar merek asli" yang jadi pembanding typosquatting.
PROTECTED_BRANDS = [
    "google", "facebook", "instagram", "whatsapp", "telegram", "youtube",
    "microsoft", "apple", "amazon", "paypal", "netflix", "linkedin",
    "tokopedia", "shopee", "lazada", "bukalapak", "blibli",
    "dana", "gopay", "ovo", "linkaja", "qris",
    "bca", "bri", "mandiri", "bni", "btn", "cimb", "jenius",
    "gojek", "grab", "traveloka", "tiket",
]

# TLD yang secara statistik banyak dipakai kampanye phishing
# karena gratis / murah. Bukan vonis — hanya menambah kewaspadaan.
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz",
              "click", "link", "work", "rest", "icu", "cyou"}

# Kata umpan yang lazim di URL phishing (Indonesia + Inggris)
BAIT_KEYWORDS = [
    "login", "signin", "verify", "verification", "secure", "account",
    "update", "confirm", "suspend", "unlock", "wallet", "recovery",
    "hadiah", "gratis", "undian", "menang", "bonus", "klaim",
    "bantuan", "blokir", "pemulihan", "resmi",
]


def levenshtein(a: str, b: str) -> int:
    """
    Jarak edit antara dua string: berapa banyak huruf yang harus
    diubah/ditambah/dihapus agar a menjadi b.
    Contoh: 'tokopedla' vs 'tokopedia' = jarak 1 → sangat mencurigakan.

    Implementasi dynamic programming sederhana (dua baris memori).
    """
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,        # hapus
                current[j - 1] + 1,     # sisip
                previous[j - 1] + (ca != cb),  # ganti
            ))
        previous = current
    return previous[-1]


def check_lexical(u: ParsedURL) -> list[Finding]:
    """Semua pemeriksaan offline terhadap bentuk URL."""
    f: list[Finding] = []

    # 1. Skema tidak aman
    if u.scheme == "http":
        f.append(Finding("NO_HTTPS",
            "Link menggunakan HTTP tanpa enkripsi. Data yang dikirim bisa disadap.",
            10, "medium"))

    # 2. Host berupa alamat IP
    if u.is_ip_host:
        f.append(Finding("IP_HOST",
            f"Host berupa alamat IP mentah ({u.host}). Situs resmi hampir selalu memakai nama domain.",
            25, "high"))

    # 3. Punycode / homograph
    if u.is_punycode:
        f.append(Finding("PUNYCODE",
            "Domain memakai encoding punycode (xn--). Berpotensi meniru tampilan domain terkenal (homograph attack).",
            25, "high"))

    # 4. Karakter non-ASCII di host (huruf Cyrillic/Yunani yang mirip Latin)
    if u.host and not u.host.isascii():
        f.append(Finding("NON_ASCII_HOST",
            "Domain mengandung karakter non-Latin yang bisa menyamar sebagai huruf biasa.",
            25, "high"))

    # 5. Simbol @ di URL → semua sebelum @ diabaikan browser!
    #    http://bca.co.id@penipu.xyz sebenarnya menuju penipu.xyz
    if "@" in u.cleaned.split("://", 1)[-1].split("/", 1)[0]:
        f.append(Finding("AT_SYMBOL",
            "Ada simbol '@' pada bagian alamat. Browser mengabaikan teks sebelum '@' — trik klasik penyamaran tujuan.",
            30, "critical"))

    # 6. Subdomain berlebihan: secure.login.bca.verifikasi.xyz
    if u.subdomain and u.subdomain.count(".") >= 2:
        f.append(Finding("DEEP_SUBDOMAIN",
            f"Subdomain bertingkat banyak ('{u.subdomain}'). Pola umum untuk menaruh nama brand palsu di depan.",
            12, "medium"))

    # 7. TLD berisiko
    if u.tld and u.tld.split(".")[-1] in RISKY_TLDS:
        f.append(Finding("RISKY_TLD",
            f"Domain memakai TLD .{u.tld} yang murah/gratis dan sering dipakai kampanye phishing.",
            10, "medium"))

    # 8. Port tidak lazim
    if u.port and u.port not in (80, 443):
        f.append(Finding("ODD_PORT",
            f"Memakai port tidak umum ({u.port}).", 8, "low"))

    # 9. URL sangat panjang (sering untuk menyembunyikan payload)
    if len(u.cleaned) > 120:
        f.append(Finding("LONG_URL",
            f"URL sangat panjang ({len(u.cleaned)} karakter).", 5, "low"))

    # 10. Kata umpan di host / path
    haystack = f"{u.host}{u.path}".lower()
    hits = [k for k in BAIT_KEYWORDS if k in haystack]
    if hits:
        f.append(Finding("BAIT_KEYWORDS",
            f"Mengandung kata umpan yang lazim di phishing: {', '.join(hits[:5])}.",
            min(6 * len(hits), 18), "medium"))

    # 11. Banyak tanda hubung: secure-bca-login-verify.com
    core = (u.registered_domain or u.host).split(".")[0]
    if core.count("-") >= 3:
        f.append(Finding("MANY_HYPHENS",
            "Nama domain memakai banyak tanda hubung — pola umum domain phishing generator.",
            8, "low"))

    return f


def check_typosquatting(u: ParsedURL) -> list[Finding]:
    """
    Bandingkan domain dengan daftar brand:
    - Persis sama → aman untuk aspek ini (brand asli)
    - Jarak edit 1–2 → kemungkinan besar plesetan (tokopedla, sh0pee)
    - Brand muncul di SUBDOMAIN → 'tokopedia.penipu.xyz'
    """
    f: list[Finding] = []
    if not u.registered_domain or u.is_ip_host:
        return f

    core = u.registered_domain.split(".")[0]  # tokopedia dari tokopedia.com

    for brand in PROTECTED_BRANDS:
        if core == brand:
            return f  # domain inti = brand asli, tidak perlu curiga di sini

        dist = levenshtein(core, brand)
        if 0 < dist <= (1 if len(brand) <= 5 else 2):
            f.append(Finding("TYPOSQUAT",
                f"Domain '{core}' sangat mirip dengan brand '{brand}' (beda {dist} huruf). Indikasi kuat pemalsuan.",
                40, "critical"))
            return f

        # Brand asli tapi nempel di subdomain milik domain lain
        if brand in u.subdomain.split(".") or \
           (brand in core and core != brand and len(core) > len(brand) + 2):
            f.append(Finding("BRAND_IN_SUBDOMAIN",
                f"Nama brand '{brand}' dipakai pada '{u.host}', padahal domain terdaftarnya adalah '{u.registered_domain}'. Trik umum situs palsu.",
                35, "critical"))
            return f
    return f


def run_all(u: ParsedURL) -> list[Finding]:
    """Orkestrasi seluruh heuristik offline."""
    return check_lexical(u) + check_typosquatting(u)
