"""
url_utils.py — Pembersihan & Parsing URL
=========================================
Analogi toko: sebelum barang masuk gudang, barang harus DIBONGKAR dari
kardusnya dulu. Modul ini "membongkar" link mentah menjadi komponen
yang siap dianalisis: skema, domain, path, query.

INPUT  : string mentah dari user (bisa berantakan)
PROCESS: bersihkan → decode → parse → identifikasi jenis link
OUTPUT : objek ParsedURL yang rapi
"""

from dataclasses import dataclass, field
from urllib.parse import urlparse, unquote, parse_qs
import re
import tldextract

# Daftar layanan pemendek link yang umum.
# Kalau host masuk daftar ini, kita WAJIB expand redirect-nya
# karena tujuan aslinya disembunyikan.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "s.id", "goo.gl", "t.co",
    "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "shorturl.at",
    "rb.gy", "tny.im", "v.gd", "lnkd.in", "trib.al", "linktw.in",
}

# Skema URI selain http/https yang perlu perlakuan khusus
SPECIAL_SCHEMES = {"mailto", "tel", "sms", "whatsapp", "intent", "market"}


@dataclass
class ParsedURL:
    """Hasil parsing satu URL. Ini 'kartu stok' untuk si link."""
    raw: str                    # input asli dari user
    cleaned: str                # setelah dibersihkan & dinormalisasi
    scheme: str = ""            # http / https / mailto / dst
    host: str = ""              # www.contoh.com
    registered_domain: str = "" # contoh.com  (domain yang benar2 terdaftar)
    subdomain: str = ""         # www / login / secure-account / dst
    tld: str = ""               # com / id / xyz
    path: str = ""              # /login/verify
    query: dict = field(default_factory=dict)
    port: int | None = None
    is_shortener: bool = False
    is_ip_host: bool = False    # host berupa alamat IP (mis. http://103.1.2.3)
    is_punycode: bool = False   # domain xn-- (potensi homograph attack)
    errors: list = field(default_factory=list)


def clean_url(raw: str) -> str:
    """
    Langkah 1: bersihkan input.
    - Buang spasi & karakter tak terlihat
    - Decode persen-encoding bertingkat (%2F%2F → //)
      Penipu sering meng-encode URL berkali-kali untuk mengelabui filter.
    - Tambahkan skema kalau user hanya paste 'contoh.com'
    """
    url = raw.strip().strip('\'"<>')
    # Buang karakter kontrol / zero-width yang sering dipakai menyamarkan link
    url = re.sub(r"[\u200b-\u200f\u202a-\u202e\s]", "", url)

    # Decode maksimal 3 lapis. Kenapa dibatasi? Supaya tidak infinite loop
    # kalau ada input jahat yang sengaja dibuat berulang.
    for _ in range(3):
        decoded = unquote(url)
        if decoded == url:
            break
        url = decoded

    # Kalau tidak ada skema sama sekali, anggap https (paling umum)
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:", url):
        url = "https://" + url
    return url


def parse(raw: str) -> ParsedURL:
    """
    Langkah 2: pecah URL menjadi komponen.
    tldextract dipakai karena urlparse saja TIDAK bisa membedakan
    'tokopedia.com' vs 'tokopedia.com.penipu.xyz' — dan perbedaan itu
    justru inti dari deteksi phishing.
    """
    cleaned = clean_url(raw)
    result = ParsedURL(raw=raw, cleaned=cleaned)

    try:
        p = urlparse(cleaned)
    except ValueError as e:
        result.errors.append(f"URL tidak bisa diparse: {e}")
        return result

    result.scheme = (p.scheme or "").lower()
    result.host = (p.hostname or "").lower()
    result.path = p.path or ""
    result.port = p.port
    result.query = {k: v for k, v in parse_qs(p.query).items()}

    if result.scheme in SPECIAL_SCHEMES:
        # mailto:, tel:, whatsapp: → tidak punya domain web biasa
        return result

    if not result.host:
        result.errors.append("Tidak ditemukan host/domain pada link ini.")
        return result

    # Host berupa IP? Website resmi hampir tidak pernah pakai IP mentah.
    result.is_ip_host = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", result.host))

    # Punycode: domain internasional yang di-encode (xn--).
    # Sering dipakai homograph attack: 'аpple.com' (a Cyrillic) ≠ 'apple.com'
    result.is_punycode = any(part.startswith("xn--") for part in result.host.split("."))

    if not result.is_ip_host:
        ext = tldextract.extract(result.host)
        result.registered_domain = ext.top_domain_under_public_suffix or result.host
        result.subdomain = ext.subdomain
        result.tld = ext.suffix

    result.is_shortener = result.registered_domain in SHORTENER_DOMAINS or \
                          result.host in SHORTENER_DOMAINS
    return result
