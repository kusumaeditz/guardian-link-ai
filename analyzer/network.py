"""
network.py — Analisis Jaringan (Online)
========================================
Tiga pemeriksaan yang butuh internet:

1. Redirect chain : mengikuti jejak "paket dioper ke mana saja"
                    sebelum sampai alamat akhir (penting utk short link).
2. DNS            : apakah alamat gudangnya benar-benar ada?
3. SSL            : memeriksa "sertifikat legalitas toko" (TLS cert).

Semua fungsi di sini WAJIB gagal dengan anggun (graceful):
kalau internet mati / situs tidak merespons, kembalikan info kosong
+ catatan error — jangan pernah membuat aplikasi crash.
"""

import ssl
import socket
import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
import dns.resolver

from .heuristics import Finding

TIMEOUT = 8  # detik — cukup sabar, tapi tidak membuat user menunggu lama
MAX_REDIRECTS = 10


@dataclass
class NetworkReport:
    redirect_chain: list[str] = field(default_factory=list)
    final_url: str = ""
    status_code: int | None = None
    dns_resolved: bool | None = None   # None = tidak dicek / gagal cek
    ip_addresses: list[str] = field(default_factory=list)
    ssl_issuer: str = ""
    ssl_valid_until: str = ""
    ssl_days_left: int | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


async def expand_redirects(url: str, report: NetworkReport) -> None:
    """
    Ikuti redirect SATU PER SATU (bukan otomatis) supaya kita bisa
    mencatat setiap perhentian. Analogi: melacak paket yang dioper
    dari kurir A → B → C; kita ingin tahu SEMUA tangannya.
    """
    current = url
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=TIMEOUT,
                                     headers={"User-Agent": "GuardianLinkAI/1.0"}) as client:
            for _ in range(MAX_REDIRECTS):
                report.redirect_chain.append(current)
                resp = await client.get(current)
                report.status_code = resp.status_code
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    nxt = resp.headers["location"]
                    # location bisa relatif ('/masuk') → gabungkan dgn URL sekarang
                    current = str(httpx.URL(current).join(nxt))
                else:
                    break
            report.final_url = current
    except httpx.HTTPError as e:
        report.errors.append(f"Gagal mengakses URL: {type(e).__name__}")
        report.final_url = current

    hops = len(report.redirect_chain) - 1
    if hops >= 3:
        report.findings.append(Finding("LONG_REDIRECT_CHAIN",
            f"Link melewati {hops} kali pengalihan sebelum tujuan akhir. "
            "Rantai redirect panjang sering dipakai menyembunyikan tujuan asli.",
            15, "medium"))


def check_dns(host: str, report: NetworkReport) -> None:
    """Cek apakah domain punya A record (alamat IP). Fungsi blocking →
    dipanggil lewat asyncio.to_thread agar tidak menghambat server."""
    try:
        answers = dns.resolver.resolve(host, "A", lifetime=TIMEOUT)
        report.ip_addresses = [a.to_text() for a in answers]
        report.dns_resolved = True
    except Exception as e:
        report.dns_resolved = False
        report.errors.append(f"DNS tidak dapat di-resolve: {type(e).__name__}")
        report.findings.append(Finding("DNS_FAIL",
            "Domain tidak memiliki alamat IP yang bisa di-resolve. "
            "Bisa berarti domain sudah mati / diblokir / memang tidak pernah ada.",
            10, "medium"))


def check_ssl(host: str, report: NetworkReport) -> None:
    """
    Buka koneksi TLS dan baca sertifikatnya.
    Sertifikat = 'surat izin usaha' yang diteken pihak ketiga (CA).
    Yang kita periksa: siapa penerbitnya & kapan kedaluwarsa.
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", []))
        report.ssl_issuer = issuer.get("organizationName") or issuer.get("commonName", "?")
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")\
                            .replace(tzinfo=timezone.utc)
        report.ssl_valid_until = not_after.strftime("%Y-%m-%d")
        report.ssl_days_left = (not_after - datetime.now(timezone.utc)).days

        if report.ssl_days_left is not None and report.ssl_days_left < 0:
            report.findings.append(Finding("SSL_EXPIRED",
                "Sertifikat SSL sudah kedaluwarsa.", 20, "high"))
    except ssl.SSLCertVerificationError:
        report.findings.append(Finding("SSL_INVALID",
            "Sertifikat SSL tidak valid / self-signed. Identitas situs tidak terverifikasi.",
            25, "high"))
    except Exception as e:
        report.errors.append(f"Pemeriksaan SSL gagal: {type(e).__name__}")


async def analyze(url: str, host: str, scheme: str) -> NetworkReport:
    """Orkestrasi semua pemeriksaan jaringan secara paralel bila mungkin."""
    report = NetworkReport()
    tasks = [expand_redirects(url, report)]
    if host and scheme in ("http", "https"):
        tasks.append(asyncio.to_thread(check_dns, host, report))
        tasks.append(asyncio.to_thread(check_ssl, host, report))
    await asyncio.gather(*tasks, return_exceptions=True)
    return report
