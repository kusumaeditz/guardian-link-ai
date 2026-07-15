"""
reputation.py — Reputasi Domain & Threat Intelligence
======================================================
Dua sumber "rekam jejak":

1. WHOIS  → umur domain. Analogi: toko yang baru buka 3 hari lalu
            tapi mengaku 'BCA resmi' jelas patut dicurigai. Mayoritas
            domain phishing berumur < 30 hari.

2. Blacklist:
   - URLhaus (abuse.ch)      : GRATIS, tanpa API key. Database URL malware.
   - Google Safe Browsing v4 : opsional, butuh API key gratis dari
     Google Cloud Console → simpan di file .env sebagai GSB_API_KEY.

Prinsip: sumber eksternal bisa gagal kapan saja → selalu graceful.
"""

import os
import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
import whois

from .heuristics import Finding

TIMEOUT = 8


@dataclass
class ReputationReport:
    domain_created: str = ""
    domain_age_days: int | None = None
    registrar: str = ""
    urlhaus_listed: bool | None = None   # None = tidak berhasil dicek
    gsb_listed: bool | None = None
    gsb_checked: bool = False            # apakah API key tersedia
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def check_whois(domain: str, report: ReputationReport) -> None:
    """Ambil tanggal pembuatan domain. Blocking → dipanggil via thread."""
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):          # sebagian registrar mengembalikan list
            created = created[0]
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            report.domain_created = created.strftime("%Y-%m-%d")
            report.domain_age_days = (datetime.now(timezone.utc) - created).days
        report.registrar = str(w.registrar or "")

        age = report.domain_age_days
        if age is not None:
            if age <= 30:
                report.findings.append(Finding("VERY_NEW_DOMAIN",
                    f"Domain baru dibuat {age} hari lalu. Mayoritas domain phishing berumur di bawah 30 hari.",
                    30, "critical"))
            elif age <= 180:
                report.findings.append(Finding("NEW_DOMAIN",
                    f"Domain relatif baru ({age} hari). Belum punya rekam jejak panjang.",
                    12, "medium"))
    except Exception as e:
        report.errors.append(f"WHOIS gagal: {type(e).__name__}")


async def check_urlhaus(url: str, report: ReputationReport) -> None:
    """
    URLhaus API — POST url, dapat status.
    Dokumentasi: https://urlhaus-api.abuse.ch/
    """
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.post("https://urlhaus-api.abuse.ch/v1/url/",
                                     data={"url": url})
            data = resp.json()
        if data.get("query_status") == "ok":
            report.urlhaus_listed = True
            threat = data.get("threat", "malware")
            report.findings.append(Finding("URLHAUS_BLACKLIST",
                f"URL terdaftar di blacklist URLhaus (kategori: {threat}). Ini konfirmasi kuat URL berbahaya.",
                60, "critical"))
        elif data.get("query_status") == "no_results":
            report.urlhaus_listed = False
    except Exception as e:
        report.errors.append(f"URLhaus tidak dapat dihubungi: {type(e).__name__}")


async def check_gsb(url: str, report: ReputationReport) -> None:
    """Google Safe Browsing v4 — hanya jalan bila GSB_API_KEY di-set."""
    api_key = os.getenv("GSB_API_KEY", "").strip()
    if not api_key:
        return  # fitur opsional; tanpa key kita lewati tanpa error
    report.gsb_checked = True
    body = {
        "client": {"clientId": "guardian-link-ai", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING",
                            "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
                json=body)
            data = resp.json()
        if data.get("matches"):
            report.gsb_listed = True
            ttype = data["matches"][0].get("threatType", "THREAT")
            report.findings.append(Finding("GSB_BLACKLIST",
                f"URL terdaftar di Google Safe Browsing (tipe: {ttype}).",
                60, "critical"))
        else:
            report.gsb_listed = False
    except Exception as e:
        report.errors.append(f"Google Safe Browsing gagal: {type(e).__name__}")


async def analyze(url: str, registered_domain: str) -> ReputationReport:
    report = ReputationReport()
    tasks = [check_urlhaus(url, report), check_gsb(url, report)]
    if registered_domain:
        tasks.append(asyncio.to_thread(check_whois, registered_domain, report))
    await asyncio.gather(*tasks, return_exceptions=True)
    return report
