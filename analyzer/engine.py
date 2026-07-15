"""
engine.py — Orkestrator Pipeline Analisis
==========================================
Ini "kepala gudang" yang mengatur alur kerja:

  URL mentah
    ↓ 1. parse & bersihkan          (url_utils)
    ↓ 2. heuristik offline          (heuristics)
    ↓ 3. expand redirect + DNS + SSL (network)
    ↓ 4. re-analisis URL FINAL bila short link berpindah domain
    ↓ 5. WHOIS + blacklist          (reputation)
    ↓ 6. agregasi skor & verdict    (scoring)
  Laporan JSON lengkap

Kenapa langkah 4 penting? Karena bit.ly/abc123 sendiri "bersih" —
yang berbahaya adalah TUJUANNYA. Analisis harus diulang pada URL akhir.
"""

import asyncio
from dataclasses import asdict

from . import url_utils, heuristics, network, reputation, scoring
from .heuristics import Finding


async def scan(raw_url: str) -> dict:
    # ── 1. Parse ──
    parsed = url_utils.parse(raw_url)
    if parsed.errors and not parsed.host and parsed.scheme not in url_utils.SPECIAL_SCHEMES:
        return {
            "input": raw_url,
            "error": "; ".join(parsed.errors),
            "verdict": None,
        }

    # Skema khusus (mailto:, tel:, whatsapp:) → analisis terbatas
    if parsed.scheme in url_utils.SPECIAL_SCHEMES:
        v = scoring.build_verdict(
            [Finding("SPECIAL_SCHEME",
                     f"Link berskema '{parsed.scheme}:' — bukan alamat web. "
                     "Periksa nomor/alamat tujuannya secara manual.",
                     0, "info")],
            evidence={"lexical": True},
        )
        return _serialize(raw_url, parsed, None, None, v)

    # ── 2. Heuristik offline pada URL input ──
    findings: list[Finding] = heuristics.run_all(parsed)

    # ── 3. Analisis jaringan ──
    net = await network.analyze(parsed.cleaned, parsed.host, parsed.scheme)
    findings += net.findings

    # ── 4. Bila URL final beda domain (short link!), analisis ulang ──
    final_parsed = parsed
    if net.final_url and net.final_url != parsed.cleaned:
        final_parsed = url_utils.parse(net.final_url)
        if final_parsed.registered_domain != parsed.registered_domain:
            if parsed.is_shortener:
                findings.append(Finding("SHORTENER_EXPANDED",
                    f"Short link di-expand: tujuan aslinya adalah {final_parsed.host}.",
                    5, "info"))
            # Temuan heuristik terhadap tujuan AKHIR (yang sesungguhnya dinilai)
            findings += heuristics.run_all(final_parsed)

    # ── 5. Reputasi domain tujuan akhir ──
    target_url = net.final_url or parsed.cleaned
    rep = await reputation.analyze(target_url, final_parsed.registered_domain)
    findings += rep.findings

    # ── 6. Verdict ──
    evidence = {
        "lexical":   True,
        "dns":       net.dns_resolved is not None,
        "ssl":       bool(net.ssl_issuer) or any(f.code.startswith("SSL") for f in net.findings),
        "redirect":  net.status_code is not None,
        "whois":     rep.domain_age_days is not None,
        "blacklist": (rep.urlhaus_listed is not None) or (rep.gsb_listed is not None),
    }
    verdict = scoring.build_verdict(findings, evidence)
    return _serialize(raw_url, final_parsed, net, rep, verdict)


def _serialize(raw_url, parsed, net, rep, verdict) -> dict:
    """Susun laporan JSON yang dikirim ke frontend / disimpan ke riwayat."""
    return {
        "input": raw_url,
        "url": {
            "cleaned": parsed.cleaned,
            "host": parsed.host,
            "registered_domain": parsed.registered_domain,
            "tld": parsed.tld,
            "is_shortener": parsed.is_shortener,
        },
        "network": None if net is None else {
            "redirect_chain": net.redirect_chain,
            "final_url": net.final_url,
            "status_code": net.status_code,
            "dns_resolved": net.dns_resolved,
            "ip_addresses": net.ip_addresses,
            "ssl_issuer": net.ssl_issuer,
            "ssl_valid_until": net.ssl_valid_until,
            "ssl_days_left": net.ssl_days_left,
            "errors": net.errors,
        },
        "reputation": None if rep is None else {
            "domain_created": rep.domain_created,
            "domain_age_days": rep.domain_age_days,
            "registrar": rep.registrar,
            "urlhaus_listed": rep.urlhaus_listed,
            "gsb_checked": rep.gsb_checked,
            "gsb_listed": rep.gsb_listed,
            "errors": rep.errors,
        },
        "verdict": {
            "risk_score": verdict.risk_score,
            "status": verdict.status,
            "category": verdict.category,
            "confidence": verdict.confidence,
            "recommendation": verdict.recommendation,
            "findings": [
                {"code": f.code, "description": f.description,
                 "weight": f.weight, "severity": f.severity}
                for f in verdict.findings
            ],
        },
    }
