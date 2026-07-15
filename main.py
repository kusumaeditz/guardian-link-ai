"""
main.py — Guardian Link AI (FastAPI)
=====================================
Menjalankan:
    uvicorn main:app --reload
Lalu buka http://127.0.0.1:8000

Endpoint:
    GET  /            → frontend (static/index.html)
    POST /api/scan    → analisis satu URL
    GET  /api/history → 50 riwayat terakhir
    GET  /api/stats   → agregat untuk dashboard
    GET  /health      → cek server hidup
Dokumentasi otomatis Swagger: http://127.0.0.1:8000/docs
"""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from dotenv import load_dotenv

from analyzer import engine
import database

load_dotenv()          # baca .env (GSB_API_KEY bila ada)
database.init_db()     # pastikan tabel riwayat siap

app = FastAPI(
    title="Guardian Link AI",
    description="Enterprise URL & Link Security Scanner — MVP Fase 1",
    version="0.1.0",
)

# CORS longgar untuk development. Untuk produksi: batasi allow_origins!
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    # Field(min_length=4) = validasi otomatis oleh Pydantic:
    # request tanpa url / url terlalu pendek langsung ditolak 422.
    url: str = Field(min_length=4, max_length=2048,
                     description="Link apa pun yang ingin diperiksa")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/scan")
async def scan(req: ScanRequest):
    report = await engine.scan(req.url)
    if report.get("error") and report.get("verdict") is None:
        raise HTTPException(status_code=400, detail=report["error"])
    database.save_scan(report)
    return report


@app.get("/api/history")
def history(limit: int = 50):
    return database.list_history(min(limit, 200))


@app.get("/api/stats")
def statistics():
    return database.stats()
