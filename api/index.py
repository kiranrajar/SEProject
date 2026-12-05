"""Vercel entrypoint: exposes the RiskByte ASGI app. Locally, keep using `uvicorn app.main:app`."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.main import app  # noqa: E402,F401
