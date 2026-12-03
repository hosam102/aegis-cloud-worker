from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int = 1, maximum: int = 10000) -> int:
    try:
        parsed = int((value or "").strip())
    except (ValueError, TypeError):
        return default
    return max(minimum, min(maximum, parsed))


@dataclass(frozen=True)
class Settings:
    api_key: str
    allow_local_lab: bool
    db_path: Path
    host: str
    port: int
    max_concurrent_jobs: int
    hard_max_duration_sec: int
    hard_max_ports: int
    hard_max_depth: int
    hard_max_concurrency: int
    gemini_model: str

    @classmethod
    def from_env(cls) -> "Settings":
        base_dir = Path(__file__).resolve().parent.parent
        raw_db = os.environ.get("AEGIS_DB_PATH", str(base_dir / "aegis_jobs.db")).strip()
        return cls(
            api_key=os.environ.get("AEGIS_API_KEY", "").strip(),
            allow_local_lab=_parse_bool(os.environ.get("ALLOW_LOCAL_LAB"), default=False),
            db_path=Path(raw_db).resolve(),
            host=os.environ.get("AEGIS_BACKEND_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_parse_int(os.environ.get("AEGIS_BACKEND_PORT") or os.environ.get("PORT"), 8000, 1, 65535),
            max_concurrent_jobs=_parse_int(os.environ.get("AEGIS_MAX_CONCURRENT_JOBS"), 2, 1, 8),
            hard_max_duration_sec=_parse_int(os.environ.get("AEGIS_HARD_MAX_DURATION_SEC"), 600, 15, 3600),
            hard_max_ports=_parse_int(os.environ.get("AEGIS_HARD_MAX_PORTS"), 1000, 5, 65535),
            hard_max_depth=_parse_int(os.environ.get("AEGIS_HARD_MAX_DEPTH"), 3, 1, 5),
            hard_max_concurrency=_parse_int(os.environ.get("AEGIS_HARD_MAX_CONCURRENCY"), 10, 1, 32),
            gemini_model=os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
        )


def get_settings() -> Settings:
    return Settings.from_env()
