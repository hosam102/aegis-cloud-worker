from __future__ import annotations

import signal
import sys
import threading

from .config import get_settings


def main() -> None:
    settings = get_settings()
    try:
        import uvicorn  # type: ignore
        print(f"[AEGIS-Backend] Starting FastAPI/Uvicorn server on {settings.host}:{settings.port}", flush=True)
        uvicorn.run(
            "aegis_backend.main:app",
            host=settings.host,
            port=settings.port,
            log_level="warning",
        )
        return
    except ImportError:
        pass

    from .local_bridge import start_bridge_server

    server, service = start_bridge_server(settings)
    print(
        f"[AEGIS-Backend] FastAPI not installed; running Python 3.11 stdlib bridge on http://{settings.host}:{settings.port}",
        flush=True,
    )

    stopping = False

    def shutdown_handler(_signum: int, _frame) -> None:
        nonlocal stopping
        if stopping:
            return
        stopping = True
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    try:
        server.serve_forever()
    finally:
        server.server_close()
        service.worker.stop()
        service.db.close()


if __name__ == "__main__":
    main()
