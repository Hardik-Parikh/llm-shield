from __future__ import annotations

import os

import uvicorn


def main() -> None:
    uvicorn.run(
        "llmshield.proxy.main:app",
        host="0.0.0.0",
        port=int(os.environ.get("PROXY_PORT", "8000")),
        reload=bool(os.environ.get("LLMSHIELD_RELOAD")),
    )


if __name__ == "__main__":
    main()
