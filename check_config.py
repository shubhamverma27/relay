import sys
from pathlib import Path


def config(exe: str, allow_localhost: bool = True) -> dict:
    return {
        "command": sys.executable,
        "args": ["-X", "utf8", str(Path(__file__).resolve().with_name("start_mcp.py"))],
        "env": {
            "OBSCURA_BIN": exe,
            "RELAY_ALLOW_LOCALHOST": "1" if allow_localhost else "0",
        },
    }
