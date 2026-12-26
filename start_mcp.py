"""Relay local stdio MCP server entrypoint."""
import os
import sys
from pathlib import Path

for name in (
    "CONTROL_PLANE_API_KEY",
    "OPENAI_API_KEY",
    "CONTROL_PLANE_TUNNEL_ID",
    "OPENAI_ADMIN_KEY",
):
    os.environ.pop(name, None)

sys.path.insert(0, str(Path(__file__).resolve().parent / "lab"))


def main() -> None:
    import relay_server

    relay_server.app.run()


if __name__ == "__main__":
    main()
