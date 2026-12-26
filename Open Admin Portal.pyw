"""Double-click launcher for the Relay Admin Portal (opens browser UI without a console window)."""
import sys
import threading
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lab"))

import admin_portal

if __name__ == "__main__":
    already = admin_portal.existing_portal_url()
    if already:
        webbrowser.open(already)
    else:
        server, ctx = admin_portal.create_server()
        ctx.sync_proxy()
        url = f"http://127.0.0.1:{server.server_port}/#{ctx.token}"
        threading.Timer(0.25, lambda: webbrowser.open(url)).start()
        server.serve_forever()
