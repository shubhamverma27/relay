"""Launch the local Relay Admin Portal in your browser."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lab"))

if __name__ == "__main__":
    import admin_portal

    admin_portal.main(open_browser="--no-browser" not in sys.argv)
