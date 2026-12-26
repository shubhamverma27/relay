"""Local activity history and debug screenshot storage for Relay.

All entries written here are already scrubbed of PAN/CVV/expiry via redact.py.
Screenshots are stored locally in ~/.relay/history/screenshots/ so the owner
can inspect every agent step inside the Admin Portal's Activity History page.
"""
from __future__ import annotations

import base64
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

_SAFE_SHOT_RE = re.compile(r"^[a-z0-9_-]{8,64}\.png$")
_LOCK = threading.Lock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class HistoryStore:
    def __init__(self, vault_dir: Path):
        self.base = Path(vault_dir) / "history"
        self.events_path = self.base / "events.jsonl"
        self.shots_dir = self.base / "screenshots"
        self.handover_path = Path(vault_dir) / "handover_state.json"

    def _ensure_dirs(self) -> None:
        self.base.mkdir(parents=True, exist_ok=True)
        self.shots_dir.mkdir(parents=True, exist_ok=True)

    def save_screenshot_b64(self, b64_data: str, tag: str = "shot") -> Optional[str]:
        if not b64_data:
            return None
        try:
            raw = base64.b64decode(b64_data, validate=False)
            if not raw.startswith(b"\x89PNG\r\n\x1a\n") or len(raw) > 10_000_000:
                return None
            self._ensure_dirs()
            safe_tag = re.sub(r"[^a-z0-9_-]", "", tag.lower())[:16] or "shot"
            filename = f"{safe_tag}_{uuid.uuid4().hex[:12]}.png"
            (self.shots_dir / filename).write_bytes(raw)
            return filename
        except Exception:
            return None

    def record(
        self,
        tool: str,
        args: dict[str, Any],
        response: Any,
        status: str = "ok",
        duration_ms: int = 0,
        origin: str = "",
        screenshot: Optional[str] = None,
        note: str = "",
        max_events: int = 300,
    ) -> dict[str, Any]:
        event = {
            "id": uuid.uuid4().hex[:12],
            "ts": _utc_now(),
            "tool": tool,
            "status": status,
            "duration_ms": int(duration_ms),
            "origin": origin,
            "args": args,
            "response": response,
            "screenshot": screenshot,
            "note": note,
        }
        with _LOCK:
            self._ensure_dirs()
            with self.events_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
            self._prune_unlocked(max_events)
        return event

    def _prune_unlocked(self, max_events: int) -> None:
        if max_events <= 0 or not self.events_path.is_file():
            return
        try:
            lines = self.events_path.read_text(encoding="utf-8").splitlines()
            if len(lines) <= max_events + 20:
                return
            keep_lines = lines[-max_events:]
            drop_lines = lines[:-max_events]
            for raw in drop_lines:
                try:
                    ev = json.loads(raw)
                    shot = ev.get("screenshot")
                    if shot and _SAFE_SHOT_RE.match(shot):
                        p = self.shots_dir / shot
                        if p.exists():
                            p.unlink()
                except Exception:
                    pass
            tmp = self.events_path.with_suffix(".tmp")
            tmp.write_text("\n".join(keep_lines) + "\n", encoding="utf-8")
            tmp.replace(self.events_path)
        except Exception:
            pass

    def list_events(self, limit: int = 150) -> list[dict[str, Any]]:
        if not self.events_path.is_file():
            return []
        with _LOCK:
            lines = self.events_path.read_text(encoding="utf-8").splitlines()
        out = []
        for raw in reversed(lines[-max(1, min(limit, 1000)):]):
            try:
                out.append(json.loads(raw))
            except Exception:
                continue
        return out

    def screenshot_path(self, filename: str) -> Optional[Path]:
        if not _SAFE_SHOT_RE.match(filename or ""):
            return None
        path = (self.shots_dir / filename).resolve()
        if path.parent != self.shots_dir.resolve() or not path.is_file():
            return None
        return path

    def clear(self) -> None:
        with _LOCK:
            if self.events_path.exists():
                self.events_path.unlink()
            if self.shots_dir.is_dir():
                for p in self.shots_dir.glob("*.png"):
                    try:
                        p.unlink()
                    except Exception:
                        pass

    def stats(self) -> dict[str, Any]:
        events = self.list_events(limit=1000)
        shot_count = sum(1 for e in events if e.get("screenshot"))
        disk_bytes = 0
        if self.shots_dir.is_dir():
            for p in self.shots_dir.glob("*.png"):
                try:
                    disk_bytes += p.stat().st_size
                except Exception:
                    pass
        return {
            "total_events": len(events),
            "screenshot_count": shot_count,
            "disk_mb": round(disk_bytes / (1024 * 1024), 2),
        }
