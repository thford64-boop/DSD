"""
dsd/utils/helpers.py
====================
Miscellaneous helpers shared across the DSD application.
"""

import os
import platform
from datetime import datetime


def human_bytes(size: int) -> str:
    """Convert byte count to a human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size //= 1024
    return f"{size:.1f} PB"


def format_dt(iso: str) -> str:
    """Format an ISO datetime string to a friendly local format."""
    try:
        dt = datetime.fromisoformat(iso)
        return dt.strftime("%Y-%m-%d  %H:%M:%S")
    except Exception:
        return iso or "—"


def open_path_in_explorer(path: str) -> None:
    """Open a file or folder in the OS file manager."""
    system = platform.system()
    if system == "Windows":
        os.startfile(path)  # type: ignore[attr-defined]
    elif system == "Darwin":
        import subprocess
        subprocess.run(["open", path], check=False)
    else:
        import subprocess
        subprocess.run(["xdg-open", path], check=False)


def severity_sort_key(severity: str) -> int:
    return {"critical": 0, "warning": 1, "info": 2}.get(severity.lower(), 3)
