"""Core package for byt3-lab."""

__version__ = "0.1.0"

import os
import sys

# Windows pipes and older consoles default to a legacy code page that cannot print Arabic.
os.environ.setdefault("PYTHONIOENCODING", "utf-8")  # for plugins started as child processes
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure") and (_stream.encoding or "").lower().replace("-", "") != "utf8":
        _stream.reconfigure(encoding="utf-8", errors="replace")
