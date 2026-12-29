"""Compatibility entry point for the original Python assistant."""

from pathlib import Path
import runpy
import sys


if __name__ == "__main__":
    assistant_dir = Path(__file__).resolve().parent / "assistant"
    sys.path.insert(0, str(assistant_dir))
    runpy.run_path(str(assistant_dir / "main.py"), run_name="__main__")
