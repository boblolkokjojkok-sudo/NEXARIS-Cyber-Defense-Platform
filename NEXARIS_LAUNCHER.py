"""NEXARIS Windows launcher entry point.

This is the future executable entry point. It launches the desktop Workbench
without requiring the user to type a Python command.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent
    os.chdir(root)
    try:
        from app.workbench import run
        raise SystemExit(run())
    except Exception as exc:
        try:
            import tkinter as tk
            from tkinter import messagebox
            root_ui = tk.Tk(); root_ui.withdraw()
            messagebox.showerror("NEXARIS Launcher", f"NEXARIS could not start.\n\n{exc}")
            root_ui.destroy()
        except Exception:
            print(f"NEXARIS Launcher error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
