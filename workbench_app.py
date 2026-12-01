"""Compatibility entry point for the Cyber Security Workbench desktop UI.

The implementation lives in :mod:`app.workbench`. This shim preserves the
legacy ``import workbench_app`` entry point used by ``main.py`` and scripts.
"""
from app.workbench import run

__all__ = ["run"]
