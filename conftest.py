"""Root conftest.py — ensures the workspace root is on sys.path.

This allows tests to import both top-level packages (services, integrations)
and the app package (app.components, app.utils, app.pages) without any
install step.
"""
import sys
from pathlib import Path

# Add the workspace root so `import app.*` and `import services.*` both work.
sys.path.insert(0, str(Path(__file__).parent))
