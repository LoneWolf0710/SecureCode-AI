# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for bundling the SecureCode AI Windows desktop backend."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

BACKEND_DIR = Path(SPECPATH).resolve()
ROOT_DIR = BACKEND_DIR.parent
FRONTEND_DIST = ROOT_DIR / "frontend" / "dist"

datas = [
    (str(BACKEND_DIR / "apps" / "static_crosscheck" / "rules"), "apps/static_crosscheck/rules"),
    (str(BACKEND_DIR / "apps" / "static_crosscheck" / "eslint.config.mjs"), "apps/static_crosscheck"),
    (str(BACKEND_DIR / "apps" / "static_crosscheck" / "taxonomy_map.json"), "apps/static_crosscheck"),
]

if FRONTEND_DIST.exists():
    datas.append((str(FRONTEND_DIST), "frontend_dist"))

eslint_tool = BACKEND_DIR / ".eslint-tool"
if eslint_tool.exists():
    datas.append((str(eslint_tool), ".eslint-tool"))

binaries = []
hiddenimports = [
    "waitress",
    "whitenoise",
    "whitenoise.middleware",
    "rest_framework",
    "rest_framework_simplejwt",
    "corsheaders",
    "django_filters",
    "celery",
    "radon",
    "git",
]

for pkg in (
    "bandit",
    "semgrep",
    "semdep",
    "radon",
    "django",
    "celery",
    "kombu",
    "billiard",
    "vine",
    "rest_framework",
    "rest_framework_simplejwt",
    "django_filters",
    "corsheaders",
):
    pkg_datas, pkg_bins, pkg_hidden = collect_all(pkg)
    datas += pkg_datas
    binaries += pkg_bins
    hiddenimports += pkg_hidden

# Include top-level mypyc compiled extensions used by semdep/semgrep
for sp_dir in (ROOT_DIR / ".venv" / "Lib" / "site-packages",):
    if sp_dir.exists():
        for pyd in sp_dir.glob("*__mypyc*.pyd"):
            binaries.append((str(pyd), "."))

hiddenimports += collect_submodules("apps")
hiddenimports += collect_submodules("config")

a = Analysis(
    [str(BACKEND_DIR / "desktop_server.py")],
    pathex=[str(BACKEND_DIR)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "PyQt5", "PyQt6", "PySide6"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="securecode-backend",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="securecode-backend",
)
