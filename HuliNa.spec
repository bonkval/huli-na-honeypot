# PyInstaller build specification for the Windows portfolio release.
from PyInstaller.utils.hooks import collect_all

datas, binaries, hiddenimports = [], [], []
for package in ("asyncssh", "geoip2", "reportlab"):
    package_datas, package_binaries, package_hidden = collect_all(package)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hidden

datas += [
    ("assets/huli_na_tripwire.ico", "assets"),
    ("assets/huli_na_tripwire.png", "assets"),
]

a = Analysis(
    ["honeypot_gui.py"],
    pathex=[], binaries=binaries, datas=datas, hiddenimports=hiddenimports,
    hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=[], noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [], name="Huli na!", debug=False,
    bootloader_ignore_signals=False, strip=False, upx=True, console=False,
    disable_windowed_traceback=False, argv_emulation=False,
    icon="assets/huli_na_tripwire.ico",
    target_arch=None, codesign_identity=None, entitlements_file=None,
)
