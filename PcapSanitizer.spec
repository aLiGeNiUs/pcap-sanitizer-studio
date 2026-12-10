# -*- mode: python ; coding: utf-8 -*-
import sys

# ضمان تضمين المحرك وطبقات Scapy التي تُحمَّل ديناميكياً وقت التشغيل
hidden_imports = [
    "sanitize_pcap",
    "scapy.layers.l2",
    "scapy.layers.inet",
    "scapy.layers.inet6",
    "scapy.layers.dns",
    "scapy.layers.http",
    "scapy.utils",
]

# استبعاد وحدات Qt والمكتبات الثقيلة غير المستخدمة لتقليل حجم الملف التنفيذي
excluded_modules = [
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
    "PySide6.QtSql",
    "PySide6.QtTest",
    "PySide6.QtCharts",
    "tkinter",
    "matplotlib",
    "numpy",
    "scipy",
    "PIL",
]

a = Analysis(
    ["pcap_sanitizer_gui.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excluded_modules,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PcapSanitizer",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

# إنشاء حزمة تطبيق .app تلقائياً عند البناء على macOS
if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name="PcapSanitizer.app",
        icon=None,
        bundle_identifier="com.aligenius.pcapsanitizer",
    )