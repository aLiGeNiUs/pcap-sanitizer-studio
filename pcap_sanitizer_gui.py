#!/usr/bin/env python3
"""
PCAP Sanitizer Studio (Qt / PySide6)
- دعم رفع أو سحب وإفلات عدة ملفات PCAP / PCAPNG / CAP دفعة واحدة
- زر مدمج لتصدير JSON نظيف ومهيأ للذكاء الاصطناعي عبر tshark (مع بديل تلقائي بـ Scapy)
- دعم ومعالجة أخطاء متكاملة لأنظمة Linux و macOS و Windows
- شريط توقيع ثابت في أسفل النافذة بسطر واحد
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

# التحقق من وجود ملف المحرك الأساسي sanitize_pcap.py
try:
    from sanitize_pcap import PcapSanitizer
except ImportError as import_err:
    PcapSanitizer = None
    IMPORT_ERROR_MSG = str(import_err)
else:
    IMPORT_ERROR_MSG = ""

ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}

# الحقول المختارة لتصدير JSON خفيف ودقيق لتحليل الذكاء الاصطناعي عبر tshark
TSHARK_AI_FIELDS = [
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ip.dst",
    "_ws.col.Protocol",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "http.host",
    "http.request.method",
    "http.request.uri",
    "tls.handshake.extensions_server_name",
    "_ws.col.Info",
]


def find_tshark() -> str | None:
    """البحث التلقائي عن أداة tshark على أنظمة Linux و macOS و Windows."""
    found = shutil.which("tshark")
    if found:
        return found

    current_os = platform.system()
    candidates: list[Path] = []
    if current_os == "Windows":
        candidates = [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark" / "tshark.exe",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Wireshark" / "tshark.exe",
        ]
    elif current_os == "Darwin":
        candidates = [
            Path("/Applications/Wireshark.app/Contents/MacOS/tshark"),
            Path("/opt/homebrew/bin/tshark"),
            Path("/usr/local/bin/tshark"),
        ]
    else:
        candidates = [
            Path("/usr/bin/tshark"),
            Path("/usr/local/bin/tshark"),
        ]

    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def export_pcap_to_json(pcap_path: Path, json_path: Path, max_packets: int = 1000) -> tuple[str, int]:
    """
    تصدير ملف PCAP إلى JSON منظم وجاهز للذكاء الاصطناعي.
    يستخدم tshark أولاً، وفي حال عدم توفره ينتقل تلقائياً إلى Scapy كبديل آمن.
    """
    tshark_bin = find_tshark()
    if tshark_bin:
        cmd = [tshark_bin, "-r", str(pcap_path), "-c", str(max_packets), "-T", "json"]
        for field in TSHARK_AI_FIELDS:
            cmd.extend(["-e", field])

        run_kwargs: dict = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 120,
        }
        # منع ظهور نافذة موجه الأوامر السوداء على ويندوز
        if platform.system() == "Windows":
            run_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

        result = subprocess.run(cmd, **run_kwargs)
        if result.returncode == 0 and result.stdout.strip():
            raw_packets = json.loads(result.stdout)
            cleaned = []
            for item in raw_packets:
                layers = item.get("_source", {}).get("layers", {})
                flat = {
                    k: (v[0] if isinstance(v, list) and len(v) == 1 else v)
                    for k, v in layers.items()
                    if v
                }
                if flat:
                    cleaned.append(flat)
            json_path.write_text(
                json.dumps(cleaned, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return "tshark", len(cleaned)

    # محرك بديل (Fallback) عبر Scapy في حال عدم تثبيت tshark
    from scapy.all import IP, TCP, UDP, PcapReader

    records = []
    with PcapReader(str(pcap_path)) as reader:
        for idx, pkt in enumerate(reader, start=1):
            if idx > max_packets:
                break
            entry: dict = {
                "frame": idx,
                "time": round(float(pkt.time), 6),
                "length": len(pkt),
                "summary": pkt.summary(),
            }
            if IP in pkt:
                entry["ip_src"] = pkt[IP].src
                entry["ip_dst"] = pkt[IP].dst
            if TCP in pkt:
                entry["protocol"] = "TCP"
                entry["src_port"] = int(pkt[TCP].sport)
                entry["dst_port"] = int(pkt[TCP].dport)
            elif UDP in pkt:
                entry["protocol"] = "UDP"
                entry["src_port"] = int(pkt[UDP].sport)
                entry["dst_port"] = int(pkt[UDP].dport)
            records.append(entry)

    json_path.write_text(
        json.dumps(records, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return "Scapy (بديل تلقائي)", len(records)


class BatchSanitizeWorker(QThread):
    """خيط خلفي لمعالجة دفعة من ملفات PCAP مع إمكانية التصدير التلقائي إلى JSON."""

    log_signal = Signal(str)
    progress_signal = Signal(int, int)
    finished_signal = Signal(list, int, int)

    def __init__(self, files: list[str], anonymize_public_ips: bool, auto_export_json: bool):
        super().__init__()
        self.files = files
        self.anonymize_public_ips = anonymize_public_ips
        self.auto_export_json = auto_export_json

    def run(self):
        sanitized_outputs: list[str] = []
        success_count = 0
        failed_count = 0
        total = len(self.files)

        for index, file_str in enumerate(self.files, start=1):
            if self.isInterruptionRequested():
                self.log_signal.emit("[!] تم إيقاف المعالجة بناءً على طلب المستخدم.")
                break

            src = Path(file_str)
            self.log_signal.emit(f"\n[{index}/{total}] جاري تنقية الملف: {src.name}")

            if not src.is_file():
                self.log_signal.emit(f"    [خطأ] الملف غير موجود أو تعذر الوصول إليه: {src}")
                failed_count += 1
                self.progress_signal.emit(index, total)
                continue

            out_pcap = src.with_name(f"{src.stem}_safe.pcap")
            try:
                sanitizer = PcapSanitizer(anonymize_public_ips=self.anonymize_public_ips)
                sanitizer.sanitize_file(str(src), str(out_pcap))
                sanitized_outputs.append(str(out_pcap))
                success_count += 1

                self.log_signal.emit(
                    f"    [+] تم بنجاح | الحزم: {sanitizer.stats['total_packets']} "
                    f"| IPs مخفية: {len(sanitizer.ip_map)} "
                    f"| MACs مخفية: {len(sanitizer.mac_map)} "
                    f"| بيانات محجوبة: {sanitizer.stats['redacted_payloads']}"
                )
                self.log_signal.emit(f"    [+] الحفظ في: {out_pcap}")

                if self.auto_export_json:
                    out_json = out_pcap.with_suffix(".json")
                    engine, count = export_pcap_to_json(out_pcap, out_json)
                    self.log_signal.emit(
                        f"    [+] تصدير JSON ({engine}): {count} حزمة -> {out_json.name}"
                    )

            except PermissionError:
                failed_count += 1
                self.log_signal.emit(
                    f"    [خطأ صلاحيات] لا توجد صلاحية كتابة في المجلد: {src.parent}"
                )
            except Exception as exc:
                failed_count += 1
                self.log_signal.emit(f"    [خطأ أثناء المعالجة] {exc}")

            self.progress_signal.emit(index, total)

        self.finished_signal.emit(sanitized_outputs, success_count, failed_count)


class BatchJsonExportWorker(QThread):
    """خيط خلفي لتصدير ملف أو عدة ملفات PCAP إلى صيغة JSON."""

    log_signal = Signal(str)
    progress_signal = Signal(int, int)
    finished_signal = Signal(int, int)

    def __init__(self, pcap_files: list[str]):
        super().__init__()
        self.pcap_files = pcap_files

    def run(self):
        success = 0
        failed = 0
        total = len(self.pcap_files)

        for index, file_str in enumerate(self.pcap_files, start=1):
            if self.isInterruptionRequested():
                self.log_signal.emit("[!] تم إيقاف التصدير.")
                break

            src = Path(file_str)
            out_json = src.with_suffix(".json")
            self.log_signal.emit(f"[{index}/{total}] جاري تصدير JSON للملف: {src.name}")

            try:
                engine, count = export_pcap_to_json(src, out_json)
                success += 1
                self.log_signal.emit(
                    f"    [+] تم التصدير عبر {engine} ({count} حزمة) -> {out_json}"
                )
            except PermissionError:
                failed += 1
                self.log_signal.emit(
                    f"    [خطأ صلاحيات] تعذر حفظ ملف JSON في: {out_json.parent}"
                )
            except Exception as exc:
                failed += 1
                self.log_signal.emit(f"    [خطأ أثناء التصدير] {exc}")

            self.progress_signal.emit(index, total)

        self.finished_signal.emit(success, failed)


class DropZone(QLabel):
    """منطقة سحب وإفلات تدعم استقبال عدة ملفات PCAP في وقت واحد."""

    files_dropped = Signal(list)
    clicked = Signal()

    DEFAULT_STYLE = """
        QLabel {
            border: 2px dashed #38BDF8;
            border-radius: 14px;
            background-color: #161E2E;
            color: #E2E8F0;
            font-size: 15px;
            font-weight: 500;
            padding: 34px 20px;
        }
        QLabel:hover {
            border-color: #F5C542;
            background-color: #1C263B;
        }
    """

    ACTIVE_STYLE = """
        QLabel {
            border: 2px dashed #10B981;
            border-radius: 14px;
            background-color: #122923;
            color: #FFFFFF;
            font-size: 15px;
            font-weight: bold;
            padding: 34px 20px;
        }
    """

    def __init__(self):
        super().__init__(
            "اسحب ملفات PCAP أو PCAPNG (ملف واحد أو عدة ملفات) وأفلتها هنا\n\n"
            "أو انقر لاختيار الملفات من جهازك"
        )
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet(self.DEFAULT_STYLE)

    @staticmethod
    def _extract_valid_files(mime_data) -> list[str]:
        valid: list[str] = []
        seen: set[str] = set()
        if not mime_data.hasUrls():
            return valid
        for url in mime_data.urls():
            if not url.isLocalFile():
                continue
            local_path = url.toLocalFile()
            path_obj = Path(local_path)
            if path_obj.is_file() and path_obj.suffix.lower() in ALLOWED_EXTENSIONS:
                resolved = str(path_obj)
                if resolved not in seen:
                    seen.add(resolved)
                    valid.append(resolved)
        return valid

    def dragEnterEvent(self, event: QDragEnterEvent):
        if self._extract_valid_files(event.mimeData()):
            event.acceptProposedAction()
            self.setStyleSheet(self.ACTIVE_STYLE)
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self.setStyleSheet(self.DEFAULT_STYLE)

    def dropEvent(self, event: QDropEvent):
        self.setStyleSheet(self.DEFAULT_STYLE)
        files = self._extract_valid_files(event.mimeData())
        if files:
            self.files_dropped.emit(files)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PCAP Sanitizer Studio – تأمين وتصدير ملفات الشبكة")
        # عرض مناسب لضمان بقاء شريط التوقيع في سطر واحد مريح على جميع الأنظمة
        self.setMinimumSize(860, 580)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        self.active_worker: QThread | None = None
        self.last_sanitized_files: list[str] = []

        # الحاوية الجذرية لتثبيت شريط التوقيع الأسود أسفل النافذة بالكامل
        root_widget = QWidget()
        self.setCentralWidget(root_widget)
        root_layout = QVBoxLayout(root_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # حاوية المحتوى الرئيسية
        content_widget = QWidget()
        layout = QVBoxLayout(content_widget)
        layout.setSpacing(14)
        layout.setContentsMargins(22, 20, 22, 16)

        # منطقة السحب والإفلات
        self.drop_zone = DropZone()
        self.drop_zone.files_dropped.connect(self.start_batch_sanitization)
        self.drop_zone.clicked.connect(self.open_files_dialog)
        layout.addWidget(self.drop_zone)

        # صف الخيارات
        options_row = QHBoxLayout()
        options_row.setSpacing(20)
        self.all_ips_checkbox = QCheckBox("إخفاء عناوين IP العامة أيضاً (وليس الداخلية فقط)")
        self.auto_json_checkbox = QCheckBox("تصدير JSON تلقائياً بعد تنقية كل ملف")
        options_row.addWidget(self.all_ips_checkbox)
        options_row.addWidget(self.auto_json_checkbox)
        options_row.addStretch()
        layout.addLayout(options_row)

        # صف الأزرار
        buttons_row = QHBoxLayout()
        buttons_row.setSpacing(10)

        self.browse_btn = QPushButton("رفع عدة ملفات PCAP")
        self.browse_btn.setObjectName("primaryBtn")
        self.browse_btn.setFixedHeight(40)
        self.browse_btn.clicked.connect(self.open_files_dialog)

        self.export_json_btn = QPushButton("تصدير JSON للذكاء الاصطناعي")
        self.export_json_btn.setObjectName("jsonBtn")
        self.export_json_btn.setFixedHeight(40)
        self.export_json_btn.clicked.connect(self.handle_json_export)

        self.stop_btn = QPushButton("إيقاف")
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setFixedHeight(40)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.cancel_current_task)

        self.clear_btn = QPushButton("مسح السجل")
        self.clear_btn.setObjectName("neutralBtn")
        self.clear_btn.setFixedHeight(40)
        self.clear_btn.clicked.connect(lambda: self.log_box.clear())

        buttons_row.addWidget(self.browse_btn, 2)
        buttons_row.addWidget(self.export_json_btn, 2)
        buttons_row.addWidget(self.stop_btn, 1)
        buttons_row.addWidget(self.clear_btn, 1)
        layout.addLayout(buttons_row)

        # شريط التقدم
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.progress.setTextVisible(True)
        self.progress.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.progress)

        # سجل التنفيذ
        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setPlaceholderText("سيظهر هنا تقرير التنقية ومسارات الملفات الآمنة وملفات JSON الناتجة...")
        layout.addWidget(self.log_box, 1)

        root_layout.addWidget(content_widget, 1)

        # شريط التوقيع الأسود المثبّت في أسفل النافذة بسطر واحد متوسّط
        footer_bar = QFrame()
        footer_bar.setObjectName("footerBar")
        footer_bar.setFixedHeight(42)
        footer_layout = QHBoxLayout(footer_bar)
        footer_layout.setContentsMargins(12, 0, 12, 0)
        footer_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        footer_label = QLabel()
        footer_label.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        footer_label.setTextFormat(Qt.TextFormat.RichText)
        footer_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer_label.setWordWrap(False)
        footer_label.setOpenExternalLinks(True)
        footer_label.setText(
            '<span style="white-space: nowrap; font-size: 12.5px; letter-spacing: 0.2px;">'
            '<span style="color: #94A3B8;">© 2026</span> '
            '<span style="color: #38BDF8; font-weight: bold;">The hackers</span> '
            '<span style="color: #F8FAFC; font-weight: bold;">Ali Al-Kazaly (علي عاصف)</span> '
            '<span style="color: #64748B;">–</span> '
            '<span style="color: #F5C542; font-weight: bold;">aLi GeNiUs</span>'
            '<span style="color: #334155;"> &nbsp;|&nbsp; </span>'
            '<a href="https://www.youtube.com/@aLiGeNiUs.TheHackers" '
            'style="color: #22D3EE; text-decoration: none; font-weight: bold;">'
            '🔗 https://www.youtube.com/@aLiGeNiUs.TheHackers</a>'
            '</span>'
        )
        footer_layout.addWidget(footer_label)
        root_layout.addWidget(footer_bar, 0)

        self._apply_styles()
        self._log_environment_status()

    def _apply_styles(self):
        self.setStyleSheet(
            """
            QMainWindow, QWidget {
                background-color: #0F141F;
                color: #E2E8F0;
                font-size: 13px;
            }
            QCheckBox {
                color: #CBD5E1;
                spacing: 8px;
            }
            QPushButton {
                border: none;
                border-radius: 7px;
                font-weight: bold;
                padding: 0 14px;
            }
            QPushButton#primaryBtn {
                background-color: #0284C7;
                color: #FFFFFF;
            }
            QPushButton#primaryBtn:hover { background-color: #0369A1; }
            QPushButton#jsonBtn {
                background-color: #059669;
                color: #FFFFFF;
            }
            QPushButton#jsonBtn:hover { background-color: #047857; }
            QPushButton#dangerBtn {
                background-color: #DC2626;
                color: #FFFFFF;
            }
            QPushButton#dangerBtn:hover { background-color: #B91C1C; }
            QPushButton#neutralBtn {
                background-color: #334155;
                color: #E2E8F0;
            }
            QPushButton#neutralBtn:hover { background-color: #475569; }
            QPushButton:disabled {
                background-color: #1E293B;
                color: #64748B;
            }
            QTextEdit {
                background-color: #090D16;
                border: 1px solid #1E293B;
                border-radius: 8px;
                padding: 10px;
                color: #E2E8F0;
                font-family: "JetBrains Mono", "Consolas", "Menlo", monospace;
                font-size: 12.5px;
            }
            QProgressBar {
                border: 1px solid #1E293B;
                border-radius: 6px;
                background-color: #090D16;
                color: #F8FAFC;
                height: 20px;
                font-weight: bold;
            }
            QProgressBar::chunk {
                background-color: #10B981;
                border-radius: 5px;
            }
            QFrame#footerBar {
                background-color: #000000;
                border-top: 1px solid #2A2414;
            }
            """
        )

    def _log_environment_status(self):
        os_name = platform.system()
        tshark_path = find_tshark()
        self.log_box.append(f"[*] نظام التشغيل المكتشف: {os_name} ({platform.release()})")
        if tshark_path:
            self.log_box.append(f"[*] محرك تصدير JSON: tshark متوفر ({tshark_path})")
        else:
            self.log_box.append(
                "[!] ملاحظة: أداة tshark غير مثبّتة في المسار الافتراضي؛ "
                "سيُستخدم محرك Scapy البديل تلقائياً عند تصدير JSON."
            )
        if PcapSanitizer is None:
            self.log_box.append(
                f"[خطأ حرج] تعذر استيراد sanitize_pcap.py ({IMPORT_ERROR_MSG}). "
                "تأكد من وجوده في نفس المجلد."
            )

    def open_files_dialog(self):
        if self._is_busy():
            return
        files, _ = QFileDialog.getOpenFileNames(
            self,
            "اختر ملف أو عدة ملفات شبكة",
            "",
            "ملفات الشبكة (*.pcap *.pcapng *.cap)",
        )
        if files:
            self.start_batch_sanitization(files)

    def start_batch_sanitization(self, files: list[str]):
        if self._is_busy():
            return
        if PcapSanitizer is None:
            QMessageBox.critical(
                self,
                "ملف ناقص",
                "ملف sanitize_pcap.py غير موجود في نفس المجلد.\n"
                "ضعه بجانب ملف الواجهة ثم أعد تشغيل الأداة.",
            )
            return

        self.last_sanitized_files.clear()
        self._set_busy(True, len(files))
        self.log_box.append(f"\n=== بدء معالجة دفعة من {len(files)} ملف(ملفات) ===")

        worker = BatchSanitizeWorker(
            files=files,
            anonymize_public_ips=self.all_ips_checkbox.isChecked(),
            auto_export_json=self.auto_json_checkbox.isChecked(),
        )
        worker.log_signal.connect(self.log_box.append)
        worker.progress_signal.connect(self._update_progress)
        worker.finished_signal.connect(self._on_sanitize_finished)
        self.active_worker = worker
        worker.start()

    def handle_json_export(self):
        if self._is_busy():
            return

        # إذا كانت هناك ملفات منقّاة للتو، تُصدّر مباشرة؛ وإلا يفتح اختيار ملفات
        target_files = list(self.last_sanitized_files)
        if not target_files:
            target_files, _ = QFileDialog.getOpenFileNames(
                self,
                "اختر ملفات PCAP لتصديرها إلى JSON",
                "",
                "ملفات الشبكة (*.pcap *.pcapng *.cap)",
            )
        if not target_files:
            return

        self._set_busy(True, len(target_files))
        self.log_box.append(f"\n=== بدء تصدير JSON لـ {len(target_files)} ملف(ملفات) ===")

        worker = BatchJsonExportWorker(target_files)
        worker.log_signal.connect(self.log_box.append)
        worker.progress_signal.connect(self._update_progress)
        worker.finished_signal.connect(self._on_json_finished)
        self.active_worker = worker
        worker.start()

    def cancel_current_task(self):
        if self.active_worker and self.active_worker.isRunning():
            self.active_worker.requestInterruption()
            self.stop_btn.setEnabled(False)
            self.log_box.append("[*] جاري إيقاف المهمة بأمان بعد انتهاء الملف الحالي...")

    def _is_busy(self) -> bool:
        return bool(self.active_worker and self.active_worker.isRunning())

    def _set_busy(self, busy: bool, total_items: int = 0):
        self.drop_zone.setEnabled(not busy)
        self.browse_btn.setEnabled(not busy)
        self.export_json_btn.setEnabled(not busy)
        self.all_ips_checkbox.setEnabled(not busy)
        self.auto_json_checkbox.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)

        self.progress.setVisible(busy)
        if busy:
            self.progress.setRange(0, max(total_items, 1))
            self.progress.setValue(0)
            self.progress.setFormat(f"0 / {total_items}")

    def _update_progress(self, current: int, total: int):
        self.progress.setValue(current)
        self.progress.setFormat(f"{current} / {total}")

    def _on_sanitize_finished(self, outputs: list[str], success: int, failed: int):
        self.last_sanitized_files = outputs
        self._set_busy(False)
        self.active_worker = None
        self.log_box.append(
            f"\n=== انتهت التنقية | نجح: {success} | فشل: {failed} ==="
        )
        if outputs and not self.auto_json_checkbox.isChecked():
            self.log_box.append(
                "[*] يمكنك الآن الضغط على زر (تصدير JSON للذكاء الاصطناعي) لتحويل الملفات الآمنة الناتجة فوراً."
            )

    def _on_json_finished(self, success: int, failed: int):
        self._set_busy(False)
        self.active_worker = None
        self.log_box.append(
            f"\n=== انتهى تصدير JSON | نجح: {success} | فشل: {failed} ==="
        )

    def closeEvent(self, event):
        if self._is_busy():
            self.active_worker.requestInterruption()
            self.active_worker.wait(3000)
        event.accept()


def install_global_exception_hook():
    """التقاط الأخطاء غير المتوقعة وعرضها بوضوح بدلاً من إغلاق التطبيق فجأة."""
    def handle_exception(exc_type, exc_value, exc_tb):
        details = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        if QApplication.instance():
            QMessageBox.critical(
                None,
                "خطأ غير متوقع",
                f"حدث خطأ أثناء تشغيل الأداة:\n{exc_value}\n\n{details[-600:]}",
            )
        else:
            sys.stderr.write(details)

    sys.excepthook = handle_exception


if __name__ == "__main__":
    install_global_exception_hook()
    app = QApplication(sys.argv)
    app.setApplicationName("PCAP Sanitizer Studio")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())