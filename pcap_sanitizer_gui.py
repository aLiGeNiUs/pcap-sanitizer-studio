#!/usr/bin/env python3
"""
PCAP Sanitizer Studio v1.1.0 (Qt / PySide6)
- دعم رفع أو سحب وإفلات عدة ملفات PCAP / PCAPNG / CAP دفعة واحدة
- زر مدمج لتصدير JSON نظيف ومهيأ للذكاء الاصطناعي عبر tshark (مع بديل تلقائي بـ Scapy)
- ربط مباشر مع Ollama لتحليل ملفات JSON أمنياً وبث التقرير لحظياً مع إمكانية حفظه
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
import urllib.error
import urllib.request
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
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

OLLAMA_SYSTEM_PROMPT = (
    "أنت محلل أمن سيبراني خبير في تحليل حركة الشبكات (Network Forensics & Malware Analysis). "
    "حلل بيانات حزم الشبكة بصيغة JSON التالية بدقة ووضوح باللغة العربية، وقدّم تقريراً منظماً يتضمن:\n"
    "1. ملخص عام لطبيعة الاتصالات والبروتوكولات الظاهرة.\n"
    "2. أي مؤشرات اختراق أو سلوك مشبوه (مثل اتصال C2، استعلامات DNS غريبة، منافذ غير اعتيادية، أو نقل بيانات مشبوه) مع ذكر رقم الحزمة (frame) وعنوان IP.\n"
    "3. فلاتر Wireshark مقترحة للتحقق اليدوي من النتائج.\n"
    "4. التوصيات الأمنية المختصرة.\n\n"
    "بيانات الشبكة (JSON):\n"
)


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
    finished_signal = Signal(list, list, int, int)

    def __init__(self, files: list[str], anonymize_public_ips: bool, auto_export_json: bool):
        super().__init__()
        self.files = files
        self.anonymize_public_ips = anonymize_public_ips
        self.auto_export_json = auto_export_json

    def run(self):
        sanitized_outputs: list[str] = []
        json_outputs: list[str] = []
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
                    json_outputs.append(str(out_json))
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

        self.finished_signal.emit(sanitized_outputs, json_outputs, success_count, failed_count)


class BatchJsonExportWorker(QThread):
    """خيط خلفي لتصدير ملف أو عدة ملفات PCAP إلى صيغة JSON."""

    log_signal = Signal(str)
    progress_signal = Signal(int, int)
    finished_signal = Signal(list, int, int)

    def __init__(self, pcap_files: list[str]):
        super().__init__()
        self.pcap_files = pcap_files

    def run(self):
        json_outputs: list[str] = []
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
                json_outputs.append(str(out_json))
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

        self.finished_signal.emit(json_outputs, success, failed)


class OllamaAnalyzeWorker(QThread):
    """خيط خلفي لإرسال بيانات JSON إلى Ollama محلياً وبث التحليل الأمني لحظياً."""

    chunk_signal = Signal(str)
    log_signal = Signal(str)
    finished_signal = Signal(bool, str)

    def __init__(self, ollama_url: str, model_name: str, json_files: list[str]):
        super().__init__()
        self.ollama_url = ollama_url.rstrip("/")
        self.model_name = model_name
        self.json_files = json_files

    def run(self):
        try:
            for idx, jf in enumerate(self.json_files, start=1):
                if self.isInterruptionRequested():
                    self.finished_signal.emit(False, "تم إيقاف التحليل من قبل المستخدم.")
                    return

                path_obj = Path(jf)
                if not path_obj.is_file():
                    self.log_signal.emit(f"[خطأ] ملف JSON غير موجود: {jf}")
                    continue

                raw_text = path_obj.read_text(encoding="utf-8", errors="replace")
                # تقليص الحجم إذا تجاوز 45,000 حرف لتجنب تجاوز نافذة السياق للنموذج المحلي
                if len(raw_text) > 45000:
                    raw_text = raw_text[:45000] + "\n... [تم اقتطاع بقية الحزم للحفاظ على سرعة ودقة النموذج]"

                header = f"\n{'='*55}\n🔍 تحليل الملف [{idx}/{len(self.json_files)}]: {path_obj.name} (النموذج: {self.model_name})\n{'='*55}\n\n"
                self.chunk_signal.emit(header)

                payload = json.dumps(
                    {
                        "model": self.model_name,
                        "prompt": OLLAMA_SYSTEM_PROMPT + raw_text,
                        "stream": True,
                    }
                ).encode("utf-8")

                req = urllib.request.Request(
                    f"{self.ollama_url}/api/generate",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )

                with urllib.request.urlopen(req, timeout=180) as resp:
                    for raw_line in resp:
                        if self.isInterruptionRequested():
                            self.finished_signal.emit(False, "تم إيقاف البث من قبل المستخدم.")
                            return
                        line = raw_line.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        data = json.loads(line)
                        token = data.get("response", "")
                        if token:
                            self.chunk_signal.emit(token)
                        if data.get("done"):
                            break

                self.chunk_signal.emit("\n\n")

            self.finished_signal.emit(True, "اكتمل التحليل الأمني عبر Ollama بنجاح.")

        except urllib.error.URLError as url_err:
            self.finished_signal.emit(
                False,
                f"تعذر الاتصال بخادم Ollama على ({self.ollama_url}). تأكد من تشغيل خدمة Ollama.\nالتفاصيل: {url_err.reason}",
            )
        except Exception as exc:
            self.finished_signal.emit(False, f"حدث خطأ أثناء التحليل عبر Ollama: {exc}")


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
            font-size: 14.5px;
            font-weight: 500;
            padding: 22px 16px;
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
            font-size: 14.5px;
            font-weight: bold;
            padding: 22px 16px;
        }
    """

    def __init__(self):
        super().__init__(
            "اسحب ملفات PCAP أو PCAPNG (ملف واحد أو عدة ملفات) وأفلتها هنا\n"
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
        self.setWindowTitle("PCAP Sanitizer Studio v1.1.0 – تأمين وتحليل ملفات الشبكة")
        self.setMinimumSize(940, 680)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        self.active_worker: QThread | None = None
        self.last_sanitized_files: list[str] = []
        self.last_json_files: list[str] = []

        # الحاوية الجذرية لتثبيت شريط التوقيع الأسود أسفل النافذة بالكامل
        root_widget = QWidget()
        self.setCentralWidget(root_widget)
        root_layout = QVBoxLayout(root_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # حاوية المحتوى الرئيسية
        content_widget = QWidget()
        layout = QVBoxLayout(content_widget)
        layout.setSpacing(11)
        layout.setContentsMargins(20, 16, 20, 12)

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
        self.auto_json_checkbox.setChecked(True)
        options_row.addWidget(self.all_ips_checkbox)
        options_row.addWidget(self.auto_json_checkbox)
        options_row.addStretch()
        layout.addLayout(options_row)

        # صف أزرار المعالجة والتصدير
        buttons_row = QHBoxLayout()
        buttons_row.setSpacing(10)

        self.browse_btn = QPushButton("رفع عدة ملفات PCAP")
        self.browse_btn.setObjectName("primaryBtn")
        self.browse_btn.setFixedHeight(38)
        self.browse_btn.clicked.connect(self.open_files_dialog)

        self.export_json_btn = QPushButton("تصدير JSON للذكاء الاصطناعي")
        self.export_json_btn.setObjectName("jsonBtn")
        self.export_json_btn.setFixedHeight(38)
        self.export_json_btn.clicked.connect(self.handle_json_export)

        self.stop_btn = QPushButton("إيقاف")
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setFixedHeight(38)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.cancel_current_task)

        self.clear_btn = QPushButton("مسح السجلات")
        self.clear_btn.setObjectName("neutralBtn")
        self.clear_btn.setFixedHeight(38)
        self.clear_btn.clicked.connect(self.clear_all_views)

        buttons_row.addWidget(self.browse_btn, 2)
        buttons_row.addWidget(self.export_json_btn, 2)
        buttons_row.addWidget(self.stop_btn, 1)
        buttons_row.addWidget(self.clear_btn, 1)
        layout.addLayout(buttons_row)

        # شريط التحكم بالذكاء الاصطناعي المحلي (Ollama)
        ollama_bar = QFrame()
        ollama_bar.setObjectName("ollamaBar")
        ollama_layout = QHBoxLayout(ollama_bar)
        ollama_layout.setContentsMargins(12, 8, 12, 8)
        ollama_layout.setSpacing(10)

        ollama_title = QLabel("🤖 التحليل الذكي (Ollama):")
        ollama_title.setStyleSheet("color: #F5C542; font-weight: bold;")

        self.ollama_url_input = QLineEdit("http://localhost:11434")
        self.ollama_url_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.ollama_url_input.setFixedWidth(185)
        self.ollama_url_input.setPlaceholderText("رابط خادم Ollama")

        self.model_combo = QComboBox()
        self.model_combo.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.model_combo.setMinimumWidth(175)
        self.model_combo.setEditable(True)
        self.model_combo.addItems(["llama3.2", "qwen2.5-coder", "mistral", "phi3"])

        self.refresh_models_btn = QPushButton("تحديث النماذج")
        self.refresh_models_btn.setObjectName("neutralBtn")
        self.refresh_models_btn.setFixedHeight(34)
        self.refresh_models_btn.clicked.connect(self.refresh_ollama_models)

        self.analyze_ai_btn = QPushButton("تحليل JSON عبر Ollama")
        self.analyze_ai_btn.setObjectName("aiBtn")
        self.analyze_ai_btn.setFixedHeight(34)
        self.analyze_ai_btn.clicked.connect(self.handle_ollama_analysis)

        self.save_report_btn = QPushButton("حفظ التقرير (.md)")
        self.save_report_btn.setObjectName("neutralBtn")
        self.save_report_btn.setFixedHeight(34)
        self.save_report_btn.clicked.connect(self.save_ai_report)

        ollama_layout.addWidget(ollama_title)
        ollama_layout.addWidget(self.ollama_url_input)
        ollama_layout.addWidget(self.model_combo)
        ollama_layout.addWidget(self.refresh_models_btn)
        ollama_layout.addWidget(self.analyze_ai_btn, 1)
        ollama_layout.addWidget(self.save_report_btn)
        layout.addWidget(ollama_bar)

        # شريط التقدم
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.progress.setTextVisible(True)
        self.progress.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.progress)

        # مقسم العرض: سجل العمليات + تقرير التحليل الأمني من Ollama
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setPlaceholderText("سجل التنقية وتصدير ملفات JSON...")

        self.ai_report_box = QTextEdit()
        self.ai_report_box.setReadOnly(True)
        self.ai_report_box.setPlaceholderText(
            "سيظهر هنا التقرير الأمني المفصل من Ollama عند تحليل ملفات JSON..."
        )

        splitter.addWidget(self.log_box)
        splitter.addWidget(self.ai_report_box)
        splitter.setSizes([430, 510])
        layout.addWidget(splitter, 1)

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
        self.refresh_ollama_models(silent=True)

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
            QFrame#ollamaBar {
                background-color: #131A29;
                border: 1px solid #1E293B;
                border-radius: 9px;
            }
            QLineEdit, QComboBox {
                background-color: #090D16;
                border: 1px solid #2A364F;
                border-radius: 6px;
                padding: 5px 8px;
                color: #F8FAFC;
            }
            QPushButton {
                border: none;
                border-radius: 7px;
                font-weight: bold;
                padding: 0 12px;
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
            QPushButton#aiBtn {
                background-color: #7C3AED;
                color: #FFFFFF;
            }
            QPushButton#aiBtn:hover { background-color: #6D28D9; }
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
                height: 18px;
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
                "[!] ملاحظة: أداة tshark غير مثبّتة؛ سيُستخدم محرك Scapy البديل تلقائياً عند تصدير JSON."
            )
        if PcapSanitizer is None:
            self.log_box.append(
                f"[خطأ حرج] تعذر استيراد sanitize_pcap.py ({IMPORT_ERROR_MSG})."
            )

    def refresh_ollama_models(self, silent: bool = False):
        base_url = self.ollama_url_input.text().strip().rstrip("/")
        if not base_url:
            return
        try:
            req = urllib.request.Request(f"{base_url}/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                models = [m.get("name") for m in data.get("models", []) if m.get("name")]
                if models:
                    current = self.model_combo.currentText()
                    self.model_combo.clear()
                    self.model_combo.addItems(models)
                    if current in models:
                        self.model_combo.setCurrentText(current)
                    if not silent:
                        self.log_box.append(f"[+] تم جلب {len(models)} نموذج من Ollama بنجاح.")
                elif not silent:
                    self.log_box.append("[!] خادم Ollama يعمل ولكن لا توجد نماذج محمّلة حالياً.")
        except Exception:
            if not silent:
                self.log_box.append(
                    f"[!] تعذر الاتصال بخادم Ollama على {base_url}. تأكد من تشغيله أولاً."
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
                "ملف sanitize_pcap.py غير موجود في نفس المجلد.",
            )
            return

        self.last_sanitized_files.clear()
        self.last_json_files.clear()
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

    def handle_ollama_analysis(self):
        if self._is_busy():
            return

        target_jsons = list(self.last_json_files)
        if not target_jsons:
            target_jsons, _ = QFileDialog.getOpenFileNames(
                self,
                "اختر ملف أو عدة ملفات JSON لتحليلها عبر Ollama",
                "",
                "ملفات JSON (*.json)",
            )
        if not target_jsons:
            return

        model_name = self.model_combo.currentText().strip()
        if not model_name:
            QMessageBox.warning(self, "تنبيه", "يرجى اختيار أو كتابة اسم نموذج Ollama أولاً.")
            return

        self._set_busy(True, 0)
        self.log_box.append(
            f"\n[*] إرسال {len(target_jsons)} ملف JSON للتحليل عبر Ollama ({model_name})..."
        )

        worker = OllamaAnalyzeWorker(
            ollama_url=self.ollama_url_input.text().strip(),
            model_name=model_name,
            json_files=target_jsons,
        )
        worker.chunk_signal.connect(self._append_ai_chunk)
        worker.log_signal.connect(self.log_box.append)
        worker.finished_signal.connect(self._on_ollama_finished)
        self.active_worker = worker
        worker.start()

    def _append_ai_chunk(self, text: str):
        cursor = self.ai_report_box.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        cursor.insertText(text)
        self.ai_report_box.setTextCursor(cursor)
        self.ai_report_box.ensureCursorVisible()

    def save_ai_report(self):
        content = self.ai_report_box.toPlainText().strip()
        if not content:
            QMessageBox.information(self, "لا يوجد تقرير", "مربع التقرير الأمني فارغ حالياً.")
            return
        save_path, _ = QFileDialog.getSaveFileName(
            self,
            "حفظ تقرير التحليل الأمني",
            "pcap_security_report.md",
            "Markdown Files (*.md);;Text Files (*.txt)",
        )
        if save_path:
            Path(save_path).write_text(content, encoding="utf-8")
            self.log_box.append(f"[+] تم حفظ التقرير الأمني في: {save_path}")

    def clear_all_views(self):
        self.log_box.clear()
        self.ai_report_box.clear()

    def cancel_current_task(self):
        if self.active_worker and self.active_worker.isRunning():
            self.active_worker.requestInterruption()
            self.stop_btn.setEnabled(False)
            self.log_box.append("[*] جاري إيقاف المهمة بأمان...")

    def _is_busy(self) -> bool:
        return bool(self.active_worker and self.active_worker.isRunning())

    def _set_busy(self, busy: bool, total_items: int = 0):
        self.drop_zone.setEnabled(not busy)
        self.browse_btn.setEnabled(not busy)
        self.export_json_btn.setEnabled(not busy)
        self.analyze_ai_btn.setEnabled(not busy)
        self.refresh_models_btn.setEnabled(not busy)
        self.all_ips_checkbox.setEnabled(not busy)
        self.auto_json_checkbox.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)

        self.progress.setVisible(busy)
        if busy:
            if total_items > 0:
                self.progress.setRange(0, total_items)
                self.progress.setValue(0)
                self.progress.setFormat(f"0 / {total_items}")
            else:
                self.progress.setRange(0, 0)

    def _update_progress(self, current: int, total: int):
        self.progress.setValue(current)
        self.progress.setFormat(f"{current} / {total}")

    def _on_sanitize_finished(
        self, pcap_outputs: list[str], json_outputs: list[str], success: int, failed: int
    ):
        self.last_sanitized_files = pcap_outputs
        if json_outputs:
            self.last_json_files = json_outputs
        self._set_busy(False)
        self.active_worker = None
        self.log_box.append(f"\n=== انتهت التنقية | نجح: {success} | فشل: {failed} ===")

    def _on_json_finished(self, json_outputs: list[str], success: int, failed: int):
        self.last_json_files = json_outputs
        self._set_busy(False)
        self.active_worker = None
        self.log_box.append(f"\n=== انتهى تصدير JSON | نجح: {success} | فشل: {failed} ===")

    def _on_ollama_finished(self, success: bool, message: str):
        self._set_busy(False)
        self.active_worker = None
        prefix = "[+]" if success else "[!]"
        self.log_box.append(f"{prefix} {message}")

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