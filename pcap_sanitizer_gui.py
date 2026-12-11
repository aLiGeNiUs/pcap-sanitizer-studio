#!/usr/bin/env python3
"""
PCAP Sanitizer Studio v1.2.0 (Qt / PySide6)
- دعم متعدد اللغات (7 لغات): العربية، الإنكليزية، الفرنسية، الإسبانية، الروسية، الصينية، الهندية
- تبديل تلقائي لاتجاه الواجهة (RTL / LTR) وحفظ اللغة المفضلة تلقائياً
- زر تبديل وضع ملء الشاشة (F11) مع دعم الخروج عبر Esc وإصلاح كامل للتكبير على Linux/GNOME
- دعم رفع أو سحب وإفلات عدة ملفات PCAP / PCAPNG / CAP دفعة واحدة
- تصدير JSON نظيف ومهيأ للذكاء الاصطناعي عبر tshark (مع بديل تلقائي بـ Scapy)
- ربط مباشر مع Ollama لتحليل ملفات JSON أمنياً بلغة الواجهة المختارة وبث التقرير لحظياً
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

from PySide6.QtCore import QEvent, QSettings, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QKeySequence, QShortcut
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

SUPPORTED_LANGUAGES = [
    ("ar", "العربية (Arabic)"),
    ("en", "English"),
    ("fr", "Français"),
    ("es", "Español"),
    ("ru", "Русский"),
    ("zh", "中文 (简体)"),
    ("hi", "हिन्दी (Hindi)"),
]

TRANSLATIONS: dict[str, dict[str, str]] = {
    "ar": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – تأمين وتحليل ملفات الشبكة",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 اللغة:",
        "btn_fullscreen": "⛶ ملء الشاشة (F11)",
        "btn_exit_fullscreen": "🗗 خروج من ملء الشاشة (F11)",
        "drop_zone": (
            "اسحب ملفات PCAP أو PCAPNG (ملف واحد أو عدة ملفات) وأفلتها هنا\n"
            "أو انقر لاختيار الملفات من جهازك"
        ),
        "chk_all_ips": "إخفاء عناوين IP العامة أيضاً (وليس الداخلية فقط)",
        "chk_auto_json": "تصدير JSON تلقائياً بعد تنقية كل ملف",
        "chk_auto_ollama": "تحليل تلقائي عبر Ollama بعد التصدير",
        "btn_browse": "رفع عدة ملفات PCAP",
        "btn_export_json": "تصدير JSON للذكاء الاصطناعي",
        "btn_stop": "إيقاف",
        "btn_clear": "مسح السجلات",
        "ollama_title": "🤖 التحليل الذكي (Ollama):",
        "ollama_url_placeholder": "رابط خادم Ollama",
        "btn_refresh_models": "تحديث النماذج",
        "btn_analyze_ai": "تحليل JSON عبر Ollama",
        "btn_save_report": "حفظ التقرير (.md)",
        "log_placeholder": "سجل التنقية وتصدير ملفات JSON...",
        "report_placeholder": "سيظهر هنا التقرير الأمني المفصل من Ollama عند تحليل ملفات JSON...",
        "env_os": "[*] نظام التشغيل المكتشف: {os_name} ({release})",
        "env_tshark_ok": "[*] محرك تصدير JSON: tshark متوفر ({path})",
        "env_tshark_missing": "[!] ملاحظة: أداة tshark غير مثبّتة؛ سيُستخدم محرك Scapy البديل تلقائياً عند تصدير JSON.",
        "env_import_error": "[خطأ حرج] تعذر استيراد sanitize_pcap.py ({err}).",
        "ollama_models_loaded": "[+] تم جلب {count} نموذج من Ollama بنجاح.",
        "ollama_no_models": "[!] خادم Ollama يعمل ولكن لا توجد نماذج محمّلة حالياً.",
        "ollama_conn_err": "[!] تعذر الاتصال بخادم Ollama على {url}. تأكد من تشغيله أولاً.",
        "dlg_select_pcap_title": "اختر ملف أو عدة ملفات شبكة",
        "dlg_pcap_filter": "ملفات الشبكة (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "ملف ناقص",
        "dlg_missing_file_body": "ملف sanitize_pcap.py غير موجود في نفس المجلد.",
        "dlg_select_json_export_title": "اختر ملفات PCAP لتصديرها إلى JSON",
        "dlg_select_json_ai_title": "اختر ملف أو عدة ملفات JSON لتحليلها عبر Ollama",
        "dlg_json_filter": "ملفات JSON (*.json)",
        "dlg_warn_title": "تنبيه",
        "dlg_warn_no_model": "يرجى اختيار أو كتابة اسم نموذج Ollama أولاً.",
        "dlg_no_report_title": "لا يوجد تقرير",
        "dlg_no_report_body": "مربع التقرير الأمني فارغ حالياً.",
        "dlg_save_report_title": "حفظ تقرير التحليل الأمني",
        "dlg_report_saved": "[+] تم حفظ التقرير الأمني في: {path}",
        "log_batch_start": "\n=== بدء معالجة دفعة من {count} ملف(ملفات) ===",
        "log_json_start": "\n=== بدء تصدير JSON لـ {count} ملف(ملفات) ===",
        "log_ollama_start": "\n[*] إرسال {count} ملف JSON للتحليل عبر Ollama ({model})...",
        "log_auto_ollama": "[*] تشغيل التحليل التلقائي عبر Ollama لـ {count} ملف JSON...",
        "log_stopping": "[*] جاري إيقاف المهمة بأمان...",
        "log_sanitize_done": "\n=== انتهت التنقية | نجح: {ok} | فشل: {fail} ===",
        "log_json_done": "\n=== انتهى تصدير JSON | نجح: {ok} | فشل: {fail} ===",
        "worker_stopped_user": "[!] تم إيقاف المعالجة بناءً على طلب المستخدم.",
        "worker_sanitizing": "\n[{idx}/{total}] جاري تنقية الملف: {name}",
        "worker_file_missing": "    [خطأ] الملف غير موجود أو تعذر الوصول إليه: {path}",
        "worker_sanitize_ok": "    [+] تم بنجاح | الحزم: {pkts} | IPs مخفية: {ips} | MACs مخفية: {macs} | بيانات محجوبة: {redacted}",
        "worker_saved_to": "    [+] الحفظ في: {path}",
        "worker_json_ok": "    [+] تصدير JSON ({engine}): {count} حزمة -> {name}",
        "worker_perm_err": "    [خطأ صلاحيات] لا توجد صلاحية كتابة في المجلد: {dir}",
        "worker_proc_err": "    [خطأ أثناء المعالجة] {err}",
        "worker_export_stopped": "[!] تم إيقاف التصدير.",
        "worker_exporting": "[{idx}/{total}] جاري تصدير JSON للملف: {name}",
        "worker_export_done": "    [+] تم التصدير عبر {engine} ({count} حزمة) -> {path}",
        "worker_json_perm_err": "    [خطأ صلاحيات] تعذر حفظ ملف JSON في: {dir}",
        "worker_export_err": "    [خطأ أثناء التصدير] {err}",
        "engine_scapy_fallback": "Scapy (بديل تلقائي)",
        "ollama_stopped": "تم إيقاف التحليل من قبل المستخدم.",
        "ollama_stream_stopped": "تم إيقاف البث من قبل المستخدم.",
        "ollama_json_missing": "[خطأ] ملف JSON غير موجود: {path}",
        "ollama_truncated": "\n... [تم اقتطاع بقية الحزم للحفاظ على سرعة ودقة النموذج]",
        "ollama_header": "\n=======================================================\n🔍 تحليل الملف [{idx}/{total}]: {name} (النموذج: {model})\n=======================================================\n\n",
        "ollama_done": "اكتمل التحليل الأمني عبر Ollama بنجاح.",
        "ollama_url_err": "تعذر الاتصال بخادم Ollama على ({url}). تأكد من تشغيل خدمة Ollama.\nالتفاصيل: {reason}",
        "ollama_err": "حدث خطأ أثناء التحليل عبر Ollama: {err}",
        "ollama_system_prompt": (
            "أنت محلل أمن سيبراني خبير في تحليل حركة الشبكات (Network Forensics & Malware Analysis). "
            "حلل بيانات حزم الشبكة بصيغة JSON التالية بدقة ووضوح باللغة العربية، وقدّم تقريراً منظماً يتضمن:\n"
            "1. ملخص عام لطبيعة الاتصالات والبروتوكولات الظاهرة.\n"
            "2. أي مؤشرات اختراق أو سلوك مشبوه (مثل اتصال C2، استعلامات DNS غريبة، منافذ غير اعتيادية، أو نقل بيانات مشبوه) مع ذكر رقم الحزمة (frame) وعنوان IP.\n"
            "3. فلاتر Wireshark مقترحة للتحقق اليدوي من النتائج.\n"
            "4. التوصيات الأمنية المختصرة.\n\n"
            "بيانات الشبكة (JSON):\n"
        ),
        "exc_title": "خطأ غير متوقع",
        "exc_body": "حدث خطأ أثناء تشغيل الأداة:\n{err}\n\n{details}",
    },
    "en": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – Network Capture Sanitization & AI Triage",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 Language:",
        "btn_fullscreen": "⛶ Fullscreen (F11)",
        "btn_exit_fullscreen": "🗗 Exit Fullscreen (F11)",
        "drop_zone": (
            "Drag and drop PCAP or PCAPNG files (single or batch) here\n"
            "or click to select files from your computer"
        ),
        "chk_all_ips": "Also anonymize public IP addresses (not only private IPs)",
        "chk_auto_json": "Auto-export JSON after sanitizing each file",
        "chk_auto_ollama": "Auto-analyze via Ollama after JSON export",
        "btn_browse": "Select PCAP Files",
        "btn_export_json": "Export AI-Ready JSON",
        "btn_stop": "Stop",
        "btn_clear": "Clear Logs",
        "ollama_title": "🤖 Local AI (Ollama):",
        "ollama_url_placeholder": "Ollama Server URL",
        "btn_refresh_models": "Refresh Models",
        "btn_analyze_ai": "Analyze JSON via Ollama",
        "btn_save_report": "Save Report (.md)",
        "log_placeholder": "Sanitization & JSON export logs will appear here...",
        "report_placeholder": "Detailed Ollama security triage report will stream here...",
        "env_os": "[*] Detected OS: {os_name} ({release})",
        "env_tshark_ok": "[*] JSON Export Engine: tshark available ({path})",
        "env_tshark_missing": "[!] Note: tshark is not installed; Scapy fallback engine will be used automatically for JSON export.",
        "env_import_error": "[CRITICAL ERROR] Failed to import sanitize_pcap.py ({err}).",
        "ollama_models_loaded": "[+] Loaded {count} model(s) from Ollama successfully.",
        "ollama_no_models": "[!] Ollama server is running, but no models are currently installed.",
        "ollama_conn_err": "[!] Could not connect to Ollama server at {url}. Make sure it is running.",
        "dlg_select_pcap_title": "Select One or More Network Capture Files",
        "dlg_pcap_filter": "Capture Files (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "Missing Core File",
        "dlg_missing_file_body": "sanitize_pcap.py was not found in the application directory.",
        "dlg_select_json_export_title": "Select PCAP Files to Export to JSON",
        "dlg_select_json_ai_title": "Select JSON File(s) to Analyze via Ollama",
        "dlg_json_filter": "JSON Files (*.json)",
        "dlg_warn_title": "Notice",
        "dlg_warn_no_model": "Please select or enter an Ollama model name first.",
        "dlg_no_report_title": "Empty Report",
        "dlg_no_report_body": "The security report panel is currently empty.",
        "dlg_save_report_title": "Save Security Analysis Report",
        "dlg_report_saved": "[+] Security report saved to: {path}",
        "log_batch_start": "\n=== Starting batch processing for {count} file(s) ===",
        "log_json_start": "\n=== Starting JSON export for {count} file(s) ===",
        "log_ollama_start": "\n[*] Sending {count} JSON file(s) to Ollama ({model})...",
        "log_auto_ollama": "[*] Auto-triggering Ollama analysis for {count} exported JSON file(s)...",
        "log_stopping": "[*] Safely stopping current task...",
        "log_sanitize_done": "\n=== Sanitization Complete | Succeeded: {ok} | Failed: {fail} ===",
        "log_json_done": "\n=== JSON Export Complete | Succeeded: {ok} | Failed: {fail} ===",
        "worker_stopped_user": "[!] Processing stopped by user request.",
        "worker_sanitizing": "\n[{idx}/{total}] Sanitizing file: {name}",
        "worker_file_missing": "    [Error] File not found or inaccessible: {path}",
        "worker_sanitize_ok": "    [+] Success | Packets: {pkts} | Anonymized IPs: {ips} | Anonymized MACs: {macs} | Redacted Payloads: {redacted}",
        "worker_saved_to": "    [+] Saved to: {path}",
        "worker_json_ok": "    [+] JSON export ({engine}): {count} packets -> {name}",
        "worker_perm_err": "    [Permission Error] No write permission in directory: {dir}",
        "worker_proc_err": "    [Processing Error] {err}",
        "worker_export_stopped": "[!] Export stopped.",
        "worker_exporting": "[{idx}/{total}] Exporting JSON for: {name}",
        "worker_export_done": "    [+] Exported via {engine} ({count} packets) -> {path}",
        "worker_json_perm_err": "    [Permission Error] Cannot save JSON file in: {dir}",
        "worker_export_err": "    [Export Error] {err}",
        "engine_scapy_fallback": "Scapy (auto fallback)",
        "ollama_stopped": "Analysis stopped by user.",
        "ollama_stream_stopped": "Streaming stopped by user.",
        "ollama_json_missing": "[Error] JSON file not found: {path}",
        "ollama_truncated": "\n... [Remaining packets truncated to preserve local model speed and accuracy]",
        "ollama_header": "\n=======================================================\n🔍 Analyzing [{idx}/{total}]: {name} (Model: {model})\n=======================================================\n\n",
        "ollama_done": "Ollama security analysis completed successfully.",
        "ollama_url_err": "Could not connect to Ollama server at ({url}). Ensure Ollama is running.\nDetails: {reason}",
        "ollama_err": "Error during Ollama analysis: {err}",
        "ollama_system_prompt": (
            "You are an expert cybersecurity analyst specializing in Network Forensics and Malware Analysis. "
            "Analyze the following JSON network packet data clearly in English and provide a structured report containing:\n"
            "1. Executive summary of observed traffic and protocols.\n"
            "2. Indicators of Compromise (IoCs) or suspicious behavior (C2 beaconing, unusual DNS queries, non-standard ports, suspicious payloads) citing frame numbers and IP addresses.\n"
            "3. Recommended Wireshark display filters for manual verification.\n"
            "4. Concise remediation and security recommendations.\n\n"
            "Network Data (JSON):\n"
        ),
        "exc_title": "Unexpected Error",
        "exc_body": "An unexpected error occurred:\n{err}\n\n{details}",
    },
    "fr": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – Anonymisation PCAP & Analyse IA Locale",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 Langue :",
        "btn_fullscreen": "⛶ Plein écran (F11)",
        "btn_exit_fullscreen": "🗗 Quitter plein écran (F11)",
        "drop_zone": (
            "Glissez-déposez un ou plusieurs fichiers PCAP / PCAPNG ici\n"
            "ou cliquez pour sélectionner des fichiers"
        ),
        "chk_all_ips": "Anonymiser aussi les adresses IP publiques (pas seulement privées)",
        "chk_auto_json": "Exporter automatiquement en JSON après nettoyage",
        "chk_auto_ollama": "Analyser automatiquement via Ollama après l'export",
        "btn_browse": "Choisir des fichiers PCAP",
        "btn_export_json": "Exporter JSON pour IA",
        "btn_stop": "Arrêter",
        "btn_clear": "Effacer",
        "ollama_title": "🤖 IA Locale (Ollama) :",
        "ollama_url_placeholder": "URL du serveur Ollama",
        "btn_refresh_models": "Actualiser modèles",
        "btn_analyze_ai": "Analyser JSON via Ollama",
        "btn_save_report": "Enregistrer (.md)",
        "log_placeholder": "Journal de nettoyage et d'exportation JSON...",
        "report_placeholder": "Le rapport de sécurité Ollama s'affichera ici en temps réel...",
        "env_os": "[*] Système détecté : {os_name} ({release})",
        "env_tshark_ok": "[*] Moteur d'export JSON : tshark disponible ({path})",
        "env_tshark_missing": "[!] Note : tshark n'est pas installé ; le moteur Scapy sera utilisé automatiquement.",
        "env_import_error": "[ERREUR CRITIQUE] Impossible d'importer sanitize_pcap.py ({err}).",
        "ollama_models_loaded": "[+] {count} modèle(s) chargé(s) depuis Ollama.",
        "ollama_no_models": "[!] Le serveur Ollama fonctionne, mais aucun modèle n'est installé.",
        "ollama_conn_err": "[!] Impossible de se connecter à Ollama sur {url}. Vérifiez qu'il est démarré.",
        "dlg_select_pcap_title": "Sélectionner un ou plusieurs fichiers réseau",
        "dlg_pcap_filter": "Fichiers réseau (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "Fichier manquant",
        "dlg_missing_file_body": "sanitize_pcap.py est introuvable dans le même dossier.",
        "dlg_select_json_export_title": "Sélectionner les fichiers PCAP à exporter en JSON",
        "dlg_select_json_ai_title": "Sélectionner les fichiers JSON à analyser via Ollama",
        "dlg_json_filter": "Fichiers JSON (*.json)",
        "dlg_warn_title": "Attention",
        "dlg_warn_no_model": "Veuillez d'abord sélectionner ou saisir un modèle Ollama.",
        "dlg_no_report_title": "Rapport vide",
        "dlg_no_report_body": "Le panneau du rapport de sécurité est actuellement vide.",
        "dlg_save_report_title": "Enregistrer le rapport de sécurité",
        "dlg_report_saved": "[+] Rapport enregistré dans : {path}",
        "log_batch_start": "\n=== Démarrage du traitement par lot ({count} fichier(s)) ===",
        "log_json_start": "\n=== Démarrage de l'export JSON ({count} fichier(s)) ===",
        "log_ollama_start": "\n[*] Envoi de {count} fichier(s) JSON vers Ollama ({model})...",
        "log_auto_ollama": "[*] Lancement automatique de l'analyse Ollama pour {count} fichier(s) JSON...",
        "log_stopping": "[*] Arrêt sécurisé de la tâche en cours...",
        "log_sanitize_done": "\n=== Nettoyage terminé | Succès : {ok} | Échecs : {fail} ===",
        "log_json_done": "\n=== Export JSON terminé | Succès : {ok} | Échecs : {fail} ===",
        "worker_stopped_user": "[!] Traitement arrêté par l'utilisateur.",
        "worker_sanitizing": "\n[{idx}/{total}] Nettoyage du fichier : {name}",
        "worker_file_missing": "    [Erreur] Fichier introuvable ou inaccessible : {path}",
        "worker_sanitize_ok": "    [+] Succès | Paquets : {pkts} | IPs masquées : {ips} | MACs masquées : {macs} | Données masquées : {redacted}",
        "worker_saved_to": "    [+] Enregistré sous : {path}",
        "worker_json_ok": "    [+] Export JSON ({engine}) : {count} paquets -> {name}",
        "worker_perm_err": "    [Erreur de permission] Impossible d'écrire dans : {dir}",
        "worker_proc_err": "    [Erreur de traitement] {err}",
        "worker_export_stopped": "[!] Exportation arrêtée.",
        "worker_exporting": "[{idx}/{total}] Export JSON pour : {name}",
        "worker_export_done": "    [+] Exporté via {engine} ({count} paquets) -> {path}",
        "worker_json_perm_err": "    [Erreur de permission] Impossible d'enregistrer le JSON dans : {dir}",
        "worker_export_err": "    [Erreur d'export] {err}",
        "engine_scapy_fallback": "Scapy (repli automatique)",
        "ollama_stopped": "Analyse arrêtée par l'utilisateur.",
        "ollama_stream_stopped": "Flux interrompu par l'utilisateur.",
        "ollama_json_missing": "[Erreur] Fichier JSON introuvable : {path}",
        "ollama_truncated": "\n... [Paquets restants tronqués pour préserver la vitesse et la précision]",
        "ollama_header": "\n=======================================================\n🔍 Analyse [{idx}/{total}] : {name} (Modèle : {model})\n=======================================================\n\n",
        "ollama_done": "Analyse de sécurité Ollama terminée avec succès.",
        "ollama_url_err": "Connexion impossible à Ollama ({url}). Vérifiez que le service est actif.\nDétails : {reason}",
        "ollama_err": "Erreur lors de l'analyse Ollama : {err}",
        "ollama_system_prompt": (
            "Vous êtes un analyste en cybersécurité expert en criminalistique réseau (Network Forensics & Malware Analysis). "
            "Analysez les données réseau JSON suivantes en français et fournissez un rapport structuré incluant :\n"
            "1. Résumé général du trafic et des protocoles observés.\n"
            "2. Indicateurs de compromission (IoC) ou comportements suspects (C2, requêtes DNS inhabituelles, ports non standard, charges utiles suspectes) avec numéros de trames (frame) et adresses IP.\n"
            "3. Filtres d'affichage Wireshark recommandés pour vérification manuelle.\n"
            "4. Recommandations de sécurité concises.\n\n"
            "Données réseau (JSON) :\n"
        ),
        "exc_title": "Erreur inattendue",
        "exc_body": "Une erreur est survenue lors de l'exécution :\n{err}\n\n{details}",
    },
    "es": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – Sanitización PCAP y Análisis IA Local",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 Idioma:",
        "btn_fullscreen": "⛶ Pantalla completa (F11)",
        "btn_exit_fullscreen": "🗗 Salir pantalla completa (F11)",
        "drop_zone": (
            "Arrastra y suelta uno o varios archivos PCAP / PCAPNG aquí\n"
            "o haz clic para seleccionarlos desde tu equipo"
        ),
        "chk_all_ips": "Anonimizar también direcciones IP públicas (no solo privadas)",
        "chk_auto_json": "Exportar JSON automáticamente tras limpiar cada archivo",
        "chk_auto_ollama": "Analizar automáticamente con Ollama tras exportar",
        "btn_browse": "Seleccionar archivos PCAP",
        "btn_export_json": "Exportar JSON para IA",
        "btn_stop": "Detener",
        "btn_clear": "Limpiar",
        "ollama_title": "🤖 IA Local (Ollama):",
        "ollama_url_placeholder": "URL del servidor Ollama",
        "btn_refresh_models": "Actualizar modelos",
        "btn_analyze_ai": "Analizar JSON con Ollama",
        "btn_save_report": "Guardar informe (.md)",
        "log_placeholder": "Aquí aparecerá el registro de limpieza y exportación JSON...",
        "report_placeholder": "Aquí se mostrará en vivo el informe de seguridad de Ollama...",
        "env_os": "[*] Sistema detectado: {os_name} ({release})",
        "env_tshark_ok": "[*] Motor JSON: tshark disponible ({path})",
        "env_tshark_missing": "[!] Nota: tshark no está instalado; se usará Scapy automáticamente como motor alternativo.",
        "env_import_error": "[ERROR CRÍTICO] No se pudo importar sanitize_pcap.py ({err}).",
        "ollama_models_loaded": "[+] Se cargaron {count} modelo(s) desde Ollama correctamente.",
        "ollama_no_models": "[!] El servidor Ollama está activo, pero no hay modelos instalados.",
        "ollama_conn_err": "[!] No se pudo conectar con Ollama en {url}. Verifica que esté ejecutándose.",
        "dlg_select_pcap_title": "Seleccionar uno o varios archivos de red",
        "dlg_pcap_filter": "Archivos de captura (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "Archivo faltante",
        "dlg_missing_file_body": "No se encontró sanitize_pcap.py en el mismo directorio.",
        "dlg_select_json_export_title": "Seleccionar archivos PCAP para exportar a JSON",
        "dlg_select_json_ai_title": "Seleccionar archivos JSON para analizar con Ollama",
        "dlg_json_filter": "Archivos JSON (*.json)",
        "dlg_warn_title": "Aviso",
        "dlg_warn_no_model": "Por favor, selecciona o escribe primero un modelo de Ollama.",
        "dlg_no_report_title": "Informe vacío",
        "dlg_no_report_body": "El panel del informe de seguridad está vacío.",
        "dlg_save_report_title": "Guardar informe de análisis de seguridad",
        "dlg_report_saved": "[+] Informe guardado en: {path}",
        "log_batch_start": "\n=== Iniciando procesamiento por lotes de {count} archivo(s) ===",
        "log_json_start": "\n=== Iniciando exportación JSON de {count} archivo(s) ===",
        "log_ollama_start": "\n[*] Enviando {count} archivo(s) JSON a Ollama ({model})...",
        "log_auto_ollama": "[*] Iniciando análisis automático con Ollama para {count} archivo(s) JSON...",
        "log_stopping": "[*] Deteniendo la tarea de forma segura...",
        "log_sanitize_done": "\n=== Limpieza finalizada | Éxito: {ok} | Fallos: {fail} ===",
        "log_json_done": "\n=== Exportación JSON finalizada | Éxito: {ok} | Fallos: {fail} ===",
        "worker_stopped_user": "[!] Proceso detenido por el usuario.",
        "worker_sanitizing": "\n[{idx}/{total}] Sanitizando archivo: {name}",
        "worker_file_missing": "    [Error] Archivo no encontrado o inaccesible: {path}",
        "worker_sanitize_ok": "    [+] Éxito | Paquetes: {pkts} | IPs ocultas: {ips} | MACs ocultas: {macs} | Datos censurados: {redacted}",
        "worker_saved_to": "    [+] Guardado en: {path}",
        "worker_json_ok": "    [+] Exportación JSON ({engine}): {count} paquetes -> {name}",
        "worker_perm_err": "    [Error de permisos] Sin permiso de escritura en: {dir}",
        "worker_proc_err": "    [Error de procesamiento] {err}",
        "worker_export_stopped": "[!] Exportación detenida.",
        "worker_exporting": "[{idx}/{total}] Exportando JSON para: {name}",
        "worker_export_done": "    [+] Exportado vía {engine} ({count} paquetes) -> {path}",
        "worker_json_perm_err": "    [Error de permisos] No se pudo guardar el JSON en: {dir}",
        "worker_export_err": "    [Error de exportación] {err}",
        "engine_scapy_fallback": "Scapy (respaldo automático)",
        "ollama_stopped": "Análisis detenido por el usuario.",
        "ollama_stream_stopped": "Transmisión detenida por el usuario.",
        "ollama_json_missing": "[Error] Archivo JSON no encontrado: {path}",
        "ollama_truncated": "\n... [Paquetes restantes truncados para mantener velocidad y precisión]",
        "ollama_header": "\n=======================================================\n🔍 Analizando [{idx}/{total}]: {name} (Modelo: {model})\n=======================================================\n\n",
        "ollama_done": "Análisis de seguridad con Ollama completado con éxito.",
        "ollama_url_err": "No se pudo conectar con Ollama en ({url}). Verifica que el servicio esté activo.\nDetalles: {reason}",
        "ollama_err": "Error durante el análisis con Ollama: {err}",
        "ollama_system_prompt": (
            "Eres un analista experto en ciberseguridad especializado en análisis forense de redes y malware. "
            "Analiza los siguientes datos de paquetes en formato JSON en español y entrega un informe estructurado con:\n"
            "1. Resumen general del tráfico y protocolos observados.\n"
            "2. Indicadores de compromiso (IoC) o actividad sospechosa (C2, consultas DNS inusuales, puertos no estándar, cargas útiles sospechosas) citando número de trama (frame) e IP.\n"
            "3. Filtros de Wireshark recomendados para verificación manual.\n"
            "4. Recomendaciones de seguridad concisas.\n\n"
            "Datos de red (JSON):\n"
        ),
        "exc_title": "Error inesperado",
        "exc_body": "Ocurrió un error inesperado:\n{err}\n\n{details}",
    },
    "ru": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – Очистка PCAP и Локальный ИИ-анализ",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 Язык:",
        "btn_fullscreen": "⛶ Полный экран (F11)",
        "btn_exit_fullscreen": "🗗 Обычный режим (F11)",
        "drop_zone": (
            "Перетащите сюда один или несколько файлов PCAP / PCAPNG\n"
            "или нажмите, чтобы выбрать файлы на компьютере"
        ),
        "chk_all_ips": "Анонимизировать также публичные IP-адреса (не только локальные)",
        "chk_auto_json": "Автоэкспорт JSON после очистки каждого файла",
        "chk_auto_ollama": "Автоанализ через Ollama после экспорта JSON",
        "btn_browse": "Выбрать файлы PCAP",
        "btn_export_json": "Экспорт JSON для ИИ",
        "btn_stop": "Остановить",
        "btn_clear": "Очистить",
        "ollama_title": "🤖 Локальный ИИ (Ollama):",
        "ollama_url_placeholder": "URL сервера Ollama",
        "btn_refresh_models": "Обновить модели",
        "btn_analyze_ai": "Анализ JSON в Ollama",
        "btn_save_report": "Сохранить отчёт (.md)",
        "log_placeholder": "Журнал очистки и экспорта JSON...",
        "report_placeholder": "Здесь в реальном времени появится отчёт безопасности от Ollama...",
        "env_os": "[*] Обнаруженная ОС: {os_name} ({release})",
        "env_tshark_ok": "[*] Движок экспорта JSON: tshark доступен ({path})",
        "env_tshark_missing": "[!] Примечание: tshark не установлен; для экспорта JSON будет автоматически использован Scapy.",
        "env_import_error": "[КРИТИЧЕСКАЯ ОШИБКА] Не удалось импортировать sanitize_pcap.py ({err}).",
        "ollama_models_loaded": "[+] Успешно загружено моделей из Ollama: {count}.",
        "ollama_no_models": "[!] Сервер Ollama работает, но модели не установлены.",
        "ollama_conn_err": "[!] Не удалось подключиться к Ollama по адресу {url}. Убедитесь, что сервис запущен.",
        "dlg_select_pcap_title": "Выберите один или несколько файлов захвата трафика",
        "dlg_pcap_filter": "Файлы трафика (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "Отсутствует файл",
        "dlg_missing_file_body": "Файл sanitize_pcap.py не найден в каталоге программы.",
        "dlg_select_json_export_title": "Выберите файлы PCAP для экспорта в JSON",
        "dlg_select_json_ai_title": "Выберите JSON-файлы для анализа в Ollama",
        "dlg_json_filter": "Файлы JSON (*.json)",
        "dlg_warn_title": "Предупреждение",
        "dlg_warn_no_model": "Сначала выберите или введите название модели Ollama.",
        "dlg_no_report_title": "Отчёт пуст",
        "dlg_no_report_body": "Поле отчёта безопасности в данный момент пусто.",
        "dlg_save_report_title": "Сохранить отчёт анализа безопасности",
        "dlg_report_saved": "[+] Отчёт безопасности сохранён в: {path}",
        "log_batch_start": "\n=== Начало пакетной обработки файлов: {count} ===",
        "log_json_start": "\n=== Начало экспорта JSON для файлов: {count} ===",
        "log_ollama_start": "\n[*] Отправка {count} JSON-файлов в Ollama ({model})...",
        "log_auto_ollama": "[*] Автозапуск анализа Ollama для {count} JSON-файлов...",
        "log_stopping": "[*] Безопасная остановка текущей задачи...",
        "log_sanitize_done": "\n=== Очистка завершена | Успешно: {ok} | Ошибок: {fail} ===",
        "log_json_done": "\n=== Экспорт JSON завершён | Успешно: {ok} | Ошибок: {fail} ===",
        "worker_stopped_user": "[!] Обработка остановлена пользователем.",
        "worker_sanitizing": "\n[{idx}/{total}] Очистка файла: {name}",
        "worker_file_missing": "    [Ошибка] Файл не найден или недоступен: {path}",
        "worker_sanitize_ok": "    [+] Успех | Пакеты: {pkts} | Скрыто IP: {ips} | Скрыто MAC: {macs} | Замаскировано: {redacted}",
        "worker_saved_to": "    [+] Сохранено в: {path}",
        "worker_json_ok": "    [+] Экспорт JSON ({engine}): {count} пакетов -> {name}",
        "worker_perm_err": "    [Ошибка прав] Нет прав на запись в папку: {dir}",
        "worker_proc_err": "    [Ошибка обработки] {err}",
        "worker_export_stopped": "[!] Экспорт остановлен.",
        "worker_exporting": "[{idx}/{total}] Экспорт JSON для: {name}",
        "worker_export_done": "    [+] Экспортировано через {engine} ({count} пакетов) -> {path}",
        "worker_json_perm_err": "    [Ошибка прав] Не удалось сохранить JSON в: {dir}",
        "worker_export_err": "    [Ошибка экспорта] {err}",
        "engine_scapy_fallback": "Scapy (автозамена)",
        "ollama_stopped": "Анализ остановлен пользователем.",
        "ollama_stream_stopped": "Поток вывода остановлен пользователем.",
        "ollama_json_missing": "[Ошибка] JSON-файл не найден: {path}",
        "ollama_truncated": "\n... [Оставшиеся пакеты обрезаны для сохранения скорости и точности модели]",
        "ollama_header": "\n=======================================================\n🔍 Анализ [{idx}/{total}]: {name} (Модель: {model})\n=======================================================\n\n",
        "ollama_done": "Анализ безопасности в Ollama успешно завершён.",
        "ollama_url_err": "Не удалось подключиться к серверу Ollama ({url}). Проверьте, запущен ли сервис.\nПодробности: {reason}",
        "ollama_err": "Ошибка во время анализа в Ollama: {err}",
        "ollama_system_prompt": (
            "Вы — эксперт по кибербезопасности, специализирующийся на сетевой криминалистике и анализе вредоносного ПО. "
            "Проанализируйте приведённые ниже сетевые данные JSON на русском языке и подготовьте структурированный отчёт:\n"
            "1. Краткое резюме трафика и наблюдаемых протоколов.\n"
            "2. Индикаторы компрометации (IoC) и подозрительная активность (C2, аномальные DNS-запросы, нестандартные порты, подозрительные данные) с указанием номера кадра (frame) и IP.\n"
            "3. Рекомендуемые фильтры Wireshark для ручной проверки.\n"
            "4. Краткие рекомендации по безопасности.\n\n"
            "Сетевые данные (JSON):\n"
        ),
        "exc_title": "Непредвиденная ошибка",
        "exc_body": "Произошла ошибка при работе приложения:\n{err}\n\n{details}",
    },
    "zh": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – 网络流量脱敏与本地 AI 分析",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 语言:",
        "btn_fullscreen": "⛶ 全屏 (F11)",
        "btn_exit_fullscreen": "🗗 退出全屏 (F11)",
        "drop_zone": (
            "将一个或多个 PCAP / PCAPNG 文件拖放到此处\n"
            "或点击从本地选择文件"
        ),
        "chk_all_ips": "同时匿名化公网 IP 地址（不仅限于内网 IP）",
        "chk_auto_json": "脱敏完成后自动导出 JSON",
        "chk_auto_ollama": "导出 JSON 后自动调用 Ollama 分析",
        "btn_browse": "选择 PCAP 文件",
        "btn_export_json": "导出 AI 专用 JSON",
        "btn_stop": "停止",
        "btn_clear": "清空日志",
        "ollama_title": "🤖 本地 AI (Ollama):",
        "ollama_url_placeholder": "Ollama 服务地址",
        "btn_refresh_models": "刷新模型",
        "btn_analyze_ai": "通过 Ollama 分析 JSON",
        "btn_save_report": "保存报告 (.md)",
        "log_placeholder": "脱敏与 JSON 导出日志将显示在此处...",
        "report_placeholder": "Ollama 安全分析报告将在此处实时输出...",
        "env_os": "[*] 检测到操作系统: {os_name} ({release})",
        "env_tshark_ok": "[*] JSON 导出引擎: tshark 可用 ({path})",
        "env_tshark_missing": "[!] 提示: 未检测到 tshark，将自动切换至 Scapy 引擎导出 JSON。",
        "env_import_error": "[严重错误] 无法导入 sanitize_pcap.py ({err})。",
        "ollama_models_loaded": "[+] 成功从 Ollama 获取 {count} 个本地模型。",
        "ollama_no_models": "[!] Ollama 服务正在运行，但尚未安装任何模型。",
        "ollama_conn_err": "[!] 无法连接到 Ollama 服务 ({url})，请确认服务已启动。",
        "dlg_select_pcap_title": "选择一个或多个网络抓包文件",
        "dlg_pcap_filter": "抓包文件 (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "缺少核心文件",
        "dlg_missing_file_body": "当前目录中未找到 sanitize_pcap.py。",
        "dlg_select_json_export_title": "选择要导出为 JSON 的 PCAP 文件",
        "dlg_select_json_ai_title": "选择要通过 Ollama 分析的 JSON 文件",
        "dlg_json_filter": "JSON 文件 (*.json)",
        "dlg_warn_title": "提示",
        "dlg_warn_no_model": "请先选择或输入 Ollama 模型名称。",
        "dlg_no_report_title": "无报告内容",
        "dlg_no_report_body": "当前安全报告面板为空。",
        "dlg_save_report_title": "保存安全分析报告",
        "dlg_report_saved": "[+] 安全报告已保存至: {path}",
        "log_batch_start": "\n=== 开始批量处理 {count} 个文件 ===",
        "log_json_start": "\n=== 开始导出 {count} 个文件的 JSON ===",
        "log_ollama_start": "\n[*] 正在将 {count} 个 JSON 文件发送至 Ollama ({model}) 分析...",
        "log_auto_ollama": "[*] 正在自动触发 Ollama 分析 {count} 个导出的 JSON 文件...",
        "log_stopping": "[*] 正在安全停止当前任务...",
        "log_sanitize_done": "\n=== 脱敏完成 | 成功: {ok} | 失败: {fail} ===",
        "log_json_done": "\n=== JSON 导出完成 | 成功: {ok} | 失败: {fail} ===",
        "worker_stopped_user": "[!] 用户已停止处理。",
        "worker_sanitizing": "\n[{idx}/{total}] 正在脱敏文件: {name}",
        "worker_file_missing": "    [错误] 文件不存在或无法访问: {path}",
        "worker_sanitize_ok": "    [+] 成功 | 数据包: {pkts} | 匿名 IP: {ips} | 匿名 MAC: {macs} | 敏感载荷掩码: {redacted}",
        "worker_saved_to": "    [+] 已保存至: {path}",
        "worker_json_ok": "    [+] JSON 导出 ({engine}): {count} 个数据包 -> {name}",
        "worker_perm_err": "    [权限错误] 无法写入目录: {dir}",
        "worker_proc_err": "    [处理错误] {err}",
        "worker_export_stopped": "[!] 已停止导出。",
        "worker_exporting": "[{idx}/{total}] 正在导出 JSON: {name}",
        "worker_export_done": "    [+] 通过 {engine} 导出 ({count} 个数据包) -> {path}",
        "worker_json_perm_err": "    [权限错误] 无法保存 JSON 文件至: {dir}",
        "worker_export_err": "    [导出错误] {err}",
        "engine_scapy_fallback": "Scapy (自动回退)",
        "ollama_stopped": "用户已停止分析。",
        "ollama_stream_stopped": "用户已中断输出。",
        "ollama_json_missing": "[错误] 找不到 JSON 文件: {path}",
        "ollama_truncated": "\n... [为保证本地模型速度与精度，已截断剩余数据包]",
        "ollama_header": "\n=======================================================\n🔍 正在分析 [{idx}/{total}]: {name} (模型: {model})\n=======================================================\n\n",
        "ollama_done": "Ollama 安全分析已成功完成。",
        "ollama_url_err": "无法连接 Ollama 服务 ({url})，请确保 Ollama 正在运行。\n详情: {reason}",
        "ollama_err": "Ollama 分析过程中出错: {err}",
        "ollama_system_prompt": (
            "你是一位精通网络取证与恶意软件分析的网络安全专家。"
            "请使用简体中文对以下 JSON 网络流量数据进行分析，并输出结构化安全报告：\n"
            "1. 流量特征与协议分布摘要。\n"
            "2. 潜在入侵指标 (IoC) 或可疑行为（如 C2 通信、异常 DNS 查询、非常规端口、可疑载荷），请注明帧号 (frame) 与 IP。\n"
            "3. 建议用于人工复核的 Wireshark 显示过滤器。\n"
            "4. 简明的安全处置建议。\n\n"
            "网络数据 (JSON):\n"
        ),
        "exc_title": "意外错误",
        "exc_body": "运行过程中发生错误:\n{err}\n\n{details}",
    },
    "hi": {
        "window_title": "PCAP Sanitizer Studio v1.2.0 – नेटवर्क कैप्चर सुरक्षा और स्थानीय AI विश्लेषण",
        "header_title": "🛡️ PCAP Sanitizer Studio v1.2.0",
        "lang_label": "🌐 भाषा:",
        "btn_fullscreen": "⛶ फ़ुलस्क्रीन (F11)",
        "btn_exit_fullscreen": "🗗 फ़ुलस्क्रीन बंद करें (F11)",
        "drop_zone": (
            "एक या अधिक PCAP / PCAPNG फ़ाइलें यहाँ खींचें और छोड़ें\n"
            "या अपने कंप्यूटर से फ़ाइलें चुनने के लिए क्लिक करें"
        ),
        "chk_all_ips": "सार्वजनिक (Public) IP पतों को भी गुमनाम करें (केवल निजी IP नहीं)",
        "chk_auto_json": "प्रत्येक फ़ाइल साफ़ करने के बाद स्वतः JSON निर्यात करें",
        "chk_auto_ollama": "JSON निर्यात के बाद स्वतः Ollama विश्लेषण चलाएँ",
        "btn_browse": "PCAP फ़ाइलें चुनें",
        "btn_export_json": "AI के लिए JSON निर्यात करें",
        "btn_stop": "रोकें",
        "btn_clear": "लॉग साफ़ करें",
        "ollama_title": "🤖 स्थानीय AI (Ollama):",
        "ollama_url_placeholder": "Ollama सर्वर URL",
        "btn_refresh_models": "मॉडल रीफ़्रेश करें",
        "btn_analyze_ai": "Ollama से JSON विश्लेषण",
        "btn_save_report": "रिपोर्ट सहेजें (.md)",
        "log_placeholder": "सैनिटाइज़ेशन और JSON निर्यात लॉग यहाँ दिखाई देंगे...",
        "report_placeholder": "Ollama से विस्तृत सुरक्षा रिपोर्ट यहाँ लाइव दिखाई देगी...",
        "env_os": "[*] पहचाना गया OS: {os_name} ({release})",
        "env_tshark_ok": "[*] JSON निर्यात इंजन: tshark उपलब्ध है ({path})",
        "env_tshark_missing": "[!] नोट: tshark इंस्टॉल नहीं है; JSON निर्यात के लिए स्वतः Scapy का उपयोग किया जाएगा।",
        "env_import_error": "[गंभीर त्रुटि] sanitize_pcap.py आयात करने में विफल ({err})।",
        "ollama_models_loaded": "[+] Ollama से {count} मॉडल सफलतापूर्वक लोड किए गए।",
        "ollama_no_models": "[!] Ollama सर्वर चल रहा है, लेकिन कोई मॉडल इंस्टॉल नहीं है।",
        "ollama_conn_err": "[!] {url} पर Ollama सर्वर से कनेक्ट नहीं हो सका। सुनिश्चित करें कि यह चल रहा है।",
        "dlg_select_pcap_title": "एक या अधिक नेटवर्क कैप्चर फ़ाइलें चुनें",
        "dlg_pcap_filter": "कैप्चर फ़ाइलें (*.pcap *.pcapng *.cap)",
        "dlg_missing_file_title": "फ़ाइल अनुपस्थित",
        "dlg_missing_file_body": "इसी फ़ोल्डर में sanitize_pcap.py नहीं मिला।",
        "dlg_select_json_export_title": "JSON में निर्यात करने के लिए PCAP फ़ाइलें चुनें",
        "dlg_select_json_ai_title": "Ollama से विश्लेषण के लिए JSON फ़ाइलें चुनें",
        "dlg_json_filter": "JSON फ़ाइलें (*.json)",
        "dlg_warn_title": "चेतावनी",
        "dlg_warn_no_model": "कृपया पहले Ollama मॉडल का नाम चुनें या लिखें।",
        "dlg_no_report_title": "खाली रिपोर्ट",
        "dlg_no_report_body": "सुरक्षा रिपोर्ट पैनल अभी खाली है।",
        "dlg_save_report_title": "सुरक्षा विश्लेषण रिपोर्ट सहेजें",
        "dlg_report_saved": "[+] सुरक्षा रिपोर्ट यहाँ सहेजी गई: {path}",
        "log_batch_start": "\n=== {count} फ़ाइल(फ़ाइलों) की बैच प्रोसेसिंग शुरू ===",
        "log_json_start": "\n=== {count} फ़ाइल(फ़ाइलों) का JSON निर्यात शुरू ===",
        "log_ollama_start": "\n[*] {count} JSON फ़ाइलें Ollama ({model}) को भेजी जा रही हैं...",
        "log_auto_ollama": "[*] {count} निर्यातित JSON फ़ाइलों के लिए स्वतः Ollama विश्लेषण शुरू हो रहा है...",
        "log_stopping": "[*] वर्तमान कार्य को सुरक्षित रूप से रोका जा रहा है...",
        "log_sanitize_done": "\n=== सैनिटाइज़ेशन पूर्ण | सफल: {ok} | विफल: {fail} ===",
        "log_json_done": "\n=== JSON निर्यात पूर्ण | सफल: {ok} | विफल: {fail} ===",
        "worker_stopped_user": "[!] उपयोगकर्ता के अनुरोध पर प्रोसेसिंग रोकी गई।",
        "worker_sanitizing": "\n[{idx}/{total}] फ़ाइल सैनिटाइज़ हो रही है: {name}",
        "worker_file_missing": "    [त्रुटि] फ़ाइल नहीं मिली या पहुँच योग्य नहीं है: {path}",
        "worker_sanitize_ok": "    [+] सफल | पैकेट: {pkts} | गुमनाम IP: {ips} | गुमनाम MAC: {macs} | छिपाए गए डेटा: {redacted}",
        "worker_saved_to": "    [+] सहेजा गया: {path}",
        "worker_json_ok": "    [+] JSON निर्यात ({engine}): {count} पैकेट -> {name}",
        "worker_perm_err": "    [अनुमति त्रुटि] फ़ोल्डर में लिखने की अनुमति नहीं: {dir}",
        "worker_proc_err": "    [प्रोसेसिंग त्रुटि] {err}",
        "worker_export_stopped": "[!] निर्यात रोका गया।",
        "worker_exporting": "[{idx}/{total}] JSON निर्यात हो रहा है: {name}",
        "worker_export_done": "    [+] {engine} के माध्यम से निर्यातित ({count} पैकेट) -> {path}",
        "worker_json_perm_err": "    [अनुमति त्रुटि] JSON फ़ाइल यहाँ सहेजी नहीं जा सकी: {dir}",
        "worker_export_err": "    [निर्यात त्रुटि] {err}",
        "engine_scapy_fallback": "Scapy (स्वचालित विकल्प)",
        "ollama_stopped": "उपयोगकर्ता द्वारा विश्लेषण रोका गया।",
        "ollama_stream_stopped": "उपयोगकर्ता द्वारा स्ट्रीमिंग रोकी गई।",
        "ollama_json_missing": "[त्रुटि] JSON फ़ाइल नहीं मिली: {path}",
        "ollama_truncated": "\n... [स्थानीय मॉडल की गति और सटीकता बनाए रखने के लिए शेष पैकेट काट दिए गए]",
        "ollama_header": "\n=======================================================\n🔍 विश्लेषण [{idx}/{total}]: {name} (मॉडल: {model})\n=======================================================\n\n",
        "ollama_done": "Ollama सुरक्षा विश्लेषण सफलतापूर्वक पूरा हुआ।",
        "ollama_url_err": "Ollama सर्वर ({url}) से कनेक्ट नहीं हो सका। सुनिश्चित करें कि सेवा चल रही है।\nविवरण: {reason}",
        "ollama_err": "Ollama विश्लेषण के दौरान त्रुटि: {err}",
        "ollama_system_prompt": (
            "आप नेटवर्क फ़ोरेंसिक और मैलवेयर विश्लेषण के विशेषज्ञ साइबर सुरक्षा विश्लेषक हैं। "
            "नीचे दिए गए JSON नेटवर्क पैकेट डेटा का हिंदी में स्पष्ट विश्लेषण करें और एक संरचित रिपोर्ट दें:\n"
            "1. देखे गए ट्रैफ़िक और प्रोटोकॉल का सारांश।\n"
            "2. किसी भी संदिग्ध गतिविधि या IoC (जैसे C2 संचार, असामान्य DNS क्वेरी, गैर-मानक पोर्ट, संदिग्ध पेलोड) का विवरण फ्रेम नंबर और IP के साथ।\n"
            "3. मैन्युअल सत्यापन के लिए सुझाए गए Wireshark फ़िल्टर।\n"
            "4. संक्षिप्त सुरक्षा सुझाव।\n\n"
            "नेटवर्क डेटा (JSON):\n"
        ),
        "exc_title": "अप्रत्याशित त्रुटि",
        "exc_body": "एप्लिकेशन चलाते समय एक त्रुटि हुई:\n{err}\n\n{details}",
    },
}


def tr(lang: str, key: str, **kwargs) -> str:
    table = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    text = table.get(key, TRANSLATIONS["en"].get(key, key))
    return text.format(**kwargs) if kwargs else text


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


def export_pcap_to_json(
    pcap_path: Path, json_path: Path, lang: str = "ar", max_packets: int = 1000
) -> tuple[str, int]:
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
    return tr(lang, "engine_scapy_fallback"), len(records)


class BatchSanitizeWorker(QThread):
    """خيط خلفي لمعالجة دفعة من ملفات PCAP مع إمكانية التصدير التلقائي إلى JSON."""

    log_signal = Signal(str)
    progress_signal = Signal(int, int)
    finished_signal = Signal(list, list, int, int)

    def __init__(
        self,
        files: list[str],
        anonymize_public_ips: bool,
        auto_export_json: bool,
        lang: str,
    ):
        super().__init__()
        self.files = files
        self.anonymize_public_ips = anonymize_public_ips
        self.auto_export_json = auto_export_json
        self.lang = lang

    def run(self):
        sanitized_outputs: list[str] = []
        json_outputs: list[str] = []
        success_count = 0
        failed_count = 0
        total = len(self.files)

        for index, file_str in enumerate(self.files, start=1):
            if self.isInterruptionRequested():
                self.log_signal.emit(tr(self.lang, "worker_stopped_user"))
                break

            src = Path(file_str)
            self.log_signal.emit(
                tr(self.lang, "worker_sanitizing", idx=index, total=total, name=src.name)
            )

            if not src.is_file():
                self.log_signal.emit(tr(self.lang, "worker_file_missing", path=src))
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
                    tr(
                        self.lang,
                        "worker_sanitize_ok",
                        pkts=sanitizer.stats["total_packets"],
                        ips=len(sanitizer.ip_map),
                        macs=len(sanitizer.mac_map),
                        redacted=sanitizer.stats["redacted_payloads"],
                    )
                )
                self.log_signal.emit(tr(self.lang, "worker_saved_to", path=out_pcap))

                if self.auto_export_json:
                    out_json = out_pcap.with_suffix(".json")
                    engine, count = export_pcap_to_json(out_pcap, out_json, lang=self.lang)
                    json_outputs.append(str(out_json))
                    self.log_signal.emit(
                        tr(
                            self.lang,
                            "worker_json_ok",
                            engine=engine,
                            count=count,
                            name=out_json.name,
                        )
                    )

            except PermissionError:
                failed_count += 1
                self.log_signal.emit(tr(self.lang, "worker_perm_err", dir=src.parent))
            except Exception as exc:
                failed_count += 1
                self.log_signal.emit(tr(self.lang, "worker_proc_err", err=exc))

            self.progress_signal.emit(index, total)

        self.finished_signal.emit(sanitized_outputs, json_outputs, success_count, failed_count)


class BatchJsonExportWorker(QThread):
    """خيط خلفي لتصدير ملف أو عدة ملفات PCAP إلى صيغة JSON."""

    log_signal = Signal(str)
    progress_signal = Signal(int, int)
    finished_signal = Signal(list, int, int)

    def __init__(self, pcap_files: list[str], lang: str):
        super().__init__()
        self.pcap_files = pcap_files
        self.lang = lang

    def run(self):
        json_outputs: list[str] = []
        success = 0
        failed = 0
        total = len(self.pcap_files)

        for index, file_str in enumerate(self.pcap_files, start=1):
            if self.isInterruptionRequested():
                self.log_signal.emit(tr(self.lang, "worker_export_stopped"))
                break

            src = Path(file_str)
            out_json = src.with_suffix(".json")
            self.log_signal.emit(
                tr(self.lang, "worker_exporting", idx=index, total=total, name=src.name)
            )

            try:
                engine, count = export_pcap_to_json(src, out_json, lang=self.lang)
                json_outputs.append(str(out_json))
                success += 1
                self.log_signal.emit(
                    tr(
                        self.lang,
                        "worker_export_done",
                        engine=engine,
                        count=count,
                        path=out_json,
                    )
                )
            except PermissionError:
                failed += 1
                self.log_signal.emit(tr(self.lang, "worker_json_perm_err", dir=out_json.parent))
            except Exception as exc:
                failed += 1
                self.log_signal.emit(tr(self.lang, "worker_export_err", err=exc))

            self.progress_signal.emit(index, total)

        self.finished_signal.emit(json_outputs, success, failed)


class OllamaAnalyzeWorker(QThread):
    """خيط خلفي لإرسال بيانات JSON إلى Ollama محلياً وبث التحليل الأمني لحظياً."""

    chunk_signal = Signal(str)
    log_signal = Signal(str)
    finished_signal = Signal(bool, str)

    def __init__(self, ollama_url: str, model_name: str, json_files: list[str], lang: str):
        super().__init__()
        self.ollama_url = ollama_url.rstrip("/")
        self.model_name = model_name
        self.json_files = json_files
        self.lang = lang

    def run(self):
        try:
            for idx, jf in enumerate(self.json_files, start=1):
                if self.isInterruptionRequested():
                    self.finished_signal.emit(False, tr(self.lang, "ollama_stopped"))
                    return

                path_obj = Path(jf)
                if not path_obj.is_file():
                    self.log_signal.emit(tr(self.lang, "ollama_json_missing", path=jf))
                    continue

                raw_text = path_obj.read_text(encoding="utf-8", errors="replace")
                if len(raw_text) > 45000:
                    raw_text = raw_text[:45000] + tr(self.lang, "ollama_truncated")

                header = tr(
                    self.lang,
                    "ollama_header",
                    idx=idx,
                    total=len(self.json_files),
                    name=path_obj.name,
                    model=self.model_name,
                )
                self.chunk_signal.emit(header)

                prompt_prefix = tr(self.lang, "ollama_system_prompt")
                payload = json.dumps(
                    {
                        "model": self.model_name,
                        "prompt": prompt_prefix + raw_text,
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
                            self.finished_signal.emit(
                                False, tr(self.lang, "ollama_stream_stopped")
                            )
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

            self.finished_signal.emit(True, tr(self.lang, "ollama_done"))

        except urllib.error.URLError as url_err:
            self.finished_signal.emit(
                False,
                tr(self.lang, "ollama_url_err", url=self.ollama_url, reason=url_err.reason),
            )
        except Exception as exc:
            self.finished_signal.emit(False, tr(self.lang, "ollama_err", err=exc))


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
            font-size: 14px;
            font-weight: 500;
            padding: 16px 14px;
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
            font-size: 14px;
            font-weight: bold;
            padding: 16px 14px;
        }
    """

    def __init__(self, initial_text: str):
        super().__init__(initial_text)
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
        self.settings = QSettings("TheHackers", "PcapSanitizerStudio")
        saved_lang = str(self.settings.value("language", "ar"))
        self.current_lang = saved_lang if saved_lang in TRANSLATIONS else "ar"

        # إعداد أبعاد مرنة وأعلام نافذة صريحة لضمان عمل التكبير الكامل على جميع الشاشات وأنظمة GNOME/Wayland/X11
        self.setMinimumSize(640, 480)
        self.setMaximumSize(16777215, 16777215)
        self.setWindowFlags(
            Qt.WindowType.Window
            | Qt.WindowType.WindowMinimizeButtonHint
            | Qt.WindowType.WindowMaximizeButtonHint
            | Qt.WindowType.WindowCloseButtonHint
        )

        self.active_worker: QThread | None = None
        self.last_sanitized_files: list[str] = []
        self.last_json_files: list[str] = []
        self._was_maximized_before_fullscreen = True

        # الحاوية الجذرية لتثبيت شريط التوقيع الأسود أسفل النافذة بالكامل
        root_widget = QWidget()
        self.setCentralWidget(root_widget)
        root_layout = QVBoxLayout(root_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # حاوية المحتوى الرئيسية
        content_widget = QWidget()
        layout = QVBoxLayout(content_widget)
        layout.setSpacing(9)
        layout.setContentsMargins(18, 12, 18, 10)

        # الشريط العلوي: عنوان الأداة + زر ملء الشاشة (F11) + محوّل اللغة الفوري (7 لغات)
        top_bar = QFrame()
        top_bar.setObjectName("topBar")
        top_bar_layout = QHBoxLayout(top_bar)
        top_bar_layout.setContentsMargins(12, 7, 12, 7)
        top_bar_layout.setSpacing(10)

        self.header_title_label = QLabel()
        self.header_title_label.setStyleSheet(
            "color: #38BDF8; font-size: 15px; font-weight: bold;"
        )

        self.fullscreen_btn = QPushButton()
        self.fullscreen_btn.setObjectName("neutralBtn")
        self.fullscreen_btn.setFixedHeight(32)
        self.fullscreen_btn.clicked.connect(self.toggle_fullscreen)

        self.lang_label = QLabel()
        self.lang_label.setStyleSheet("color: #CBD5E1; font-weight: bold;")

        self.lang_combo = QComboBox()
        self.lang_combo.setMinimumWidth(150)
        for code, display_name in SUPPORTED_LANGUAGES:
            self.lang_combo.addItem(display_name, code)
        idx = self.lang_combo.findData(self.current_lang)
        if idx >= 0:
            self.lang_combo.setCurrentIndex(idx)
        self.lang_combo.currentIndexChanged.connect(self._on_language_changed)

        top_bar_layout.addWidget(self.header_title_label)
        top_bar_layout.addStretch()
        top_bar_layout.addWidget(self.fullscreen_btn)
        top_bar_layout.addWidget(self.lang_label)
        top_bar_layout.addWidget(self.lang_combo)
        layout.addWidget(top_bar)

        # اختصارات لوحة المفاتيح لوضع ملء الشاشة (F11 للتبديل و Esc للخروج)
        self.fullscreen_shortcut = QShortcut(QKeySequence(Qt.Key.Key_F11), self)
        self.fullscreen_shortcut.activated.connect(self.toggle_fullscreen)

        self.exit_fullscreen_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self.exit_fullscreen_shortcut.activated.connect(self.exit_fullscreen_if_active)

        # منطقة السحب والإفلات
        self.drop_zone = DropZone("")
        self.drop_zone.files_dropped.connect(self.start_batch_sanitization)
        self.drop_zone.clicked.connect(self.open_files_dialog)
        layout.addWidget(self.drop_zone)

        # صف الخيارات
        options_row = QHBoxLayout()
        options_row.setSpacing(14)
        self.all_ips_checkbox = QCheckBox()
        self.auto_json_checkbox = QCheckBox()
        self.auto_json_checkbox.setChecked(True)
        self.auto_ollama_checkbox = QCheckBox()
        self.auto_ollama_checkbox.setChecked(False)
        options_row.addWidget(self.all_ips_checkbox)
        options_row.addWidget(self.auto_json_checkbox)
        options_row.addWidget(self.auto_ollama_checkbox)
        options_row.addStretch()
        layout.addLayout(options_row)

        # صف أزرار المعالجة والتصدير
        buttons_row = QHBoxLayout()
        buttons_row.setSpacing(10)

        self.browse_btn = QPushButton()
        self.browse_btn.setObjectName("primaryBtn")
        self.browse_btn.setFixedHeight(36)
        self.browse_btn.clicked.connect(self.open_files_dialog)

        self.export_json_btn = QPushButton()
        self.export_json_btn.setObjectName("jsonBtn")
        self.export_json_btn.setFixedHeight(36)
        self.export_json_btn.clicked.connect(self.handle_json_export)

        self.stop_btn = QPushButton()
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setFixedHeight(36)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.cancel_current_task)

        self.clear_btn = QPushButton()
        self.clear_btn.setObjectName("neutralBtn")
        self.clear_btn.setFixedHeight(36)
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
        ollama_layout.setContentsMargins(10, 7, 10, 7)
        ollama_layout.setSpacing(8)

        self.ollama_title_label = QLabel()
        self.ollama_title_label.setStyleSheet("color: #F5C542; font-weight: bold;")

        self.ollama_url_input = QLineEdit("http://localhost:11434")
        self.ollama_url_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.ollama_url_input.setMinimumWidth(145)
        self.ollama_url_input.setMaximumWidth(210)

        self.model_combo = QComboBox()
        self.model_combo.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.model_combo.setMinimumWidth(145)
        self.model_combo.setEditable(True)
        self.model_combo.addItems(["qwen2.5-coder:3b", "llama3.2", "dolphin-mistral", "phi3"])

        self.refresh_models_btn = QPushButton()
        self.refresh_models_btn.setObjectName("neutralBtn")
        self.refresh_models_btn.setFixedHeight(34)
        self.refresh_models_btn.clicked.connect(lambda: self.refresh_ollama_models(silent=False))

        self.analyze_ai_btn = QPushButton()
        self.analyze_ai_btn.setObjectName("aiBtn")
        self.analyze_ai_btn.setFixedHeight(34)
        self.analyze_ai_btn.clicked.connect(lambda: self.handle_ollama_analysis())

        self.save_report_btn = QPushButton()
        self.save_report_btn.setObjectName("neutralBtn")
        self.save_report_btn.setFixedHeight(34)
        self.save_report_btn.clicked.connect(self.save_ai_report)

        ollama_layout.addWidget(self.ollama_title_label)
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

        self.ai_report_box = QTextEdit()
        self.ai_report_box.setReadOnly(True)

        splitter.addWidget(self.log_box)
        splitter.addWidget(self.ai_report_box)
        splitter.setSizes([450, 530])
        layout.addWidget(splitter, 1)

        root_layout.addWidget(content_widget, 1)

        # شريط التوقيع الأسود المثبّت في أسفل النافذة بسطر واحد متوسّط
        footer_bar = QFrame()
        footer_bar.setObjectName("footerBar")
        footer_bar.setFixedHeight(40)
        footer_layout = QHBoxLayout(footer_bar)
        footer_layout.setContentsMargins(10, 0, 10, 0)
        footer_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        footer_label = QLabel()
        footer_label.setMinimumWidth(0)
        footer_label.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        footer_label.setTextFormat(Qt.TextFormat.RichText)
        footer_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer_label.setWordWrap(False)
        footer_label.setOpenExternalLinks(True)
        footer_label.setText(
            '<span style="white-space: nowrap; font-size: 12px; letter-spacing: 0.2px;">'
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
        self._apply_language()
        self._log_environment_status()
        self.refresh_ollama_models(silent=True)

    def toggle_fullscreen(self):
        """تبديل وضع ملء الشاشة الكامل (F11) مع استعادة حالة التكبير السابقة عند الخروج."""
        if self.isFullScreen():
            if self._was_maximized_before_fullscreen:
                self.showMaximized()
            else:
                self.showNormal()
        else:
            self._was_maximized_before_fullscreen = self.isMaximized()
            self.showFullScreen()
        self._update_fullscreen_button_text()

    def exit_fullscreen_if_active(self):
        """الخروج الآمن من وضع ملء الشاشة عند الضغط على مفتاح Esc."""
        if self.isFullScreen():
            self.toggle_fullscreen()

    def _update_fullscreen_button_text(self):
        key = "btn_exit_fullscreen" if self.isFullScreen() else "btn_fullscreen"
        self.fullscreen_btn.setText(tr(self.current_lang, key))

    def changeEvent(self, event):
        if event.type() == QEvent.Type.WindowStateChange:
            self._update_fullscreen_button_text()
        super().changeEvent(event)

    def _on_language_changed(self):
        new_lang = self.lang_combo.currentData()
        if new_lang and new_lang in TRANSLATIONS and new_lang != self.current_lang:
            self.current_lang = new_lang
            self.settings.setValue("language", self.current_lang)
            self._apply_language()

    def _apply_language(self):
        lang = self.current_lang
        direction = (
            Qt.LayoutDirection.RightToLeft if lang == "ar" else Qt.LayoutDirection.LeftToRight
        )
        self.setLayoutDirection(direction)

        # الحفاظ على اتجاه الحقول التقنية من اليسار لليمين دائماً
        self.ollama_url_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.model_combo.setLayoutDirection(Qt.LayoutDirection.LeftToRight)

        self.setWindowTitle(tr(lang, "window_title"))
        self.header_title_label.setText(tr(lang, "header_title"))
        self.lang_label.setText(tr(lang, "lang_label"))
        self._update_fullscreen_button_text()
        self.drop_zone.setText(tr(lang, "drop_zone"))
        self.all_ips_checkbox.setText(tr(lang, "chk_all_ips"))
        self.auto_json_checkbox.setText(tr(lang, "chk_auto_json"))
        self.auto_ollama_checkbox.setText(tr(lang, "chk_auto_ollama"))
        self.browse_btn.setText(tr(lang, "btn_browse"))
        self.export_json_btn.setText(tr(lang, "btn_export_json"))
        self.stop_btn.setText(tr(lang, "btn_stop"))
        self.clear_btn.setText(tr(lang, "btn_clear"))
        self.ollama_title_label.setText(tr(lang, "ollama_title"))
        self.ollama_url_input.setPlaceholderText(tr(lang, "ollama_url_placeholder"))
        self.refresh_models_btn.setText(tr(lang, "btn_refresh_models"))
        self.analyze_ai_btn.setText(tr(lang, "btn_analyze_ai"))
        self.save_report_btn.setText(tr(lang, "btn_save_report"))
        self.log_box.setPlaceholderText(tr(lang, "log_placeholder"))
        self.ai_report_box.setPlaceholderText(tr(lang, "report_placeholder"))

    def _apply_styles(self):
        self.setStyleSheet(
            """
            QMainWindow, QWidget {
                background-color: #0F141F;
                color: #E2E8F0;
                font-size: 13px;
            }
            QFrame#topBar {
                background-color: #131A29;
                border: 1px solid #1E293B;
                border-radius: 9px;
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
                padding: 0 11px;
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
        lang = self.current_lang
        os_name = platform.system()
        tshark_path = find_tshark()
        self.log_box.append(tr(lang, "env_os", os_name=os_name, release=platform.release()))
        if tshark_path:
            self.log_box.append(tr(lang, "env_tshark_ok", path=tshark_path))
        else:
            self.log_box.append(tr(lang, "env_tshark_missing"))
        if PcapSanitizer is None:
            self.log_box.append(tr(lang, "env_import_error", err=IMPORT_ERROR_MSG))

    def refresh_ollama_models(self, silent: bool = False):
        lang = self.current_lang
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
                        self.log_box.append(
                            tr(lang, "ollama_models_loaded", count=len(models))
                        )
                elif not silent:
                    self.log_box.append(tr(lang, "ollama_no_models"))
        except Exception:
            if not silent:
                self.log_box.append(tr(lang, "ollama_conn_err", url=base_url))

    def open_files_dialog(self):
        if self._is_busy():
            return
        lang = self.current_lang
        files, _ = QFileDialog.getOpenFileNames(
            self,
            tr(lang, "dlg_select_pcap_title"),
            "",
            tr(lang, "dlg_pcap_filter"),
        )
        if files:
            self.start_batch_sanitization(files)

    def start_batch_sanitization(self, files: list[str]):
        if self._is_busy():
            return
        lang = self.current_lang
        if PcapSanitizer is None:
            QMessageBox.critical(
                self,
                tr(lang, "dlg_missing_file_title"),
                tr(lang, "dlg_missing_file_body"),
            )
            return

        self.last_sanitized_files.clear()
        self.last_json_files.clear()
        self._set_busy(True, len(files))
        self.log_box.append(tr(lang, "log_batch_start", count=len(files)))

        worker = BatchSanitizeWorker(
            files=files,
            anonymize_public_ips=self.all_ips_checkbox.isChecked(),
            auto_export_json=self.auto_json_checkbox.isChecked(),
            lang=lang,
        )
        worker.log_signal.connect(self.log_box.append)
        worker.progress_signal.connect(self._update_progress)
        worker.finished_signal.connect(self._on_sanitize_finished)
        self.active_worker = worker
        worker.start()

    def handle_json_export(self):
        if self._is_busy():
            return
        lang = self.current_lang

        target_files = list(self.last_sanitized_files)
        if not target_files:
            target_files, _ = QFileDialog.getOpenFileNames(
                self,
                tr(lang, "dlg_select_json_export_title"),
                "",
                tr(lang, "dlg_pcap_filter"),
            )
        if not target_files:
            return

        self._set_busy(True, len(target_files))
        self.log_box.append(tr(lang, "log_json_start", count=len(target_files)))

        worker = BatchJsonExportWorker(target_files, lang=lang)
        worker.log_signal.connect(self.log_box.append)
        worker.progress_signal.connect(self._update_progress)
        worker.finished_signal.connect(self._on_json_finished)
        self.active_worker = worker
        worker.start()

    def handle_ollama_analysis(self, auto_files: list[str] | None = None):
        if self._is_busy():
            return
        lang = self.current_lang

        target_jsons = list(auto_files) if auto_files else list(self.last_json_files)
        if not target_jsons:
            target_jsons, _ = QFileDialog.getOpenFileNames(
                self,
                tr(lang, "dlg_select_json_ai_title"),
                "",
                tr(lang, "dlg_json_filter"),
            )
        if not target_jsons:
            return

        model_name = self.model_combo.currentText().strip()
        if not model_name:
            QMessageBox.warning(
                self,
                tr(lang, "dlg_warn_title"),
                tr(lang, "dlg_warn_no_model"),
            )
            return

        self._set_busy(True, 0)
        self.log_box.append(
            tr(lang, "log_ollama_start", count=len(target_jsons), model=model_name)
        )

        worker = OllamaAnalyzeWorker(
            ollama_url=self.ollama_url_input.text().strip(),
            model_name=model_name,
            json_files=target_jsons,
            lang=lang,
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
        lang = self.current_lang
        content = self.ai_report_box.toPlainText().strip()
        if not content:
            QMessageBox.information(
                self,
                tr(lang, "dlg_no_report_title"),
                tr(lang, "dlg_no_report_body"),
            )
            return
        save_path, _ = QFileDialog.getSaveFileName(
            self,
            tr(lang, "dlg_save_report_title"),
            "pcap_security_report.md",
            "Markdown Files (*.md);;Text Files (*.txt)",
        )
        if save_path:
            Path(save_path).write_text(content, encoding="utf-8")
            self.log_box.append(tr(lang, "dlg_report_saved", path=save_path))

    def clear_all_views(self):
        self.log_box.clear()
        self.ai_report_box.clear()

    def cancel_current_task(self):
        if self.active_worker and self.active_worker.isRunning():
            self.active_worker.requestInterruption()
            self.stop_btn.setEnabled(False)
            self.log_box.append(tr(self.current_lang, "log_stopping"))

    def _is_busy(self) -> bool:
        return bool(self.active_worker and self.active_worker.isRunning())

    def _set_busy(self, busy: bool, total_items: int = 0):
        self.drop_zone.setEnabled(not busy)
        self.browse_btn.setEnabled(not busy)
        self.export_json_btn.setEnabled(not busy)
        self.analyze_ai_btn.setEnabled(not busy)
        self.refresh_models_btn.setEnabled(not busy)
        self.lang_combo.setEnabled(not busy)
        self.all_ips_checkbox.setEnabled(not busy)
        self.auto_json_checkbox.setEnabled(not busy)
        self.auto_ollama_checkbox.setEnabled(not busy)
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
        lang = self.current_lang
        self.last_sanitized_files = pcap_outputs
        if json_outputs:
            self.last_json_files = json_outputs
        self._set_busy(False)
        self.active_worker = None
        self.log_box.append(tr(lang, "log_sanitize_done", ok=success, fail=failed))

        if self.auto_ollama_checkbox.isChecked() and json_outputs:
            self.log_box.append(tr(lang, "log_auto_ollama", count=len(json_outputs)))
            self.handle_ollama_analysis(auto_files=json_outputs)

    def _on_json_finished(self, json_outputs: list[str], success: int, failed: int):
        lang = self.current_lang
        self.last_json_files = json_outputs
        self._set_busy(False)
        self.active_worker = None
        self.log_box.append(tr(lang, "log_json_done", ok=success, fail=failed))

        if self.auto_ollama_checkbox.isChecked() and json_outputs:
            self.log_box.append(tr(lang, "log_auto_ollama", count=len(json_outputs)))
            self.handle_ollama_analysis(auto_files=json_outputs)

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
            settings = QSettings("TheHackers", "PcapSanitizerStudio")
            lang = str(settings.value("language", "ar"))
            QMessageBox.critical(
                None,
                tr(lang, "exc_title"),
                tr(lang, "exc_body", err=exc_value, details=details[-600:]),
            )
        else:
            sys.stderr.write(details)

    sys.excepthook = handle_exception


if __name__ == "__main__":
    install_global_exception_hook()
    app = QApplication(sys.argv)
    app.setApplicationName("PCAP Sanitizer Studio")
    window = MainWindow()
    window.showMaximized()
    QTimer.singleShot(100, window.showMaximized)
    sys.exit(app.exec())