<div align="center">

# 🛡️ PCAP Sanitizer Studio (v1.2.0)
### المنصة المتكاملة متعددة اللغات لتأمين ملفات الشبكة وتحليلها بالذكاء الاصطناعي المحلي (Ollama)
### Multi-Language Network Capture Sanitization & Local AI (Ollama) Triage Platform

[![Developer](https://img.shields.io/badge/Developer-Eng.%20Ali%20Al--Kazaly%20(%D8%B9%D9%84%D9%8A%20%D8%B9%D8%A7%D8%B5%D9%81)-0F141F?style=for-the-badge&logo=hackthebox&logoColor=F5C542)](https://www.youtube.com/@aLiGeNiUs.TheHackers)
[![Languages](https://img.shields.io/badge/UI%20Languages-7%20Languages%20(AR%7CEN%7CFR%7CES%7CRU%7CZH%7CHI)-7C3AED?style=for-the-badge)](#multilang-overview)
[![Platform](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS-0284C7?style=for-the-badge)](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)
[![AI Engine](https://img.shields.io/badge/AI%20Engine-Ollama%20Local%20LLM-10B981?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-38BDF8?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-F5C542?style=for-the-badge&logoColor=black)](LICENSE)

<br>

**📌 الانتقال السريع للدليل الكامل | Quick Documentation Jump:**
<br>
**[🇮🇶 الدليل الشامل باللغة العربية](#arabic-docs)** &nbsp;|&nbsp; **[🇬🇧 Full Documentation in English](#english-docs)**

<br>

<img src="assets/screenshot.png" alt="PCAP Sanitizer Studio Interface" width="880" style="border-radius: 12px; border: 1px solid #1E293B;" />

</div>

---

<a id="multilang-overview"></a>
## 🌐 نبذة موجزة باللغات السبع المدعومة داخل الأداة | 7-Language Quick Overview

يتضمن التطبيق **محوّل لغة فوري مدمج داخل الواجهة الرسومية** يدعم **7 لغات عالمية** مع تبديل تلقائي لاتجاه العرض (`RTL` / `LTR`) وتوليد تقارير الذكاء الاصطناعي المحلي (**Ollama**) بلغة الواجهة المختارة:

* **🇮🇶 العربية (Arabic):** أداة مفتوحة المصدر لتنقية ملفات الشبكة (`PCAP/PCAPNG`) من عناوين IP وMAC وكلمات المرور مع الحفاظ على سلامة تدفق TCP في Wireshark، وتصدير JSON، والتحليل الأمني المحلي عبر Ollama بخصوصية 100%.
* **🇬🇧 English:** Open-source cross-platform tool to anonymize IP/MAC addresses, perform length-preserving credential redaction without breaking Wireshark TCP streams, export AI-ready JSON, and run offline security triage via local Ollama models.
* **🇫🇷 Français:** Outil open-source multiplateforme pour anonymiser les fichiers `PCAP/PCAPNG`, masquer les identifiants sans casser les flux TCP dans Wireshark, exporter en JSON et lancer une analyse de sécurité locale avec Ollama.
* **🇪🇸 Español:** Herramienta multiplataforma de código abierto para anonimizar capturas `PCAP/PCAPNG`, censurar credenciales preservando la longitud de los paquetes TCP en Wireshark, exportar JSON y analizar el tráfico localmente con Ollama.
* **🇷🇺 Русский:** Открытый кроссплатформенный инструмент для анонимизации IP/MAC в файлах `PCAP/PCAPNG`, безопасного скрытия паролей и токенов без нарушения TCP-потоков Wireshark, экспорта JSON и локального ИИ-анализа через Ollama.
* **🇨🇳 中文 (简体):** 开源跨平台网络流量脱敏与分析工具，支持一致化匿名 IP/MAC、等长掩码敏感凭据（完整保留 Wireshark TCP 流）、导出 AI 专用 JSON 及本地 Ollama 离线安全分析。
* **🇮🇳 हिन्दी (Hindi):** ओपन-सोर्स क्रॉस-प्लेटफ़ॉर्म टूल जो `PCAP/PCAPNG` फ़ाइलों से IP/MAC व पासवर्ड सुरक्षित रूप से छिपाता है (Wireshark TCP स्ट्रीम को बिना तोड़े), JSON निर्यात करता है और स्थानीय Ollama AI द्वारा ऑफ़लाइन सुरक्षा विश्लेषण करता है।

---

<a id="arabic-docs"></a>
# 🇮🇶 الدليل الشامل باللغة العربية

**PCAP Sanitizer Studio** هي أداة سطح مكتب وسطر أوامر مفتوحة المصدر متعددة اللغات (**7 لغات**) مصممة لمحللي الأمن السيبراني، وفاحصي البرمجيات الخبيثة (Malware Analysis)، ومحققين الحوادث الرقمية (DFIR)؛ تعمل على تنقية ملفات الشبكة (`PCAP` / `PCAPNG` / `CAP`) من البيانات الحساسة، وتصديرها بصيغة `JSON`، وتحليلها تلقائياً داخل الواجهة عبر نماذج الذكاء الاصطناعي المحلية (**Ollama**) بخصوصية تامة 100% دون اتصال بالإنترنت.

### 📑 فهرس المحتويات (العربية)
1. [المميزات والقدرات التقنية](#-المميزات-والقدرات-التقنية)
2. [هيكل ملفات المشروع](#-هيكل-ملفات-المشروع)
3. [التشغيل السريع عبر النسخ التنفيذية الجاهزة (بدون بايثون)](#-التشغيل-السريع-عبر-النسخ-التنفيذية-الجاهزة-بدون-بايثون)
4. [التثبيت والتشغيل من الكود المصدري (لجميع الأنظمة)](#-التثبيت-والتشغيل-من-الكود-المصدري-لجميع-الأنظمة)
5. [تجهيز وربط الذكاء الاصطناعي المحلي (Ollama)](#-تجهيز-وربط-الذكاء-الاصطناعي-المحلي-ollama)
6. [دليل الاستخدام الشامل (الواجهة الرسومية + سطر الأوامر)](#-دليل-الاستخدام-الشامل-الواجهة-الرسومية--سطر-الأوامر)
7. [بناء وتغليف الملفات التنفيذية (PyInstaller)](#-بناء-وتغليف-الملفات-التنفيذية-pyinstaller)
8. [حل المشكلات الشائعة (Troubleshooting)](#-حل-المشكلات-الشائعة-troubleshooting)
9. [التنبيهات الأمنية والرخصة](#-التنبيهات-الأمنية-والرخصة)

---

## ✨ المميزات والقدرات التقنية

* **🌐 واجهة متعددة اللغات ووضع ملء الشاشة (جديد في v1.2.0):**
  * يدعم التطبيق التبديل الفوري من الشريط العلوي بين **العربية، الإنكليزية، الفرنسية، الإسبانية، الروسية، الصينية، والهندية** مع حفظ اللغة المفضلة تلقائياً، وتبديل اتجاه الواجهة (`RTL` / `LTR`)، وتوجيه نماذج **Ollama** لتوليد التقارير الأمنية بنفس اللغة المختارة.
  * يتضمن زر تبديل وضع ملء الشاشة (**`F11`** مع الخروج عبر **`Esc`**) وإدارة مرنة لتكبير النافذة بالكامل على جميع أنظمة التشغيل.
* **🔒 إخفاء متسق للعناوين (Consistent IP & MAC Anonymization):**
  * يحوّل عناوين الشبكة الداخلية (`10.x.x.x`، `172.16-31.x.x`، `192.168.x.x`) وعناوين الأجهزة الفيزيائية (`MAC Addresses`) إلى عناوين وهمية ثابتة ومطابقة طوال الملف (`10.250.x.x` و`02:00:00:xx:xx:xx`).
  * يتيح خياراً لإخفاء **عناوين IP العامة** أيضاً (`198.51.x.x`) عند الحاجة، مع استثناء عناوين البث المتعدد (`Multicast`) والـ `Loopback` للحفاظ على سلامة البروتوكولات.
* **✂️ حجب يحافظ على بنية الحزم (Length-Preserving Redaction):**
  * يكتشف ويستبدل ترويسات `Cookie` و`Set-Cookie` و`Authorization` و`X-API-Key`، وكلمات المرور داخل النماذج والروابط و`JSON` (`password`، `token`، `secret`، `session_id`)، وأوامر الدخول النصية (`USER` / `PASS` في FTP وPOP3) برموز `*` **بنفس عدد الأحرف الأصلي**.
  * يحافظ هذا الأسلوب على صحة أرقام التسلسل في بروتوكول `TCP`، مما يضمن عمل ميزة **Follow TCP Stream** في Wireshark دون أي أخطاء أو انقطاع.
* **📂 معالجة دفعية بالسحب والإفلات (Batch Drag & Drop):**
  * استقبال عشرات ملفات `.pcap` و`.pcapng` و`.cap` دفعة واحدة عبر السحب والإفلات أو نافذة الاختيار، ومعالجتها في خيوط خلفية مستقلة (`QThread`) مع شريط تقدم حي وزر إيقاف آمن.
* **📊 تصدير ذكي بصيغة JSON للذكاء الاصطناعي:**
  * يستخرج أهم 15 حقلاً تحليلياً (عناوين IP، المنافذ، البروتوكولات، استعلامات `DNS`، روابط ومضيفات `HTTP`، وأسماء خوادم `TLS SNI`) عبر محرك `tshark`، مع الانتقال التلقائي إلى محرك `Scapy` البديل في حال عدم تثبيت Wireshark.
* **🤖 تحليل أمني تلقائي مدمج عبر Ollama:**
  * اتصال مباشر بخادم **Ollama** المحلي (`http://localhost:11434`) مع زر تحديث لجلب جميع النماذج المثبّتة على جهازك تلقائياً.
  * تحليل ملفات `JSON` المنقّاة يدوياً أو تلقائياً بعد التصدير، وبث التقرير الأمني لحظياً (ملخص الحركة، المؤشرات المشبوهة، أرقام الحزم، وفلاتر Wireshark للتحقق اليدوي) مع إمكانية حفظ التقرير كملف Markdown (`.md`).

---

## 📁 هيكل ملفات المشروع

```text
pcap-sanitizer-studio/
├── .github/
│   └── workflows/
│       └── build.yml          # أتمتة بناء النسخ التنفيذية لأنظمة Linux وWindows وmacOS
├── assets/
│   └── screenshot.png         # لقطة شاشة الواجهة الرسومية
├── sanitize_pcap.py           # المحرك الأساسي لتنقية الحزم (قابل للتشغيل المستقل عبر CLI)
├── pcap_sanitizer_gui.py      # الواجهة الرسومية المتكاملة (PySide6 + 7 Languages + Ollama Client)
├── PcapSanitizer.spec         # ملف مواصفات تغليف PyInstaller الموحد
├── requirements.txt           # قائمة اعتماديات بايثون
├── .gitignore                 # استبعاد البيئات الافتراضية وملفات البناء وحزم الشبكة الحساسة
├── LICENSE                    # رخصة MIT مفتوحة المصدر
└── README.md                  # الدليل الشامل ثنائي اللغة للمشروع
```

---

## ⚡ التشغيل السريع عبر النسخ التنفيذية الجاهزة (بدون بايثون)

يمكنك تحميل النسخة الجاهزة لنظامك مباشرة من صفحة **[Releases](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)**:

| نظام التشغيل | الملف المطلوب تحميله | خطوات التشغيل |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `PcapSanitizer-Windows-x64.exe` | انقر نقراً مزدوجاً على الملف ليعمل مباشرة. *(في حال ظهور تنبيه Windows SmartScreen، اضغط `More info` ثم `Run anyway`)*. |
| **Linux (Ubuntu / Debian)** | `PcapSanitizer-Linux-x86_64` | افتح الطرفية في مجلد التحميل ونفّذ:<br>`sudo apt install -y libxcb-cursor0`<br>`chmod +x PcapSanitizer-Linux-x86_64`<br>`./PcapSanitizer-Linux-x86_64` |
| **macOS** | `PcapSanitizer-macOS.zip` | فك الضغط عن الملف، ثم افتح الطرفية لفك قيد Gatekeeper وشغّله:<br>`xattr -cr PcapSanitizer.app`<br>`open PcapSanitizer.app` |

---

## 🛠️ التثبيت والتشغيل من الكود المصدري (لجميع الأنظمة)

### الخطوة 1: تثبيت متطلبات النظام الأساسية
*(تثبيت `tshark` اختياري لتسريع تصدير JSON، حيث يملك البرنامج محركاً بديلاً مدمجاً عبر `Scapy`)*

* **على نظام Linux (Ubuntu / Debian / Kali):**
  ```bash
  sudo apt update
  sudo apt install -y git python3 python3-pip python3-venv libxcb-cursor0 tshark
  ```
* **على نظام macOS (باستخدام Homebrew):**
  ```bash
  brew install python git wireshark
  ```
* **على نظام Windows 10 / 11:**
  1. ثبّت [Python 3.10+](https://www.python.org/downloads/) مع تفعيل خيار **Add Python to PATH**.
  2. ثبّت [Git for Windows](https://git-scm.com/download/win).
  3. *(اختياري)* ثبّت [Wireshark](https://www.wireshark.org/) مع إبقاء خيار **TShark** مفعّلاً.

### الخطوة 2: استنساخ المستودع وتجهيز البيئة الافتراضية

* **على Linux و macOS:**
  ```bash
  git clone [https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git](https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git)
  cd pcap-sanitizer-studio
  python3 -m venv pcap_env
  source pcap_env/bin/activate
  pip install --upgrade pip
  pip install -r requirements.txt
  python3 pcap_sanitizer_gui.py
  ```

* **على Windows (PowerShell):**
  ```powershell
  git clone [https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git](https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git)
  cd pcap-sanitizer-studio
  python -m venv pcap_env
  .\pcap_env\Scripts\Activate.ps1
  pip install --upgrade pip
  pip install -r requirements.txt
  python pcap_sanitizer_gui.py
  ```

---

## 🤖 تجهيز وربط الذكاء الاصطناعي المحلي (Ollama)

لتحليل ملفات الشبكة داخل البرنامج محلياً دون إرسال أي بيانات إلى السحابة:

1. **تثبيت Ollama على جهازك:**
   * **Linux:**
     ```bash
     curl -fsSL [https://ollama.com/install.sh](https://ollama.com/install.sh) | sh
     ```
   * **Windows و macOS:** حمّل المثبّت الرسمي من [ollama.com/download](https://ollama.com/download) وشغّله.
2. **تحميل نموذج ذكاء اصطناعي مناسب للتحليل الأمني:**
   ```bash
   # نموذج خفيف وسريع (مناسب للأجهزة ذات 8GB RAM)
   ollama pull qwen2.5-coder:3b

   # أو نموذج متوازن وعالي الدقة
   ollama pull llama3.2
   ```
3. **التشغيل والربط داخل الأداة:**
   * تأكد من عمل خدمة Ollama في الخلفية (تعمل تلقائياً على ويندوز وماك، وعلى لينكس عبر `ollama serve`).
   * داخل واجهة **PCAP Sanitizer Studio**، اختر لغتك المفضلة من الشريط العلوي، واضغط **تحديث النماذج** في قسم Ollama؛ سيتعرف البرنامج تلقائياً على النماذج المثبّتة.

---

## 🚀 دليل الاستخدام الشامل (الواجهة الرسومية + سطر الأوامر)

### أولاً: سيناريو العمل داخل الواجهة الرسومية
1. **اختيار اللغة:** اختر لغتك من قائمة **`🌐 اللغة`** في أعلى النافذة (عربي، إنكليزي، فرنسي، إسباني، روسي، صيني، أو هندي)، ويمكنك التبديل لوضع ملء الشاشة عبر زر **`⛶ ملء الشاشة (F11)`**.
2. **تنقية الملفات:** اسحب ملفاً أو مجموعة ملفات (`.pcap` / `.pcapng` / `.cap`) وأفلتها في منطقة الإسقاط، أو اضغط **رفع عدة ملفات PCAP**.
3. **خيارات الأتمتة:**
   * فعّل **إخفاء عناوين IP العامة أيضاً** لإخفاء عناوين الخوادم الخارجية.
   * فعّل **تصدير JSON تلقائياً بعد تنقية كل ملف** لتوليد `filename_safe.json` مباشرة.
   * فعّل **تحليل تلقائي عبر Ollama بعد التصدير** لتشغيل التحليل الأمني فور انتهاء التصدير.
4. **التحليل اليدوي وحفظ التقرير:** اضغط **تحليل JSON عبر Ollama** في أي وقت لتحليل آخر ملفات مُصدّرة أو اختيار أي ملف `.json` من جهازك، ثم احفظ النتيجة عبر **حفظ التقرير (`.md`)**.

### ثانياً: الاستخدام عبر سطر الأوامر (`CLI`)

```bash
# 1. تنقية ملف وحفظ الناتج الآمن (إخفاء IP/MAC الداخلية + كلمات المرور والـ Cookies)
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap

# 2. تنقية شاملة تخفي عناوين IP الداخلية والخارجية معاً
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap --all-ips
```

---

## 📦 بناء وتغليف الملفات التنفيذية (PyInstaller)

```bash
source pcap_env/bin/activate        # أو .\pcap_env\Scripts\Activate.ps1 على ويندوز
pyinstaller --clean --noconfirm PcapSanitizer.spec
```
ستجد الملف التنفيذي الجاهز داخل مجلد `dist/`.

---

## 🔧 حل المشكلات الشائعة (Troubleshooting)

| المشكلة | السبب | الحل |
| :--- | :--- | :--- |
| **`error: externally-managed-environment`** عند استخدام `pip` على Ubuntu | حماية بايثون النظام (PEP 668) | أنشئ بيئة افتراضية أولاً عبر `python3 -m venv pcap_env` وفعّلها بـ `source pcap_env/bin/activate`. |
| **`qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`** على Linux | نقص مكتبة الربط الرسومية | نفّذ: `sudo apt update && sudo apt install -y libxcb-cursor0` |
| **عدم توفر `tshark`** | برنامج Wireshark غير مثبّت | الأداة تعمل تلقائياً بمحرك `Scapy` البديل؛ ولتفعيل `tshark` ثبّت حزمة `tshark` أو `Wireshark`. |
| **تعذر الاتصال بخادم Ollama** | الخدمة متوقفة أو المنفذ مختلف | شغّل `ollama serve` وتأكد أن الرابط في الواجهة هو `http://localhost:11434`. |
| **منع تشغيل التطبيق على macOS** | حماية Gatekeeper للتطبيقات غير الموقّعة | نفّذ: `xattr -cr PcapSanitizer.app` ثم افتح التطبيق. |

---

## ⚠️ التنبيهات الأمنية والرخصة

> [!WARNING]
> **تنبيه أمني:** تقوم الأداة بحجب أشهر صيغ كلمات المرور ورموز المصادقة (`Cookies`، `Tokens`، `API Keys`) وعناوين الشبكة تلقائياً. ومع ذلك، قد تحتوي بعض البروتوكولات المخصصة أو استعلامات `DNS` على أسماء نطاقات داخلية؛ لذا يُنصح دائماً بمراجعة الملف المنقّى سريعاً داخل **Wireshark** قبل مشاركته خارجياً.

هذا المشروع مرخص بموجب **رخصة MIT** مفتوحة المصدر — راجع ملف [LICENSE](LICENSE).

---
---

<a id="english-docs"></a>
# 🇬🇧 Full Documentation in English

**PCAP Sanitizer Studio** is an open-source, multi-language (**7 languages**) desktop and CLI utility engineered for cybersecurity analysts, malware researchers, and DFIR investigators. It sanitizes network captures (`PCAP` / `PCAPNG` / `CAP`) by anonymizing sensitive addresses and redacting credentials, exports lightweight AI-ready `JSON`, and performs 100% offline security triage directly inside the GUI using local **Ollama** LLMs.

### 📑 Table of Contents (English)
1. [Key Features & Technical Capabilities](#-key-features--technical-capabilities)
2. [Project Structure](#-project-structure)
3. [Quick Start with Prebuilt Binaries (No Python Required)](#-quick-start-with-prebuilt-binaries-no-python-required)
4. [Installing & Running from Source (All Operating Systems)](#-installing--running-from-source-all-operating-systems)
5. [Setting Up Local AI Analysis (Ollama)](#-setting-up-local-ai-analysis-ollama)
6. [Complete Usage Guide (GUI & CLI)](#-complete-usage-guide-gui--cli)
7. [Packaging Standalone Binaries (PyInstaller)](#-packaging-standalone-binaries-pyinstaller)
8. [Troubleshooting](#-troubleshooting)
9. [Security Notice & License](#-security-notice--license)

---

## ✨ Key Features & Technical Capabilities

* **🌐 Built-In Multi-Language Interface & Fullscreen Mode (New in v1.2.0):**
  * Instant language switching directly from the top toolbar across **Arabic, English, French, Spanish, Russian, Chinese, and Hindi**, with persistent preference storage, automatic **RTL/LTR** layout adaptation, and localized **Ollama** security triage reports.
  * Includes a dedicated fullscreen toggle (**`F11`**, press **`Esc`** to exit) and responsive full-window maximizing across Linux/GNOME, Windows, and macOS.
* **🔒 Consistent IP & MAC Anonymization:**
  * Deterministically maps private IP ranges (`10.x.x.x`, `172.16–31.x.x`, `192.168.x.x`) and hardware `MAC` addresses to consistent synthetic identifiers (`10.250.x.x` and `02:00:00:xx:xx:xx`) across the entire capture, preserving host-to-host communication graphs.
  * Optional toggle to anonymize **public IP addresses** (`198.51.x.x`) as well, while excluding `Multicast` and `Loopback` addresses to maintain protocol integrity.
* **✂️ Length-Preserving Payload Redaction:**
  * Detects and masks `Cookie`, `Set-Cookie`, `Authorization`, `X-API-Key` headers, credentials inside forms/URLs/`JSON` (`password`, `token`, `secret`, `session_id`), and cleartext login commands (`USER`/`PASS` in FTP/POP3) using `*` characters of the **exact original byte length**.
  * Preserves TCP sequence and acknowledgment numbers so Wireshark's **Follow TCP Stream** works cleanly without stream corruption.
* **📂 Batch Drag & Drop Processing:**
  * Process dozens of `.pcap`, `.pcapng`, and `.cap` files in one batch using background `QThread` workers with live progress tracking and safe cancellation.
* **📊 AI-Ready JSON Export:**
  * Extracts 15 high-value analytical fields (IPs, ports, protocols, `DNS` queries, `HTTP` hosts/URIs, and `TLS SNI`) via `tshark`, automatically falling back to an embedded `Scapy` engine if Wireshark is not installed.
* **🤖 Integrated Local Ollama Security Triage:**
  * Connects directly to your local **Ollama** instance (`http://localhost:11434`), auto-discovers installed models, streams structured security triage reports in real time (traffic summary, IoCs, frame references, and Wireshark display filters), supports auto-analysis after export, and saves reports to Markdown (`.md`).

---

## 📁 Project Structure

```text
pcap-sanitizer-studio/
├── .github/
│   └── workflows/
│       └── build.yml          # Automated cross-platform CI/CD builds (Linux, Windows, macOS)
├── assets/
│   └── screenshot.png         # Application GUI screenshot
├── sanitize_pcap.py           # Core packet sanitization engine (usable standalone via CLI)
├── pcap_sanitizer_gui.py      # Full desktop GUI (PySide6 + 7 Languages + Ollama Client)
├── PcapSanitizer.spec         # Unified PyInstaller packaging specification
├── requirements.txt           # Python dependencies
├── .gitignore                 # Excludes virtual environments, build artifacts, and PCAP files
├── LICENSE                    # MIT open-source license
└── README.md                  # Comprehensive bilingual documentation
```

---

## ⚡ Quick Start with Prebuilt Binaries (No Python Required)

Download the prebuilt binary for your operating system directly from **[Releases](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)**:

| Operating System | File to Download | How to Run |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `PcapSanitizer-Windows-x64.exe` | Double-click to launch. *(If Windows SmartScreen appears, click `More info` → `Run anyway`)*. |
| **Linux (Ubuntu / Debian)** | `PcapSanitizer-Linux-x86_64` | Open a terminal in the download folder and run:<br>`sudo apt install -y libxcb-cursor0`<br>`chmod +x PcapSanitizer-Linux-x86_64`<br>`./PcapSanitizer-Linux-x86_64` |
| **macOS** | `PcapSanitizer-macOS.zip` | Extract the archive, clear Gatekeeper quarantine for unsigned builds, and launch:<br>`xattr -cr PcapSanitizer.app`<br>`open PcapSanitizer.app` |

---

## 🛠️ Installing & Running from Source (All Operating Systems)

### Step 1: Install System Prerequisites
*(Installing `tshark` is optional for faster JSON export; the app includes an automatic `Scapy` fallback)*

* **Linux (Ubuntu / Debian / Kali):**
  ```bash
  sudo apt update
  sudo apt install -y git python3 python3-pip python3-venv libxcb-cursor0 tshark
  ```
* **macOS (via Homebrew):**
  ```bash
  brew install python git wireshark
  ```
* **Windows 10 / 11:**
  1. Install [Python 3.10+](https://www.python.org/downloads/) with **Add Python to PATH** checked.
  2. Install [Git for Windows](https://git-scm.com/download/win).
  3. *(Optional)* Install [Wireshark](https://www.wireshark.org/) with **TShark** selected.

### Step 2: Clone Repository & Set Up Virtual Environment

* **Linux & macOS:**
  ```bash
  git clone [https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git](https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git)
  cd pcap-sanitizer-studio
  python3 -m venv pcap_env
  source pcap_env/bin/activate
  pip install --upgrade pip
  pip install -r requirements.txt
  python3 pcap_sanitizer_gui.py
  ```

* **Windows (PowerShell):**
  ```powershell
  git clone [https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git](https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git)
  cd pcap-sanitizer-studio
  python -m venv pcap_env
  .\pcap_env\Scripts\Activate.ps1
  pip install --upgrade pip
  pip install -r requirements.txt
  python pcap_sanitizer_gui.py
  ```

---

## 🤖 Setting Up Local AI Analysis (Ollama)

Run offline LLM security triage on your sanitized network captures without sending data to cloud APIs:

1. **Install Ollama:**
   * **Linux:**
     ```bash
     curl -fsSL [https://ollama.com/install.sh](https://ollama.com/install.sh) | sh
     ```
   * **Windows & macOS:** Download and run the official installer from [ollama.com/download](https://ollama.com/download).
2. **Pull a Recommended Local Model:**
   ```bash
   # Lightweight & fast for structured JSON analysis (works well on 8GB RAM)
   ollama pull qwen2.5-coder:3b

   # Or balanced general-purpose security triage
   ollama pull llama3.2
   ```
3. **Connect Inside PCAP Sanitizer Studio:**
   * Ensure the Ollama service is running (`ollama serve` on Linux; runs automatically on Windows/macOS).
   * Select your preferred interface language from the top toolbar and click **Refresh Models** in the Ollama bar to load your installed models automatically.

---

## 🚀 Complete Usage Guide (GUI & CLI)

### 1. Desktop GUI Workflow
1. **Choose Language:** Pick any of the 7 supported languages from the **`🌐 Language`** dropdown in the top bar, or toggle fullscreen via **`⛶ Fullscreen (F11)`**.
2. **Sanitize Captures:** Drag and drop one or more `.pcap` / `.pcapng` / `.cap` files into the drop zone, or click **Select PCAP Files**.
3. **Automation Options:**
   * Enable **Also anonymize public IP addresses** to mask external server IPs too.
   * Enable **Auto-export JSON after sanitizing each file** to automatically generate `filename_safe.json`.
   * Enable **Auto-analyze via Ollama after JSON export** to stream the AI security report immediately after export.
4. **Manual Triage & Export:** Click **Analyze JSON via Ollama** anytime to analyze the latest exported JSON files or pick existing `.json` files, then click **Save Report (`.md`)** to archive your findings.

### 2. Command-Line Interface (`CLI`)

```bash
# 1. Sanitize capture (anonymize private IPs/MACs + redact credentials/cookies)
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap

# 2. Full sanitization including public IP addresses
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap --all-ips
```

---

## 📦 Packaging Standalone Binaries (PyInstaller)

```bash
source pcap_env/bin/activate        # Or .\pcap_env\Scripts\Activate.ps1 on Windows
pyinstaller --clean --noconfirm PcapSanitizer.spec
```
The compiled executable will be generated inside the `dist/` directory.

---

## 🔧 Troubleshooting

| Issue | Cause | Solution |
| :--- | :--- | :--- |
| **`error: externally-managed-environment`** with `pip` on Ubuntu | System Python protection (PEP 668) | Create and activate a virtual environment first (`python3 -m venv pcap_env && source pcap_env/bin/activate`). |
| **`qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`** on Linux | Missing Qt XCB cursor library | Run: `sudo apt update && sudo apt install -y libxcb-cursor0` |
| **`tshark` not found** | Wireshark/TShark not installed or not in `PATH` | The app automatically uses the built-in `Scapy` fallback; install `tshark` / `Wireshark` to enable faster `tshark` extraction. |
| **Cannot connect to Ollama** | Ollama service stopped or non-default port | Run `ollama serve` and verify the URL field is set to `http://localhost:11434`. |
| **macOS blocks app launch** | Gatekeeper warning for unsigned apps | Run `xattr -cr PcapSanitizer.app` in Terminal, then open the app. |

---

## ⚠️ Security Notice & License

> [!WARNING]
> **Security Disclaimer:** While this tool automatically masks common credential patterns (`Cookies`, `Tokens`, `API Keys`, passwords) and anonymizes network addresses, custom protocols or `DNS` payloads may still contain internal hostnames. Always perform a quick manual review in **Wireshark** before sharing sanitized captures externally.

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

### 👨‍💻 Developed by: Eng. Ali Al-Kazaly (المهندس علي عاصف)

[![Copyright](https://img.shields.io/badge/%C2%A9%202026%20The%20hackers-Ali%20Al--Kazaly%20(%D8%B9%D9%84%D9%8A%20%D8%B9%D8%A7%D8%B5%D9%81)%20%E2%80%93%20aLi%20GeNiUs-000000?style=for-the-badge&labelColor=0F141F&color=000000)](https://www.youtube.com/@aLiGeNiUs.TheHackers)
<br>
[![YouTube](https://img.shields.io/badge/YouTube-@aLiGeNiUs.TheHackers-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/@aLiGeNiUs.TheHackers)

</div>