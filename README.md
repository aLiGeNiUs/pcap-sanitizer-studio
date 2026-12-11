<div align="center">

# 🛡️ PCAP Sanitizer Studio (v1.3.0)
### المنصة المتكاملة متعددة اللغات لتأمين ملفات الشبكة وتحليلها بالذكاء الاصطناعي المحلي (Ollama)
### Multi-Language Network Capture Sanitization & Local AI (Ollama) Triage Platform

[![Developer](https://img.shields.io/badge/Developer-Eng.%20Ali%20Al--Kazaly%20(%D8%B9%D9%84%D9%8A%20%D8%B9%D8%A7%D8%B5%D9%81)-0F141F?style=for-the-badge&logo=hackthebox&logoColor=F5C542)](https://www.youtube.com/@aLiGeNiUs.TheHackers)
[![Native C++](https://img.shields.io/badge/Native%20Edition-C%2B%2B17%20%7C%20Qt6%20%7C%20libpcap-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](#native-cpp-ar)
[![Languages](https://img.shields.io/badge/UI%20Languages-7%20Languages%20(AR%7CEN%7CFR%7CES%7CRU%7CZH%7CHI)-7C3AED?style=for-the-badge)](#multilang-overview)
[![Platform](https://img.shields.io/badge/Platforms-Linux%20(.deb)%20%7C%20Windows%20%7C%20macOS-0284C7?style=for-the-badge)](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)
[![Docker GHCR](https://img.shields.io/badge/Docker-GHCR%20(amd64%20%7C%20arm64)-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/pkgs/container/pcap-sanitizer-studio)
[![AI Engine](https://img.shields.io/badge/AI%20Engine-Ollama%20Local%20LLM-10B981?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.com/)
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

يتوفر التطبيق الآن بنسخة أصلية فائقة السرعة (**C++17 / Qt6 / libpcap**) إلى جانب نسخة **Python** وحاوية **Docker (GHCR)**، مع **محوّل لغة فوري مدمج داخل الواجهة** يدعم **7 لغات عالمية** وتبديل تلقائي للاتجاه (`RTL` / `LTR`) وتوليد تقارير **Ollama** بنفس اللغة المختارة:

* **🇮🇶 العربية (Arabic):** أداة مفتوحة المصدر (بنسخة C++17/Qt6 أصلية ونسخة Python وحاوية Docker) لتنقية ملفات الشبكة (`PCAP/PCAPNG`) من عناوين IP وMAC وكلمات المرور مع الحفاظ على سلامة تدفق TCP في Wireshark، وتصدير JSON، والتحليل الأمني المحلي عبر Ollama بخصوصية 100%.
* **🇬🇧 English:** Open-source cross-platform tool (Native C++17/Qt6, Python, and Docker GHCR) to anonymize IP/MAC addresses, perform length-preserving credential redaction without breaking Wireshark TCP streams, export AI-ready JSON, and run offline security triage via local Ollama models.
* **🇫🇷 Français:** Outil open-source multiplateforme (C++17/Qt6 natif, Python et Docker) pour anonymiser les fichiers `PCAP/PCAPNG`, masquer les identifiants sans casser les flux TCP dans Wireshark, exporter en JSON et lancer une analyse de sécurité locale avec Ollama.
* **🇪🇸 Español:** Herramienta multiplataforma de código abierto (C++17/Qt6 nativo, Python y Docker) para anonimizar capturas `PCAP/PCAPNG`, censurar credenciales preservando la longitud de los paquetes TCP en Wireshark, exportar JSON y analizar el tráfico localmente con Ollama.
* **🇷🇺 Русский:** Открытый кроссплатформенный инструмент (нативный C++17/Qt6, Python и Docker) для анонимизации IP/MAC в файлах `PCAP/PCAPNG`, безопасного скрытия паролей без нарушения TCP-потоков Wireshark, экспорта JSON и локального ИИ-анализа через Ollama.
* **🇨🇳 中文 (简体):** 开源跨平台网络流量脱敏与分析工具（提供原生 C++17/Qt6、Python 与 Docker 版本），支持一致化匿名 IP/MAC、等长掩码敏感凭据（完整保留 Wireshark TCP 流）、导出 AI 专用 JSON 及本地 Ollama 离线安全分析。
* **🇮🇳 हिन्दी (Hindi):** ओपन-सोर्स क्रॉस-प्लेटफ़ॉर्म टूल (नेटिव C++17/Qt6, Python व Docker) जो `PCAP/PCAPNG` फ़ाइलों से IP/MAC व पासवर्ड सुरक्षित रूप से छिपाता है (Wireshark TCP स्ट्रीम को बिना तोड़े), JSON निर्यात करता है और स्थानीय Ollama AI द्वारा ऑफ़लाइन सुरक्षा विश्लेषण करता है।

---

<a id="arabic-docs"></a>
# 🇮🇶 الدليل الشامل باللغة العربية

**PCAP Sanitizer Studio** هي منصة سطح مكتب وسطر أوامر وحاوية Docker مفتوحة المصدر متعددة اللغات (**7 لغات**) مصممة لمحللي الأمن السيبراني، وفاحصي البرمجيات الخبيثة (Malware Analysis)، ومحققي الحوادث الرقمية (DFIR). تتوفر في الإصدار **`v1.3.0`** بنسخة أصلية مكتوبة بلغة **C++17 / Qt6** ومحرك `libpcap` مباشر بحجم حزمة `.deb` لا يتجاوز **150 كيلوبايت**، إلى جانب نسخة بايثون وحاوية Docker لتشغيلها في أي بيئة بخصوصية محلية 100%.

### 📑 فهرس المحتويات (العربية)
1. [المميزات والقدرات التقنية](#features-ar)
2. [هيكل ملفات المشروع](#structure-ar)
3. [التشغيل السريع عبر النسخ الجاهزة (نسخة C++ الأصلية ونسخة Python)](#binaries-ar)
4. [بناء النسخة الأصلية (C++17 / Qt6) وتوليد حزمة .deb من المصدر](#native-cpp-ar)
5. [التشغيل عبر حاوية Docker الرسمية (GHCR)](#docker-ar)
6. [التثبيت والتشغيل من مصدر Python](#python-source-ar)
7. [تجهيز وربط الذكاء الاصطناعي المحلي (Ollama)](#ollama-ar)
8. [دليل الاستخدام الشامل (الواجهة الرسومية + سطر الأوامر)](#usage-ar)
9. [حل المشكلات الشائعة (Troubleshooting)](#troubleshooting-ar)
10. [التنبيهات الأمنية والرخصة](#license-ar)

---

<a id="features-ar"></a>
## ✨ المميزات والقدرات التقنية

* **⚡ النسخة الأصلية فائقة السرعة C++17 / Qt6 (جديد في v1.3.0):**
  * محرك تنقية أصلي يعتمد مباشرة على مكتبة **`libpcap`** بدون أي اعتماد على بايثون أو Scapy، مما يمنح سرعة معالجة عالية واستهلاكاً ضئيلاً للذاكرة وحزمة تثبيت أصلية (`.deb`) لنظام Linux بحجم ~150 KB فقط.
  * إعادة حساب تلقائية ودقيقة لمجاميع التحقق (**IPv4 / TCP / UDP Checksums**) بعد تعديل العناوين أو حجب الحمولات، مع دعم كامل لبث ردود **Ollama** غير المتزامن عبر `QNetworkAccessManager` ومحرك تصدير JSON بديل مدمج بـ `libpcap` عند عدم توفر `tshark`.
* **🌐 واجهة متعددة اللغات ووضع ملء الشاشة:**
  * التبديل الفوري من الشريط العلوي بين **🇮🇶 العربية، الإنكليزية، الفرنسية، الإسبانية، الروسية، الصينية، والهندية** مع حفظ اللغة المفضلة، وتبديل اتجاه العرض (`RTL` / `LTR`)، وتوليد تقارير **Ollama** بنفس اللغة المختارة.
  * زر تبديل وضع ملء الشاشة (**`F11`** مع الخروج عبر **`Esc`**) وتكبير كامل للنافذة متوافق مع GNOME/Wayland/X11 وWindows وmacOS.
* **🐳 حاوية Docker رسمية متعددة المعماريات (GHCR):**
  * صورة حاوية خفيفة على **GitHub Container Registry** (`python:3.11-slim` + `Scapy` + `tshark`) تدعم معماريتي **`linux/amd64`** و**`linux/arm64`** لتشغيل التنقية بأمر واحد في بيئات SOC والخوادم وCI/CD.
* **🔒 إخفاء متسق للعناوين (Consistent IP & MAC Anonymization):**
  * تحويل عناوين الشبكة الداخلية (`10.x.x.x`، `172.16-31.x.x`، `192.168.x.x`) وعناوين `MAC` إلى عناوين وهمية ثابتة ومطابقة طوال الملف (`10.250.x.x` و`02:00:00:xx:xx:xx`)، مع خيار إخفاء **عناوين IP العامة** (`198.51.x.x`) واستثناء `Multicast` و`Loopback`.
* **✂️ حجب يحافظ على بنية الحزم (Length-Preserving Redaction):**
  * حجب ترويسات `Cookie` و`Set-Cookie` و`Authorization` و`X-API-Key`، وكلمات المرور والرموز (`password`، `token`، `secret`، `session_id`)، وأوامر `USER` / `PASS` برموز `*` **بنفس الطول الأصلي بالبايت** لضمان عمل **Follow TCP Stream** في Wireshark دون انقطاع.
* **📂 معالجة دفعية + تصدير JSON + تحليل Ollama المحلي:**
  * سحب وإفلات عشرات ملفات `.pcap` و`.pcapng` و`.cap` ومعالجتها في خيوط خلفية مستقلة (`QThread`) مع تصدير JSON تلقائي، وبث التقرير الأمني من **Ollama** لحظياً (الملخص، مؤشرات الاختراق IoCs، أرقام الحزم، وفلاتر Wireshark) وحفظه بصيغة Markdown (`.md`).

---

<a id="structure-ar"></a>
## 📁 هيكل ملفات المشروع

```text
pcap-sanitizer-studio/
├── .github/
│   └── workflows/
│       ├── build-cpp.yml       # أتمتة بناء النسخة الأصلية C++17/Qt6 (Linux .deb/.tar.gz, Windows .zip, macOS .app)
│       ├── build.yml           # أتمتة بناء النسخ التنفيذية لبايثون (PyInstaller) للأنظمة الثلاثة
│       └── docker-publish.yml  # أتمتة بناء ونشر حاوية Docker متعددة المعماريات على GHCR
├── cpp/
│   ├── CMakeLists.txt          # إعدادات بناء CMake وتوليد حزمة .deb عبر CPack
│   ├── main.cpp                # نقطة الدخول وتهيئة نافذة التطبيق
│   ├── mainwindow.h / .cpp     # الواجهة الرسومية Qt6 وعميل Ollama غير المتزامن
│   ├── sanitizer.h / .cpp      # محرك التنقية الأصلي (libpcap) وإعادة حساب Checksums وتصدير JSON البديل
│   └── translations.h          # قاموس اللغات السبع (مع العلم العراقي 🇮🇶 للعربية)
├── assets/
│   └── screenshot.png          # لقطة شاشة الواجهة الرسومية
├── Dockerfile                  # تعريف بناء حاوية Docker (Python 3.11 Slim + Scapy + tshark)
├── .dockerignore               # استبعاد الملفات غير اللازمة من سياق بناء Docker
├── sanitize_pcap.py            # محرك بايثون الأساسي (قابل للتشغيل المستقل عبر CLI أو Docker)
├── pcap_sanitizer_gui.py       # واجهة بايثون الرسومية (PySide6 + 7 Languages + Ollama Client)
├── PcapSanitizer.spec          # ملف مواصفات تغليف PyInstaller
├── requirements.txt            # اعتماديات بايثون
├── LICENSE                     # رخصة MIT مفتوحة المصدر
└── README.md                   # الدليل الشامل ثنائي اللغة للمشروع
```

---

<a id="binaries-ar"></a>
## ⚡ التشغيل السريع عبر النسخ الجاهزة (بدون الحاجة للبناء)

حمّل النسخة المناسبة لنظامك مباشرة من صفحة **[Releases](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)**:

### أولاً: النسخة الأصلية C++17 / Qt6 (موصى بها – الأسرع والأخف)

| نظام التشغيل | الملف المطلوب تحميله | خطوات التثبيت والتشغيل |
| :--- | :--- | :--- |
| **Linux (Ubuntu 24.04 / Debian `.deb`)** | `PcapSanitizerStudio-Cpp-Linux-x86_64.deb` | ثبت الحزمة الأصلية ليربط `apt` الاعتماديات تلقائياً ثم شغّل الأداة من أي مكان:<br>`sudo apt install ./PcapSanitizerStudio-Cpp-Linux-x86_64.deb`<br>`PcapSanitizerStudio` |
| **Linux (ملف تنفيذي مضغوط)** | `PcapSanitizerStudio-Cpp-Linux-x86_64.tar.gz` | `tar -xzf PcapSanitizerStudio-Cpp-Linux-x86_64.tar.gz`<br>`./PcapSanitizerStudio` |
| **Windows (64-bit محمول)** | `PcapSanitizerStudio-Cpp-Windows-x64.zip` | فك الضغط وشغّل `PcapSanitizerStudio.exe`. *(يتطلب تثبيت [Npcap](https://npcap.com/) أو Wireshark لتوفير مكتبة `wpcap.dll`)*. |
| **macOS (Apple Silicon)** | `PcapSanitizerStudio-Cpp-macOS-arm64.zip` | فك الضغط، أزل قيد Gatekeeper وشغّل التطبيق:<br>`xattr -cr PcapSanitizerStudio.app`<br>`open PcapSanitizerStudio.app` |

### ثانياً: نسخة Python التنفيذية الجاهزة (PyInstaller – بدون الحاجة لتثبيت Qt6 أو Npcap)

| نظام التشغيل | الملف المطلوب تحميله | خطوات التشغيل |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `PcapSanitizer-Windows-x64.exe` | انقر نقراً مزدوجاً للتشغيل المباشر *(عند ظهور SmartScreen اختر `More info` ثم `Run anyway`)*. |
| **Linux (Ubuntu / Debian)** | `PcapSanitizer-Linux-x86_64` | `sudo apt install -y libxcb-cursor0 && chmod +x PcapSanitizer-Linux-x86_64 && ./PcapSanitizer-Linux-x86_64` |
| **macOS** | `PcapSanitizer-macOS.zip` | `xattr -cr PcapSanitizer.app && open PcapSanitizer.app` |

---

<a id="native-cpp-ar"></a>
## ⚙️ بناء النسخة الأصلية (C++17 / Qt6) وتوليد حزمة `.deb` من المصدر

### 1. على نظام Linux (Ubuntu / Debian / Kali)
```bash
# تثبيت أدوات الترجمة ومكتبات Qt6 وlibpcap الأصلية
sudo apt update
sudo apt install -y git build-essential cmake ninja-build qt6-base-dev libpcap-dev dpkg-dev tshark

# استنساخ المستودع وبناء النسخة الأصلية
git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
cd pcap-sanitizer-studio
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build -j"$(nproc)"

# تشغيل التطبيق مباشرة
./cpp/build/PcapSanitizerStudio
```

**توليد وتثبيت حزمة `.deb` محلياً عبر CPack:**
```bash
cpack --config cpp/build/CPackConfig.cmake -B cpp/dist
sudo apt install ./cpp/dist/pcap-sanitizer-studio_1.3.0_amd64.deb
PcapSanitizerStudio
```

### 2. على نظام macOS (عبر Homebrew)
```bash
brew install qt@6 cmake ninja
cmake -S cpp -B cpp/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$(brew --prefix qt@6)"
cmake --build cpp/build --parallel
open cpp/build/PcapSanitizerStudio.app
```

### 3. على نظام Windows (MSVC 2022 + Qt6 + Npcap SDK)
```powershell
cmake -S cpp -B cpp/build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_PREFIX_PATH="C:/Qt/6.8.1/msvc2022_64" `
  -DPCAP_INCLUDE_DIR="C:/npcap-sdk/Include" `
  -DPCAP_LIBRARY="C:/npcap-sdk/Lib/x64/wpcap.lib"
cmake --build cpp/build --config Release --parallel
```

---

<a id="docker-ar"></a>
## 🐳 التشغيل عبر حاوية Docker الرسمية (GHCR)

لمحللي SOC وفرق DevSecOps والخوادم بدون واجهة رسومية، شغّل محرك التنقية مباشرة عبر **Docker** دون تثبيت أي اعتماديات. الحاوية مستضافة على **[GitHub Packages (GHCR)](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/pkgs/container/pcap-sanitizer-studio)** وتدعم تلقائياً **`linux/amd64`** و**`linux/arm64`**.

### 1. سحب الصورة الجاهزة (اختياري)
```bash
docker pull ghcr.io/aligenius/pcap-sanitizer-studio:latest
# أو سحب إصدار محدد
docker pull ghcr.io/aligenius/pcap-sanitizer-studio:1.3.0
```

### 2. التشغيل على Linux و macOS
```bash
# عرض الخيارات
docker run --rm ghcr.io/aligenius/pcap-sanitizer-studio:latest --help

# تنقية ملف وحفظ الناتج الآمن في المجلد الحالي
docker run --rm -v "$(pwd):/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap

# تنقية شاملة مع إخفاء عناوين IP العامة أيضاً
docker run --rm -v "$(pwd):/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap --all-ips

# (موصى به على Linux) الحفاظ على ملكية الملف لمستخدمك العادي بدلاً من root
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd):/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap
```

### 3. التشغيل على Windows (PowerShell و CMD)
```powershell
# PowerShell
docker run --rm -v "${PWD}:/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap
```
```cmd
:: CMD
docker run --rm -v "%cd%:/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap
```

### 4. بناء حاوية Docker محلياً
```bash
docker build -t pcap-sanitizer-studio:local .
docker run --rm -v "$(pwd):/data" pcap-sanitizer-studio:local /data/suspicious.pcap /data/suspicious_safe.pcap
```

---

<a id="python-source-ar"></a>
## 🐍 التثبيت والتشغيل من مصدر Python

### الخطوة 1: متطلبات النظام الأساسية
* **Linux (Ubuntu / Debian / Kali):**
  ```bash
  sudo apt update && sudo apt install -y git python3 python3-pip python3-venv libxcb-cursor0 tshark
  ```
* **macOS:** `brew install python git wireshark`
* **Windows:** ثبّت [Python 3.10+](https://www.python.org/downloads/) مع تفعيل **Add Python to PATH** و[Git](https://git-scm.com/download/win) *(واختيارياً [Wireshark](https://www.wireshark.org/))*.

### الخطوة 2: تشغيل البيئة الافتراضية
* **Linux و macOS:**
  ```bash
  git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
  cd pcap-sanitizer-studio
  python3 -m venv pcap_env
  source pcap_env/bin/activate
  pip install --upgrade pip && pip install -r requirements.txt
  python3 pcap_sanitizer_gui.py
  ```
* **Windows (PowerShell):**
  ```powershell
  git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
  cd pcap-sanitizer-studio
  python -m venv pcap_env
  .\pcap_env\Scripts\Activate.ps1
  pip install --upgrade pip; pip install -r requirements.txt
  python pcap_sanitizer_gui.py
  ```

*(لبناء ملف تنفيذي مستقل عبر PyInstaller: `pyinstaller --clean --noconfirm PcapSanitizer.spec`)*

---

<a id="ollama-ar"></a>
## 🤖 تجهيز وربط الذكاء الاصطناعي المحلي (Ollama)

1. **تثبيت Ollama:**
   * **Linux:** `curl -fsSL https://ollama.com/install.sh | sh`
   * **Windows و macOS:** حمّل المثبّت الرسمي من [ollama.com/download](https://ollama.com/download).
2. **تحميل نموذج مناسب للتحليل الأمني:**
   ```bash
   ollama pull qwen2.5-coder:3b   # خفيف وسريع (مناسب لـ 8GB RAM)
   ollama pull llama3.2           # متوازن وعالي الدقة
   ```
3. **الربط داخل الأداة:** شغّل خدمة Ollama (`ollama serve` على Linux)، ثم اضغط **تحديث النماذج** داخل شريط Ollama في الواجهة لتظهر نماذجك تلقائياً.

---

<a id="usage-ar"></a>
## 🚀 دليل الاستخدام الشامل (الواجهة الرسومية + سطر الأوامر)

### أولاً: داخل الواجهة الرسومية (C++ Qt6 أو Python)
1. اختر لغتك من قائمة **`🌐 اللغة`** أعلى النافذة، واستخدم **`⛶ ملء الشاشة (F11)`** عند الحاجة.
2. اسحب ملفاً أو مجموعة ملفات (`.pcap` / `.pcapng` / `.cap`) وأفلتها في منطقة الإسقاط أو اضغط **رفع عدة ملفات PCAP**.
3. فعّل خيارات **إخفاء عناوين IP العامة**، و**تصدير JSON تلقائياً**، و**تحليل تلقائي عبر Ollama** حسب الحاجة.
4. اضغط **تحليل JSON عبر Ollama** لبث التقرير الأمني لحظياً، ثم احفظه كملف Markdown عبر **حفظ التقرير (`.md`)**.

### ثانياً: عبر سطر الأوامر (`CLI`)
```bash
# تنقية الملف (إخفاء IP/MAC الداخلية + كلمات المرور والـ Cookies)
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap

# تنقية شاملة تشمل عناوين IP العامة أيضاً
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap --all-ips
```

---

<a id="troubleshooting-ar"></a>
## 🔧 حل المشكلات الشائعة (Troubleshooting)

| المشكلة | السبب | الحل |
| :--- | :--- | :--- |
| **رسالة `OpenType support missing for "Ubuntu Sans", script 11` في نسخة C++** | خط النظام الافتراضي لا يضم جداول الخط الهندي في قائمة اللغات (تنبيه غير مؤثر) | للتخلص من التنبيه وضمان وضوح جميع اللغات والأعلام: `sudo apt install -y fonts-noto-core fonts-noto-color-emoji` أو شغّل عبر `QT_LOGGING_RULES="qt.text.font.db=false" PcapSanitizerStudio`. |
| **خطأ فقدان `wpcap.dll` في نسخة C++ على Windows** | عدم تثبيت مكتبة التقاط الحزم على النظام | ثبّت [Npcap](https://npcap.com/) (أو Wireshark) مع تفعيل خيار **Install Npcap in WinPcap API-compatible Mode**. |
| **`error: externally-managed-environment`** مع `pip` على Ubuntu | حماية بايثون النظام (PEP 668) | استخدم بيئة افتراضية عبر `python3 -m venv pcap_env && source pcap_env/bin/activate`. |
| **`qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`** | نقص مكتبة الربط الرسومية على Linux | نفّذ: `sudo apt update && sudo apt install -y libxcb-cursor0`. |
| **تعذر الاتصال بخادم Ollama** | الخدمة متوقفة أو المنفذ مختلف | شغّل `ollama serve` وتأكد من أن الرابط هو `http://localhost:11434`. |
| **منع تشغيل التطبيق على macOS** | حماية Gatekeeper للنسخ غير الموقّعة | نفّذ: `xattr -cr PcapSanitizerStudio.app` ثم افتح التطبيق. |
| **خطأ `denied` أو `unauthorized` عند `docker pull`** | بيانات دخول قديمة مخزّنة لـ `ghcr.io` | نفّذ `docker logout ghcr.io` ثم أعد المحاولة (الحزمة عامة). |
| **الملف الناتج من Docker بملكية `root` على Linux** | تشغيل الحاوية كمستخدم `root` افتراضياً | أضف `--user "$(id -u):$(id -g)"` إلى أمر `docker run`. |

---

<a id="license-ar"></a>
## ⚠️ التنبيهات الأمنية والرخصة

> [!WARNING]
> **تنبيه أمني:** تقوم الأداة بحجب أشهر صيغ كلمات المرور ورموز المصادقة (`Cookies`، `Tokens`، `API Keys`) وعناوين الشبكة تلقائياً. ومع ذلك، قد تحتوي بعض البروتوكولات المخصصة أو استعلامات `DNS` على أسماء نطاقات داخلية؛ لذا يُنصح دائماً بمراجعة الملف المنقّى سريعاً داخل **Wireshark** قبل مشاركته خارجياً.

هذا المشروع مرخص بموجب **رخصة MIT** مفتوحة المصدر — راجع ملف [LICENSE](LICENSE).

---
---

<a id="english-docs"></a>
# 🇬🇧 Full Documentation in English

**PCAP Sanitizer Studio** is an open-source, multi-language (**7 languages**) desktop, CLI, and Docker utility engineered for cybersecurity analysts, malware researchers, and DFIR investigators. Starting with **`v1.3.0`**, it ships as a high-performance **Native C++17 / Qt6 / `libpcap`** edition (with a ~150 KB Debian `.deb` package) alongside the Python edition and official multi-arch Docker containers—delivering 100% offline capture sanitization and local **Ollama** security triage.

### 📑 Table of Contents (English)
1. [Key Features & Technical Capabilities](#features-en)
2. [Project Structure](#structure-en)
3. [Quick Start with Prebuilt Releases (Native C++ & Python)](#binaries-en)
4. [Building the Native C++17 / Qt6 Edition & `.deb` Package from Source](#native-cpp-en)
5. [Running via Official Docker Container (GHCR)](#docker-en)
6. [Installing & Running from Python Source](#python-source-en)
7. [Setting Up Local AI Analysis (Ollama)](#ollama-en)
8. [Complete Usage Guide (GUI & CLI)](#usage-en)
9. [Troubleshooting](#troubleshooting-en)
10. [Security Notice & License](#license-en)

---

<a id="features-en"></a>
## ✨ Key Features & Technical Capabilities

* **⚡ Native C++17 / Qt6 / `libpcap` Edition (New in v1.3.0):**
  * Zero-Python native sanitization engine powered directly by **`libpcap`**, yielding ultra-fast processing, low memory footprint, and a compact ~150 KB `.deb` package on Ubuntu/Debian.
  * Full **IPv4 / TCP / UDP checksum recalculation** after address anonymization or payload redaction, asynchronous **Ollama** token streaming via `QNetworkAccessManager`, and a built-in native `libpcap` JSON fallback when `tshark` is absent.
* **🌐 7-Language UI & Fullscreen Mode:**
  * Instant switching across **🇮🇶 Arabic, English, French, Spanish, Russian, Chinese, and Hindi** with saved preferences, automatic **RTL/LTR** layout adaptation, and localized **Ollama** security reports.
  * Dedicated fullscreen toggle (**`F11`**, press **`Esc`** to exit) and reliable full-window maximize behavior on GNOME/Wayland/X11, Windows, and macOS.
* **🐳 Official Multi-Arch Docker Image (GHCR):**
  * Lightweight container (`python:3.11-slim` + `Scapy` + `tshark`) supporting **`linux/amd64`** and **`linux/arm64`** for headless SOC pipelines and CI/CD.
* **🔒 Consistent IP & MAC Anonymization:**
  * Deterministically maps private IPv4 ranges (`10.x.x.x`, `172.16–31.x.x`, `192.168.x.x`) and `MAC` addresses to consistent synthetic values (`10.250.x.x`, `02:00:00:xx:xx:xx`), with optional public IP masking (`198.51.x.x`) while preserving `Multicast` and `Loopback` traffic.
* **✂️ Length-Preserving Payload Redaction:**
  * Masks `Cookie`, `Set-Cookie`, `Authorization`, `X-API-Key`, form/URL/`JSON` credentials (`password`, `token`, `secret`, `session_id`), and cleartext `USER`/`PASS` commands with `*` characters of the **exact original byte length** to preserve Wireshark **Follow TCP Stream** integrity.
* **📂 Batch Processing + AI-Ready JSON + Local Ollama Triage:**
  * Drag-and-drop batch processing in background `QThread` workers, 15-field `tshark` JSON export (with native fallback), live streamed **Ollama** security reports (summary, IoCs, frame numbers, Wireshark filters), and one-click Markdown (`.md`) export.

---

<a id="structure-en"></a>
## 📁 Project Structure

```text
pcap-sanitizer-studio/
├── .github/
│   └── workflows/
│       ├── build-cpp.yml       # Automated Native C++17/Qt6 CI builds (Linux .deb/.tar.gz, Windows .zip, macOS .app)
│       ├── build.yml           # Automated Python PyInstaller CI builds (Linux, Windows, macOS)
│       └── docker-publish.yml  # Automated multi-arch Docker build & publish to GHCR
├── cpp/
│   ├── CMakeLists.txt          # CMake build configuration & CPack .deb generator
│   ├── main.cpp                # Application entrypoint
│   ├── mainwindow.h / .cpp     # Qt6 GUI & asynchronous Ollama HTTP streaming client
│   ├── sanitizer.h / .cpp      # Native libpcap sanitizer, checksum recalculation & JSON fallback
│   └── translations.h          # 7-language dictionary (using Iraqi flag 🇮🇶 for Arabic)
├── assets/
│   └── screenshot.png          # Application GUI screenshot
├── Dockerfile                  # Docker image definition (Python 3.11 Slim + Scapy + tshark)
├── .dockerignore               # Excludes non-container files from build context
├── sanitize_pcap.py            # Python core packet sanitization engine (CLI & Docker entrypoint)
├── pcap_sanitizer_gui.py       # Python desktop GUI (PySide6 + 7 Languages + Ollama Client)
├── PcapSanitizer.spec          # PyInstaller build specification
├── requirements.txt            # Python dependencies
├── LICENSE                     # MIT open-source license
└── README.md                   # Comprehensive bilingual documentation
```

---

<a id="binaries-en"></a>
## ⚡ Quick Start with Prebuilt Releases (Native C++ & Python)

Download prebuilt releases directly from **[Releases](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)**:

### 1. Native C++17 / Qt6 Edition (Recommended – Fastest & Lightest)

| Operating System | File to Download | Installation & Run |
| :--- | :--- | :--- |
| **Linux (Ubuntu 24.04 / Debian `.deb`)** | `PcapSanitizerStudio-Cpp-Linux-x86_64.deb` | Install via `apt` to resolve Qt6/libpcap dependencies automatically:<br>`sudo apt install ./PcapSanitizerStudio-Cpp-Linux-x86_64.deb`<br>`PcapSanitizerStudio` |
| **Linux (Archive)** | `PcapSanitizerStudio-Cpp-Linux-x86_64.tar.gz` | `tar -xzf PcapSanitizerStudio-Cpp-Linux-x86_64.tar.gz`<br>`./PcapSanitizerStudio` |
| **Windows (64-bit Portable)** | `PcapSanitizerStudio-Cpp-Windows-x64.zip` | Extract and run `PcapSanitizerStudio.exe`. *(Requires [Npcap](https://npcap.com/) or Wireshark installed for `wpcap.dll`)*. |
| **macOS (Apple Silicon)** | `PcapSanitizerStudio-Cpp-macOS-arm64.zip` | Extract, remove Gatekeeper quarantine, and launch:<br>`xattr -cr PcapSanitizerStudio.app`<br>`open PcapSanitizerStudio.app` |

### 2. Python Standalone Edition (PyInstaller – No Qt6/Npcap Setup Required)

| Operating System | File to Download | How to Run |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `PcapSanitizer-Windows-x64.exe` | Double-click to run *(click `More info` → `Run anyway` if SmartScreen appears)*. |
| **Linux (Ubuntu / Debian)** | `PcapSanitizer-Linux-x86_64` | `sudo apt install -y libxcb-cursor0 && chmod +x PcapSanitizer-Linux-x86_64 && ./PcapSanitizer-Linux-x86_64` |
| **macOS** | `PcapSanitizer-macOS.zip` | `xattr -cr PcapSanitizer.app && open PcapSanitizer.app` |

---

<a id="native-cpp-en"></a>
## ⚙️ Building the Native C++17 / Qt6 Edition & `.deb` Package from Source

### 1. Linux (Ubuntu / Debian / Kali)
```bash
# Install native compiler, Qt6, libpcap, and packaging tools
sudo apt update
sudo apt install -y git build-essential cmake ninja-build qt6-base-dev libpcap-dev dpkg-dev tshark

# Clone and compile Release build
git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
cd pcap-sanitizer-studio
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build -j"$(nproc)"

# Launch directly
./cpp/build/PcapSanitizerStudio
```

**Package and install the `.deb` locally with CPack:**
```bash
cpack --config cpp/build/CPackConfig.cmake -B cpp/dist
sudo apt install ./cpp/dist/pcap-sanitizer-studio_1.3.0_amd64.deb
PcapSanitizerStudio
```

### 2. macOS (Homebrew)
```bash
brew install qt@6 cmake ninja
cmake -S cpp -B cpp/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$(brew --prefix qt@6)"
cmake --build cpp/build --parallel
open cpp/build/PcapSanitizerStudio.app
```

### 3. Windows (MSVC 2022 + Qt6 + Npcap SDK)
```powershell
cmake -S cpp -B cpp/build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_PREFIX_PATH="C:/Qt/6.8.1/msvc2022_64" `
  -DPCAP_INCLUDE_DIR="C:/npcap-sdk/Include" `
  -DPCAP_LIBRARY="C:/npcap-sdk/Lib/x64/wpcap.lib"
cmake --build cpp/build --config Release --parallel
```

---

<a id="docker-en"></a>
## 🐳 Running via Official Docker Container (GHCR)

Run the headless CLI sanitizer without local Python or `tshark` dependencies via **[GitHub Packages (GHCR)](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/pkgs/container/pcap-sanitizer-studio)** (`linux/amd64` & `linux/arm64`):

### 1. Pull Image (Optional)
```bash
docker pull ghcr.io/aligenius/pcap-sanitizer-studio:latest
# Or pin a specific version
docker pull ghcr.io/aligenius/pcap-sanitizer-studio:1.3.0
```

### 2. Run on Linux & macOS
```bash
# Show CLI options
docker run --rm ghcr.io/aligenius/pcap-sanitizer-studio:latest --help

# Sanitize capture in the current working directory
docker run --rm -v "$(pwd):/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap

# Full sanitization including public IP addresses
docker run --rm -v "$(pwd):/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap --all-ips

# (Recommended on Linux) Preserve host user file ownership
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd):/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap
```

### 3. Run on Windows (PowerShell & CMD)
```powershell
# PowerShell
docker run --rm -v "${PWD}:/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap
```
```cmd
:: CMD
docker run --rm -v "%cd%:/data" ghcr.io/aligenius/pcap-sanitizer-studio:latest /data/suspicious.pcap /data/suspicious_safe.pcap
```

### 4. Build Docker Image Locally
```bash
docker build -t pcap-sanitizer-studio:local .
docker run --rm -v "$(pwd):/data" pcap-sanitizer-studio:local /data/suspicious.pcap /data/suspicious_safe.pcap
```

---

<a id="python-source-en"></a>
## 🐍 Installing & Running from Python Source

### Step 1: System Prerequisites
* **Linux (Ubuntu / Debian / Kali):**
  ```bash
  sudo apt update && sudo apt install -y git python3 python3-pip python3-venv libxcb-cursor0 tshark
  ```
* **macOS:** `brew install python git wireshark`
* **Windows:** Install [Python 3.10+](https://www.python.org/downloads/) (**Add Python to PATH**), [Git](https://git-scm.com/download/win), and optionally [Wireshark](https://www.wireshark.org/).

### Step 2: Virtual Environment & Launch
* **Linux & macOS:**
  ```bash
  git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
  cd pcap-sanitizer-studio
  python3 -m venv pcap_env
  source pcap_env/bin/activate
  pip install --upgrade pip && pip install -r requirements.txt
  python3 pcap_sanitizer_gui.py
  ```
* **Windows (PowerShell):**
  ```powershell
  git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
  cd pcap-sanitizer-studio
  python -m venv pcap_env
  .\pcap_env\Scripts\Activate.ps1
  pip install --upgrade pip; pip install -r requirements.txt
  python pcap_sanitizer_gui.py
  ```

*(Package locally via PyInstaller: `pyinstaller --clean --noconfirm PcapSanitizer.spec`)*

---

<a id="ollama-en"></a>
## 🤖 Setting Up Local AI Analysis (Ollama)

1. **Install Ollama:**
   * **Linux:** `curl -fsSL https://ollama.com/install.sh | sh`
   * **Windows & macOS:** Download from [ollama.com/download](https://ollama.com/download).
2. **Pull a Local Model:**
   ```bash
   ollama pull qwen2.5-coder:3b   # Lightweight & fast (8GB RAM friendly)
   ollama pull llama3.2           # Balanced security triage
   ```
3. **Connect Inside the App:** Ensure Ollama is running (`ollama serve` on Linux) and click **Refresh Models** in the Ollama bar.

---

<a id="usage-en"></a>
## 🚀 Complete Usage Guide (GUI & CLI)

### 1. Desktop GUI Workflow (C++ Qt6 or Python)
1. Pick your language from the **`🌐 Language`** menu and optionally toggle **`⛶ Fullscreen (F11)`**.
2. Drag and drop one or more `.pcap` / `.pcapng` / `.cap` files into the drop zone or click **Select PCAP Files**.
3. Toggle **Also anonymize public IP addresses**, **Auto-export JSON**, and **Auto-analyze via Ollama** as needed.
4. Click **Analyze JSON via Ollama** to stream the report in real time and save it via **Save Report (`.md`)**.

### 2. Command-Line Interface (`CLI`)
```bash
# Sanitize capture (private IPs/MACs + credentials/cookies)
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap

# Full sanitization including public IP addresses
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap --all-ips
```

---

<a id="troubleshooting-en"></a>
## 🔧 Troubleshooting

| Issue | Cause | Solution |
| :--- | :--- | :--- |
| **`OpenType support missing for "Ubuntu Sans", script 11` in C++ edition** | Default system font lacks Devanagari OpenType tables for the Hindi label (harmless Qt notice) | Install Noto fonts (`sudo apt install -y fonts-noto-core fonts-noto-color-emoji`) or launch with `QT_LOGGING_RULES="qt.text.font.db=false" PcapSanitizerStudio`. |
| **Missing `wpcap.dll` in Windows C++ build** | Packet capture runtime is not installed | Install [Npcap](https://npcap.com/) (or Wireshark) with **WinPcap API-compatible Mode** enabled. |
| **`error: externally-managed-environment`** with `pip` on Ubuntu | PEP 668 system Python protection | Create and activate a virtual environment (`python3 -m venv pcap_env && source pcap_env/bin/activate`). |
| **`qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`** | Missing Qt XCB cursor library on Linux | Run: `sudo apt update && sudo apt install -y libxcb-cursor0`. |
| **Cannot connect to Ollama** | Service stopped or non-default port | Run `ollama serve` and verify the URL is `http://localhost:11434`. |
| **macOS blocks app launch** | Gatekeeper quarantine on unsigned builds | Run `xattr -cr PcapSanitizerStudio.app` and reopen. |
| **`denied` / `unauthorized` on `docker pull`** | Stale cached credentials for `ghcr.io` | Run `docker logout ghcr.io` and retry `docker pull`. |
| **Docker output file owned by `root` on Linux** | Container runs as `root` by default | Pass `--user "$(id -u):$(id -g)"` to `docker run`. |

---

<a id="license-en"></a>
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
