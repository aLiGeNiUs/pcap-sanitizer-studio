<div align="center">

# 🛡️ PCAP Sanitizer Studio (v1.1.0)
### المنصة المتكاملة لتأمين وتنقية ملفات الشبكة وتحليلها بالذكاء الاصطناعي المحلي (Ollama)

[![Developer](https://img.shields.io/badge/مطور%20البرمجيات-المهندس%20علي%20عاصف-0F141F?style=for-the-badge&logo=hackthebox&logoColor=F5C542)](https://www.youtube.com/@aLiGeNiUs.TheHackers)
[![Platform](https://img.shields.io/badge/الأنظمة%20المدعومة-Linux%20%7C%20Windows%20%7C%20macOS-0284C7?style=for-the-badge)](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)
[![AI Engine](https://img.shields.io/badge/AI%20Integration-Ollama%20Local%20LLM-10B981?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-38BDF8?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-F5C542?style=for-the-badge&logoColor=black)](LICENSE)

**أداة سطح مكتب وسطر أوامر مفتوحة المصدر مصممة لمحللي الأمن السيبراني، وفاحصي البرمجيات الخبيثة (Malware Analysis)، ومحققين الحوادث الرقمية (DFIR)؛ تعمل على تنقية ملفات الشبكة (`PCAP` / `PCAPNG` / `CAP`) من البيانات الحساسة، وتصديرها بصيغة `JSON`، وتحليلها تلقائياً داخل الواجهة عبر نماذج الذكاء الاصطناعي المحلية (Ollama) بخصوصية تامة 100% دون اتصال بالإنترنت.**

<br>

<img src="assets/screenshot.png" alt="واجهة برنامج PCAP Sanitizer Studio" width="880" style="border-radius: 12px; border: 1px solid #1E293B;" />

</div>

---

## 📑 فهرس المحتويات
1. [المميزات والقدرات التقنية](#-المميزات-والقدرات-التقنية)
2. [هيكل ملفات المشروع](#-هيكل-ملفات-المشروع)
3. [التشغيل السريع عبر النسخ التنفيذية الجاهزة (بدون بايثون)](#-التشغيل-السريع-عبر-النسخ-التنفيذية-الجاهزة-بدون-بايثون)
4. [التثبيت والتشغيل من الكود المصدري (لجميع الأنظمة)](#-التثبيت-والتشغيل-من-الكود-المصدري-لجميع-الأنظمة)
5. [تجهيز وربط الذكاء الاصطناعي المحلي (Ollama)](#-تجهيز-وربط-الذكاء-الاصطناعي-المحلي-ollama)
6. [دليل الاستخدام الشامل (الواجهة الرسومية + سطر الأوامر)](#-دليل-الاستخدام-الشامل-الواجهة-الرسومية--سطر-الأوامر)
7. [بناء وتغليف الملفات التنفيذية (PyInstaller)](#-بناء-وتغليف-الملفات-التنفيذية-pyinstaller)
8. [حل المشكلات الشائعة (Troubleshooting)](#-حل-المشكلات-الشائعة-troubleshooting)
9. [التنبيهات الأمنية والرخصة وحقوق التطوير](#-التنبيهات-الأمنية-والرخصة-وحقوق-التطوير)

---

## ✨ المميزات والقدرات التقنية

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
* **🤖 تحليل أمني تلقائي مدمج عبر Ollama (جديد في v1.1.0):**
  * اتصال مباشر بخادم **Ollama** المحلي (`http://localhost:11434`) مع زر تحديث لجلب جميع النماذج المثبّتة على جهازك تلقائياً.
  * تحليل ملفات `JSON` المنقّاة بنقرة واحدة وعرض التقرير الأمني باللغة العربية (ملخص الحركة، المؤشرات المشبوهة، أرقام الحزم، وفلاتر Wireshark للتحقق اليدوي) مع إمكانية حفظ التقرير كملف Markdown (`.md`).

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
├── pcap_sanitizer_gui.py      # الواجهة الرسومية المتكاملة (PySide6 + Ollama Client)
├── PcapSanitizer.spec         # ملف مواصفات تغليف PyInstaller الموحد
├── requirements.txt           # قائمة اعتماديات بايثون
├── .gitignore                 # استبعاد البيئات الافتراضية وملفات البناء وحزم الشبكة الحساسة
├── LICENSE                    # رخصة MIT مفتوحة المصدر
└── README.md                  # الدليل الشامل للمشروع
```

---

## ⚡ التشغيل السريع عبر النسخ التنفيذية الجاهزة (بدون بايثون)

إذا كنت لا ترغب في تثبيت بايثون أو المكتبات البرمجية، يمكنك تحميل النسخة الجاهزة لنظامك مباشرة من صفحة **[Releases](https://github.com/aLiGeNiUs/pcap-sanitizer-studio/releases)**:

| نظام التشغيل | الملف المطلوب تحميله | خطوات التشغيل |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `PcapSanitizer-Windows-x64.exe` | انقر نقراً مزدوجاً على الملف ليعمل مباشرة. *(في حال ظهور تنبيه Windows SmartScreen، اضغط `More info` ثم `Run anyway`)*. |
| **Linux (Ubuntu / Debian)** | `PcapSanitizer-Linux-x86_64` | افتح الطرفية في مجلد التحميل ونفّذ:<br>`sudo apt install -y libxcb-cursor0`<br>`chmod +x PcapSanitizer-Linux-x86_64`<br>`./PcapSanitizer-Linux-x86_64` |
| **macOS** | `PcapSanitizer-macOS.zip` | فك الضغط عن الملف، ثم افتح الطرفية لفك قيد Gatekeeper عن التطبيقات غير الموقّعة وشغّله:<br>`xattr -cr PcapSanitizer.app`<br>`open PcapSanitizer.app` |

---

## 🛠️ التثبيت والتشغيل من الكود المصدري (لجميع الأنظمة)

### الخطوة 1: تثبيت متطلبات النظام الأساسية
*(تثبيت `tshark` اختياري لتسريع تصدير JSON، حيث يملك البرنامج محركاً بديلاً مدمجاً)*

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
  1. ثبّت [Python 3.10+](https://www.python.org/downloads/) مع تفعيل خيار **Add Python to PATH** أثناء التثبيت.
  2. ثبّت [Git for Windows](https://git-scm.com/download/win).
  3. *(اختياري)* ثبّت [Wireshark](https://www.wireshark.org/) مع إبقاء خيار **TShark** مفعّلاً.

### الخطوة 2: استنساخ المستودع وتجهيز البيئة الافتراضية

* **على Linux و macOS:**
  ```bash
  git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
  cd pcap-sanitizer-studio
  python3 -m venv pcap_env
  source pcap_env/bin/activate
  pip install --upgrade pip
  pip install -r requirements.txt
  python3 pcap_sanitizer_gui.py
  ```

* **على Windows (PowerShell):**
  ```powershell
  git clone https://github.com/aLiGeNiUs/pcap-sanitizer-studio.git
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
     curl -fsSL https://ollama.com/install.sh | sh
     ```
   * **Windows و macOS:** حمّل المثبّت الرسمي من [ollama.com/download](https://ollama.com/download) وشغّله.
2. **تحميل نموذج ذكاء اصطناعي مناسب للتحليل الأمني:**
   افتح الطرفية وحمّل أحد النماذج الموصى بها (اختر حسب سعة الذاكرة RAM لديك):
   ```bash
   # نموذج خفيف وسريع (يحتاج 8GB RAM)
   ollama pull qwen2.5-coder:7b

   # أو نموذج متوازن وعالي الدقة في الشرح العربي (يحتاج 8GB - 16GB RAM)
   ollama pull llama3.1:8b
   ```
3. **التشغيل والربط داخل الأداة:**
   * تأكد من عمل خدمة Ollama في الخلفية (تعمل تلقائياً على ويندوز وماك، وعلى لينكس عبر `ollama serve`).
   * داخل واجهة **PCAP Sanitizer Studio**، اضغط على زر **🔄 تحديث النماذج** في قسم Ollama؛ سيتعرف البرنامج تلقائياً على النماذج المثبّتة ويعرضها في القائمة المنسدلة.

---

## 🚀 دليل الاستخدام الشامل (الواجهة الرسومية + سطر الأوامر)

### أولاً: سيناريو العمل المتكامل داخل الواجهة الرسومية
1. **تنقية الملفات:** اسحب ملفاً أو مجموعة ملفات (`.pcap` / `.pcapng` / `.cap`) وأفلتها في منطقة الإسقاط الزرقاء، أو اضغط **رفع عدة ملفات PCAP**.
2. **خيارات الأتمتة:**
   * فعّل **إخفاء عناوين IP العامة أيضاً** إذا كنت لا ترغب في إظهار عناوين السيرفرات الخارجية.
   * فعّل **تصدير JSON تلقائياً بعد تنقية كل ملف** لتحويل كل ملف منقّى مباشرة إلى `filename_safe.json`.
   * فعّل **تحليل تلقائي عبر Ollama بعد التصدير** ليبدأ الذكاء الاصطناعي بقراءة ملف `JSON` فور إنتاجه.
3. **التحليل اليدوي لملفات JSON:** يمكنك في أي وقت الضغط على زر **🤖 تحليل JSON عبر Ollama** لتحليل آخر ملفات مُصدّرة أو اختيار أي ملف `.json` من جهازك، ثم حفظ التقرير النهائي عبر زر **💾 حفظ التقرير**.

### ثانياً: الاستخدام عبر سطر الأوامر (`CLI`)
لدمج محرك التنقية في سكربتات الأتمتة أو الخوادم التي لا تحتوي على واجهة رسومية:

```bash
# 1. تنقية ملف وحفظ الناتج الآمن (إخفاء IP/MAC الداخلية + كلمات المرور والـ Cookies)
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap

# 2. تنقية شاملة تخفي عناوين IP الداخلية والخارجية معاً
python3 sanitize_pcap.py suspicious.pcap suspicious_safe.pcap --all-ips
```

---

## 📦 بناء وتغليف الملفات التنفيذية (PyInstaller)

لتغليف الكود المصدري مع المحرك في ملف تنفيذي واحد مستقل على نظامك الحالي:

```bash
# تأكد من تفعيل البيئة الافتراضية أولاً
source pcap_env/bin/activate        # أو .\pcap_env\Scripts\Activate.ps1 على ويندوز
pyinstaller --clean --noconfirm PcapSanitizer.spec
```
ستجد الملف التنفيذي الجاهز داخل مجلد `dist/`.

---

## 🔧 حل المشكلات الشائعة (Troubleshooting)

| المشكلة | السبب | الحل |
| :--- | :--- | :--- |
| **`error: externally-managed-environment`** عند استخدام `pip` على Ubuntu | حماية بايثون النظام (PEP 668) | أنشئ بيئة افتراضية أولاً عبر `python3 -m venv pcap_env` وفعّلها بـ `source pcap_env/bin/activate` قبل التثبيت. |
| **`qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`** على Linux | نقص مكتبة الربط الرسومية في النظام | نفّذ الأمر: `sudo apt update && sudo apt install -y libxcb-cursor0` |
| **ظهور ملاحظة عدم توفر `tshark`** | برنامج Wireshark غير مثبّت أو غير مضاف لـ PATH | الأداة ستعمل طبيعياً عبر محرك `Scapy` البديل؛ ولتفعيل `tshark` ثبّت حزمة `tshark` على لينكس أو `Wireshark` على ويندوز وماك. |
| **تعذر الاتصال بخادم Ollama** | خدمة Ollama متوقفة أو تعمل على منفذ مختلف | شغّل Ollama في الطرفية عبر `ollama serve` وتأكد أن الرابط في الواجهة هو `http://localhost:11434`. |
| **منع تشغيل التطبيق على macOS** | نظام حماية Gatekeeper للتطبيقات غير الموقّعة | نفّذ في الطرفية: `xattr -cr PcapSanitizer.app` ثم افتح التطبيق. |

---

## ⚠️ التنبيهات الأمنية والرخصة وحقوق التطوير

> [!WARNING]
> **إخلاء مسؤولية وتنبيه أمني:** تقوم الأداة بحجب أشهر صيغ كلمات المرور ورموز المصادقة (`Cookies`، `Tokens`، `API Keys`) وعناوين الشبكة تلقائياً. ومع ذلك، قد تحتوي بعض البروتوكولات المخصصة أو استعلامات `DNS` على أسماء نطاقات داخلية؛ لذا يُنصح دائماً بمراجعة الملف المنقّى سريعاً داخل **Wireshark** قبل رفعه لأي خدمة سحابية خارجية.

### 📄 الرخصة (License)
هذا المشروع مرخص بموجب **رخصة MIT** مفتوحة المصدر — راجع ملف [LICENSE](LICENSE) لمزيد من التفاصيل.

---

<div align="center">

### 👨‍💻 مطور البرمجيات : المهندس علي عاصف

[![Copyright](https://img.shields.io/badge/%C2%A9%202026%20The%20hackers-Ali%20Al--Kazaly%20(%D8%B9%D9%84%D9%8A%20%D8%B9%D8%A7%D8%B5%D9%81)%20%E2%80%93%20aLi%20GeNiUs-000000?style=for-the-badge&labelColor=0F141F&color=000000)](https://www.youtube.com/@aLiGeNiUs.TheHackers)
<br>
[![YouTube](https://img.shields.io/badge/YouTube-@aLiGeNiUs.TheHackers-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/@aLiGeNiUs.TheHackers)

</div>