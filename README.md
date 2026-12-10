<div align="center">

# 🛡️ PCAP Sanitizer Studio
### أداة تأمين وتنقية ملفات الشبكة وتصديرها للذكاء الاصطناعي

[![Developer](https://img.shields.io/badge/مطور%20البرمجيات-المهندس%20علي%20عاصف-0F141F?style=for-the-badge&logo=hackthebox&logoColor=F5C542)](https://www.youtube.com/@aLiGeNiUs.TheHackers)
[![Platform](https://img.shields.io/badge/الأنظمة%20المدعومة-Linux%20%7C%20Windows%20%7C%20macOS-0284C7?style=for-the-badge)](https://github.com/aLiGeNiUs)
[![Python](https://img.shields.io/badge/Python-3.10%2B-10B981?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-F5C542?style=for-the-badge&logoColor=black)](LICENSE)

**أداة سطح مكتب وسطر أوامر مفتوحة المصدر لتنقية ملفات التقاط الشبكة (`PCAP` / `PCAPNG`) من البيانات الحساسة، وتجهيزها للتحليل الآمن عبر نماذج الذكاء الاصطناعي المحلية والسحابية دون كشف خصوصية شبكتك.**

<br>

<img src="assets/screenshot.png" alt="واجهة برنامج PCAP Sanitizer Studio" width="860" style="border-radius: 10px; border: 1px solid #1E293B;" />

</div>

---

## ✨ أبرز المميزات

* **🔒 إخفاء متسق للعناوين (Consistent IP & MAC Anonymization):** يحوّل عناوين الـ IP الداخلية (وخيارياً العامة) وعناوين الـ MAC إلى عناوين وهمية ثابتة طوال الملف، مما يحافظ على ترابط الاتصالات بين الأجهزة أثناء التحليل دون كشف البنية الحقيقية للشبكة.
* **✂️ حجب يحافظ على بنية الحزم (Length-Preserving Redaction):** يستبدل كلمات المرور، ورموز الجلسات (`Cookies`، `Bearer Tokens`، `API Keys`)، وبيانات الدخول النصية برموز `*` بنفس الطول الأصلي للحفاظ على صحة أرقام تسلسل `TCP` وميزة `Follow TCP Stream` في Wireshark.
* **📂 معالجة دفعية بالسحب والإفلات (Batch Drag & Drop):** دعم سحب وإفلات أو رفع عشرات ملفات `.pcap` و`.pcapng` و`.cap` دفعة واحدة في خيوط خلفية دون تجميد الواجهة.
* **🤖 تصدير ذكي بصيغة JSON للذكاء الاصطناعي:** زر مدمج لاستخراج أهم الحقول التحليلية (عناوين IP، البروتوكولات، استعلامات DNS، روابط HTTP، وTLS SNI) عبر `tshark`، مع محرك احتياطي تلقائي عبر `Scapy` في حال عدم تثبيت Wireshark.
* **💻 توافق شامل مع أنظمة التشغيل:** يعمل بكفاءة على **Linux** و**Windows** و**macOS** مع معالجة متكاملة للأخطاء والصلاحيات.

---

## 🛠️ متطلبات التشغيل والتثبيت

### 1. تثبيت المتطلبات على النظام (اختياري لتفعيل محرك `tshark` السريع)
* **Ubuntu / Debian:**
  ```bash
  sudo apt update && sudo apt install -y python3-venv libxcb-cursor0 tshark