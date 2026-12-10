#!/usr/bin/env python3
"""
PCAP Sanitizer - أداة لتنقية ملفات الشبكة من البيانات الحساسة
تخفي عناوين IP الداخلية، عناوين MAC، كلمات المرور، Cookies، ورموز المصادقة (Tokens)
مع الحفاظ على سلامة هيكل الحزم وتدفقات TCP.
"""

import argparse
import ipaddress
import re
import sys
from scapy.all import ARP, Ether, IP, PcapReader, PcapWriter, Raw, TCP, UDP

# أنماط البيانات الحساسة في طبقة التطبيقات (HTTP, FTP, POP3, APIs)
SENSITIVE_PATTERNS = [
    # ترويسات HTTP الحساسة (Cookies, Authorization, API Keys)
    re.compile(
        rb"((?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|"
        rb"X-API-Key|X-Auth-Token)\s*:\s*)([^\r\n]+)",
        re.IGNORECASE,
    ),
    # كلمات المرور والرموز داخل الروابط أو النماذج أو JSON
    re.compile(
        rb'((?:password|passwd|pwd|pass|secret|token|api_key|apikey|'
        rb'access_token|refresh_token|session_id|sessionid)'
        rb'["\']?\s*[:=]\s*["\']?)([^&\s\r\n"\',}]+)',
        re.IGNORECASE,
    ),
    # بروتوكولات نصية صريحة مثل FTP و POP3
    re.compile(
        rb"((?:^|\r\n)(?:USER|PASS)\s+)([^\r\n]+)",
        re.IGNORECASE,
    ),
    # رموز Bearer و Basic Auth في أي مكان داخل الحمولة
    re.compile(
        rb"((?:Bearer|Basic)\s+)([A-Za-z0-9\-._~+/=]+)",
        re.IGNORECASE,
    ),
]


class PcapSanitizer:
    def __init__(self, anonymize_public_ips: bool = False):
        self.anonymize_public_ips = anonymize_public_ips
        self.ip_map: dict[str, str] = {}
        self.mac_map: dict[str, str] = {}
        self.stats = {
            "total_packets": 0,
            "redacted_payloads": 0,
        }

    def _map_ip(self, ip_str: str) -> str:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return ip_str

        # استثناء عناوين البث المتعدد والـ Loopback
        if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_unspecified:
            return ip_str

        # إخفاء العناوين الداخلية فقط افتراضياً للحفاظ على إمكانية فحص السيرفرات الخارجية المشبوهة
        if not self.anonymize_public_ips and not ip_obj.is_private:
            return ip_str

        if ip_str not in self.ip_map:
            idx = len(self.ip_map) + 1
            octet3 = (idx // 254) % 255
            octet4 = (idx % 254) + 1
            prefix = "10.250" if ip_obj.is_private else "198.51"
            self.ip_map[ip_str] = f"{prefix}.{octet3}.{octet4}"

        return self.ip_map[ip_str]

    def _map_mac(self, mac_str: str) -> str:
        mac_lower = mac_str.lower()
        if mac_lower in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            return mac_str

        # استثناء عناوين Multicast MAC
        try:
            if int(mac_lower.split(":")[0], 16) & 1:
                return mac_str
        except ValueError:
            return mac_str

        if mac_lower not in self.mac_map:
            idx = len(self.mac_map) + 1
            b1 = (idx >> 16) & 0xFF
            b2 = (idx >> 8) & 0xFF
            b3 = idx & 0xFF
            # 02:xx يشير إلى عنوان MAC محلي مُولّد (Locally Administered)
            self.mac_map[mac_lower] = f"02:00:00:{b1:02x}:{b2:02x}:{b3:02x}"

        return self.mac_map[mac_lower]

    @staticmethod
    def _mask_match(match: re.Match) -> bytes:
        prefix = match.group(1)
        secret = match.group(2)
        return prefix + (b"*" * len(secret))

    def _sanitize_payload(self, payload: bytes) -> tuple[bytes, bool]:
        modified = False
        sanitized = payload
        for pattern in SENSITIVE_PATTERNS:
            new_data, count = pattern.subn(self._mask_match, sanitized)
            if count > 0:
                sanitized = new_data
                modified = True
        return sanitized, modified

    def process_packet(self, pkt):
        self.stats["total_packets"] += 1
        ip_or_payload_changed = False

        # 1. إخفاء عناوين MAC في طبقة Ethernet
        if Ether in pkt:
            pkt[Ether].src = self._map_mac(pkt[Ether].src)
            pkt[Ether].dst = self._map_mac(pkt[Ether].dst)

        # 2. إخفاء العناوين في حزم ARP
        if ARP in pkt:
            pkt[ARP].hwsrc = self._map_mac(pkt[ARP].hwsrc)
            pkt[ARP].hwdst = self._map_mac(pkt[ARP].hwdst)
            pkt[ARP].psrc = self._map_ip(pkt[ARP].psrc)
            pkt[ARP].pdst = self._map_ip(pkt[ARP].pdst)

        # 3. إخفاء عناوين IPv4
        if IP in pkt:
            new_src = self._map_ip(pkt[IP].src)
            new_dst = self._map_ip(pkt[IP].dst)
            if new_src != pkt[IP].src or new_dst != pkt[IP].dst:
                pkt[IP].src = new_src
                pkt[IP].dst = new_dst
                ip_or_payload_changed = True

        # 4. تنقية البيانات النصية الحساسة في الحمولة (Payload)
        if Raw in pkt and pkt[Raw].load:
            cleaned_load, was_redacted = self._sanitize_payload(bytes(pkt[Raw].load))
            if was_redacted:
                pkt[Raw].load = cleaned_load
                self.stats["redacted_payloads"] += 1
                ip_or_payload_changed = True

        # 5. حذف Checksums ليُعيد Scapy حسابها بشكل صحيح عند الحفظ
        if ip_or_payload_changed and IP in pkt:
            if hasattr(pkt[IP], "chksum"):
                del pkt[IP].chksum
            if TCP in pkt and hasattr(pkt[TCP], "chksum"):
                del pkt[TCP].chksum
            if UDP in pkt and hasattr(pkt[UDP], "chksum"):
                del pkt[UDP].chksum

        return pkt

    def sanitize_file(self, input_path: str, output_path: str):
        with PcapReader(input_path) as reader, PcapWriter(output_path, sync=False) as writer:
            for pkt in reader:
                clean_pkt = self.process_packet(pkt)
                writer.write(clean_pkt)


def main():
    parser = argparse.ArgumentParser(
        description="تأمين وتنقية ملفات PCAP من البيانات الحساسة قبل تحليلها."
    )
    parser.add_argument("input", help="مسار ملف PCAP الأصلي")
    parser.add_argument("output", help="مسار ملف PCAP الآمن الناتج")
    parser.add_argument(
        "--all-ips",
        action="store_true",
        help="إخفاء عناوين IP العامة أيضاً (وليس الداخلية فقط)",
    )
    args = parser.parse_args()

    sanitizer = PcapSanitizer(anonymize_public_ips=args.all_ips)
    try:
        sanitizer.sanitize_file(args.input, args.output)
    except Exception as exc:
        print(f"[خطأ] تعذّرت معالجة الملف: {exc}", file=sys.stderr)
        sys.exit(1)

    print("تمت تنقية الملف بنجاح:")
    print(f"  - إجمالي الحزم المعالجة : {sanitizer.stats['total_packets']}")
    print(f"  - عناوين IP المخفية      : {len(sanitizer.ip_map)}")
    print(f"  - عناوين MAC المخفية     : {len(sanitizer.mac_map)}")
    print(f"  - حزم حُجبت بياناتها     : {sanitizer.stats['redacted_payloads']}")
    print(f"  - الملف الآمن الناتج     : {args.output}")


if __name__ == "__main__":
    main()