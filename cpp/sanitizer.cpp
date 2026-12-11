#include "sanitizer.h"

#include <pcap.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <regex>
#include <sstream>

namespace {

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void writeBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

uint64_t macToKey(const uint8_t* mac) {
    uint64_t k = 0;
    for (int i = 0; i < 6; ++i) {
        k = (k << 8) | mac[i];
    }
    return k;
}

void keyToMac(uint64_t k, uint8_t* mac) {
    for (int i = 5; i >= 0; --i) {
        mac[i] = static_cast<uint8_t>(k & 0xFF);
        k >>= 8;
    }
}

bool isSpecialIpv4(uint32_t ip) {
    uint8_t a = (ip >> 24) & 0xFF;
    if (ip == 0x00000000u || ip == 0xFFFFFFFFu) return true;
    if (a == 127) return true;                // Loopback
    if (a >= 224 && a <= 239) return true;    // Multicast
    return false;
}

bool isPrivateIpv4(uint32_t ip) {
    uint8_t a = (ip >> 24) & 0xFF;
    uint8_t b = (ip >> 16) & 0xFF;
    if (a == 10) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a == 169 && b == 254) return true;
    return false;
}

std::string ipv4ToString(const uint8_t* ip) {
    std::ostringstream oss;
    oss << static_cast<int>(ip[0]) << '.'
        << static_cast<int>(ip[1]) << '.'
        << static_cast<int>(ip[2]) << '.'
        << static_cast<int>(ip[3]);
    return oss.str();
}

bool findIpv4Offset(int linkType, const uint8_t* data, size_t len, size_t& ipOffset, bool& hasEth) {
    hasEth = false;
    if (linkType == DLT_EN10MB) {
        if (len < 14) return false;
        hasEth = true;
        uint16_t etherType = readBe16(data + 12);
        size_t off = 14;
        while (etherType == 0x8100 || etherType == 0x88A8) {
            if (off + 4 > len) return false;
            etherType = readBe16(data + off + 2);
            off += 4;
        }
        if (etherType != 0x0800) return false;
        ipOffset = off;
        return true;
    }
    if (linkType == DLT_LINUX_SLL) {
        if (len < 16) return false;
        if (readBe16(data + 14) != 0x0800) return false;
        ipOffset = 16;
        return true;
    }
#ifdef DLT_LINUX_SLL2
    if (linkType == DLT_LINUX_SLL2) {
        if (len < 20) return false;
        if (readBe16(data) != 0x0800) return false;
        ipOffset = 20;
        return true;
    }
#endif
    if (linkType == DLT_RAW) {
        if (len < 20) return false;
        if ((data[0] >> 4) != 4) return false;
        ipOffset = 0;
        return true;
    }
    return false;
}

const std::vector<std::regex>& getRedactionPatterns() {
    static const std::vector<std::regex> patterns = {
        std::regex(
            R"rx(((?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token)\s*:\s*)([^\r\n]+))rx",
            std::regex::icase | std::regex::ECMAScript),
        std::regex(
            R"rx(((?:password|passwd|pwd|pass|token|access_token|secret|api_key|apikey|session_id|sessionid|sid)\s*=\s*)([^&\r\n\s;'"]+))rx",
            std::regex::icase | std::regex::ECMAScript),
        std::regex(
            R"rx(("(?:password|passwd|pwd|token|access_token|secret|api_key|session_id)"\s*:\s*")([^"]+))rx",
            std::regex::icase | std::regex::ECMAScript),
        std::regex(
            R"rx(((?:^|\r\n)(?:PASS|USER)\s+)([^\r\n]+))rx",
            std::regex::icase | std::regex::ECMAScript)
    };
    return patterns;
}

} // namespace

PcapSanitizer::PcapSanitizer(bool anonymizePublicIps)
    : m_anonymizePublicIps(anonymizePublicIps) {}

void PcapSanitizer::anonymizeMac(uint8_t* mac) {
    if ((mac[0] & 0x01) != 0) return;

    uint64_t key = macToKey(mac);
    auto it = m_macMap.find(key);
    if (it == m_macMap.end()) {
        uint32_t id = m_macCounter++;
        uint64_t fake = (0x020000ULL << 24) | (id & 0xFFFFFFULL);
        it = m_macMap.emplace(key, fake).first;
    }
    keyToMac(it->second, mac);
}

bool PcapSanitizer::anonymizeIpv4(uint8_t* ipBytes) {
    uint32_t ip = readBe32(ipBytes);
    if (isSpecialIpv4(ip)) return false;

    bool isPriv = isPrivateIpv4(ip);
    if (!isPriv && !m_anonymizePublicIps) return false;

    auto it = m_ipMap.find(ip);
    if (it == m_ipMap.end()) {
        uint32_t fake = 0;
        if (isPriv) {
            uint32_t id = m_privateIpCounter++;
            uint8_t hi = static_cast<uint8_t>((id >> 8) & 0xFF);
            uint8_t lo = static_cast<uint8_t>(id & 0xFF);
            if (lo == 0 || lo == 255) lo = 1;
            fake = (10u << 24) | (250u << 16) | (static_cast<uint32_t>(hi) << 8) | lo;
        } else {
            uint32_t id = m_publicIpCounter++;
            uint8_t hi = static_cast<uint8_t>((id >> 8) & 0xFF);
            uint8_t lo = static_cast<uint8_t>(id & 0xFF);
            if (lo == 0 || lo == 255) lo = 1;
            fake = (198u << 24) | (51u << 16) | (static_cast<uint32_t>(hi) << 8) | lo;
        }
        it = m_ipMap.emplace(ip, fake).first;
    }
    writeBe32(ipBytes, it->second);
    return true;
}

bool PcapSanitizer::redactPayloadInPlace(uint8_t* payload, size_t len) {
    if (len == 0) return false;

    std::string text(reinterpret_cast<const char*>(payload), len);
    bool modified = false;

    for (const auto& re : getRedactionPatterns()) {
        auto begin = std::sregex_iterator(text.begin(), text.end(), re);
        auto end = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) {
            if (it->size() >= 3) {
                auto pos = static_cast<size_t>(it->position(2));
                auto matchLen = static_cast<size_t>(it->length(2));
                if (pos + matchLen <= len && matchLen > 0) {
                    std::memset(payload + pos, '*', matchLen);
                    modified = true;
                }
            }
        }
    }
    return modified;
}

uint16_t PcapSanitizer::computeChecksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += readBe16(data + i);
        i += 2;
    }
    if (i < len) {
        sum += static_cast<uint32_t>(data[i]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

void PcapSanitizer::recomputeIpv4Checksum(uint8_t* ipHdr, size_t ihl) {
    ipHdr[10] = 0;
    ipHdr[11] = 0;
    uint16_t csum = computeChecksum(ipHdr, ihl);
    writeBe16(ipHdr + 10, csum);
}

void PcapSanitizer::recomputeTcpChecksum(const uint8_t* ipHdr, uint8_t* tcpSeg, size_t tcpLen) {
    if (tcpLen < 20) return;
    tcpSeg[16] = 0;
    tcpSeg[17] = 0;

    uint32_t sum = 0;
    sum += readBe16(ipHdr + 12);
    sum += readBe16(ipHdr + 14);
    sum += readBe16(ipHdr + 16);
    sum += readBe16(ipHdr + 18);
    sum += 6u;
    sum += static_cast<uint32_t>(tcpLen);

    size_t i = 0;
    while (i + 1 < tcpLen) {
        sum += readBe16(tcpSeg + i);
        i += 2;
    }
    if (i < tcpLen) {
        sum += static_cast<uint32_t>(tcpSeg[i]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    writeBe16(tcpSeg + 16, static_cast<uint16_t>(~sum & 0xFFFFu));
}

void PcapSanitizer::recomputeUdpChecksum(const uint8_t* ipHdr, uint8_t* udpSeg, size_t udpLen) {
    if (udpLen < 8) return;
    if (readBe16(udpSeg + 6) == 0) return;

    udpSeg[6] = 0;
    udpSeg[7] = 0;

    uint32_t sum = 0;
    sum += readBe16(ipHdr + 12);
    sum += readBe16(ipHdr + 14);
    sum += readBe16(ipHdr + 16);
    sum += readBe16(ipHdr + 18);
    sum += 17u;
    sum += static_cast<uint32_t>(udpLen);

    size_t i = 0;
    while (i + 1 < udpLen) {
        sum += readBe16(udpSeg + i);
        i += 2;
    }
    if (i < udpLen) {
        sum += static_cast<uint32_t>(udpSeg[i]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    uint16_t csum = static_cast<uint16_t>(~sum & 0xFFFFu);
    writeBe16(udpSeg + 6, csum == 0 ? 0xFFFFu : csum);
}

bool PcapSanitizer::sanitizeFile(const std::string& inputPath,
                                 const std::string& outputPath,
                                 std::string& errorMessage) {
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* inHandle = pcap_open_offline(inputPath.c_str(), errbuf);
    if (!inHandle) {
        errorMessage = std::string("pcap_open_offline failed: ") + errbuf;
        return false;
    }

    int linkType = pcap_datalink(inHandle);
    pcap_t* deadHandle = pcap_open_dead(linkType, 65535);
    if (!deadHandle) {
        pcap_close(inHandle);
        errorMessage = "pcap_open_dead failed.";
        return false;
    }

    pcap_dumper_t* dumper = pcap_dump_open(deadHandle, outputPath.c_str());
    if (!dumper) {
        errorMessage = std::string("pcap_dump_open failed: ") + pcap_geterr(deadHandle);
        pcap_close(deadHandle);
        pcap_close(inHandle);
        return false;
    }

    struct pcap_pkthdr* hdr = nullptr;
    const u_char* data = nullptr;
    int res = 0;

    while ((res = pcap_next_ex(inHandle, &hdr, &data)) >= 0) {
        if (res == 0) continue;
        m_stats.totalPackets++;

        std::vector<uint8_t> pkt(data, data + hdr->caplen);
        size_t ipOffset = 0;
        bool hasEth = false;

        if (linkType == DLT_EN10MB && pkt.size() >= 14) {
            anonymizeMac(pkt.data());
            anonymizeMac(pkt.data() + 6);
        }

        if (findIpv4Offset(linkType, pkt.data(), pkt.size(), ipOffset, hasEth)) {
            if (ipOffset + 20 <= pkt.size() && (pkt[ipOffset] >> 4) == 4) {
                uint8_t* ipHdr = pkt.data() + ipOffset;
                size_t ihl = static_cast<size_t>(ipHdr[0] & 0x0F) * 4;
                size_t totalLen = readBe16(ipHdr + 2);

                if (ihl >= 20 && ipOffset + ihl <= pkt.size()) {
                    bool ipChanged = false;
                    ipChanged |= anonymizeIpv4(ipHdr + 12);
                    ipChanged |= anonymizeIpv4(ipHdr + 16);

                    uint8_t proto = ipHdr[9];
                    size_t ipEnd = std::min(pkt.size(), ipOffset + totalLen);
                    bool fullIpCaptured = (totalLen >= ihl && ipOffset + totalLen <= pkt.size());
                    bool payloadChanged = false;

                    if (proto == 6 && ipOffset + ihl + 20 <= ipEnd) {
                        uint8_t* tcpSeg = ipHdr + ihl;
                        size_t tcpLen = ipEnd - (ipOffset + ihl);
                        size_t tcpHdrLen = static_cast<size_t>((tcpSeg[12] >> 4) & 0x0F) * 4;
                        if (tcpHdrLen >= 20 && tcpHdrLen <= tcpLen) {
                            if (tcpLen > tcpHdrLen) {
                                payloadChanged = redactPayloadInPlace(tcpSeg + tcpHdrLen, tcpLen - tcpHdrLen);
                            }
                            if ((ipChanged || payloadChanged) && fullIpCaptured) {
                                recomputeTcpChecksum(ipHdr, tcpSeg, totalLen - ihl);
                            }
                        }
                    } else if (proto == 17 && ipOffset + ihl + 8 <= ipEnd) {
                        uint8_t* udpSeg = ipHdr + ihl;
                        size_t udpLen = ipEnd - (ipOffset + ihl);
                        if (udpLen > 8) {
                            payloadChanged = redactPayloadInPlace(udpSeg + 8, udpLen - 8);
                        }
                        if ((ipChanged || payloadChanged) && fullIpCaptured) {
                            recomputeUdpChecksum(ipHdr, udpSeg, totalLen - ihl);
                        }
                    }

                    if (payloadChanged) {
                        m_stats.redactedPayloads++;
                    }
                    if (ipChanged) {
                        recomputeIpv4Checksum(ipHdr, ihl);
                    }
                }
            }
        }

        pcap_dump(reinterpret_cast<u_char*>(dumper), hdr, pkt.data());
    }

    m_stats.anonymizedIps = m_ipMap.size();
    m_stats.anonymizedMacs = m_macMap.size();

    pcap_dump_close(dumper);
    pcap_close(deadHandle);
    pcap_close(inHandle);

    if (res == -1) {
        errorMessage = "Error reading packet stream from capture file.";
        return false;
    }
    return true;
}

std::string PcapSanitizer::escapeJson(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    return oss.str();
}

bool PcapSanitizer::exportFallbackJson(const std::string& pcapPath,
                                       const std::string& jsonPath,
                                       int maxPackets,
                                       int& outCount,
                                       std::string& errorMessage) {
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* inHandle = pcap_open_offline(pcapPath.c_str(), errbuf);
    if (!inHandle) {
        errorMessage = std::string("pcap_open_offline failed: ") + errbuf;
        return false;
    }

    std::ofstream out(jsonPath, std::ios::out | std::ios::trunc);
    if (!out.is_open()) {
        pcap_close(inHandle);
        errorMessage = "Cannot open JSON output file for writing.";
        return false;
    }

    int linkType = pcap_datalink(inHandle);
    struct pcap_pkthdr* hdr = nullptr;
    const u_char* data = nullptr;
    int res = 0;
    outCount = 0;

    out << "[\n";
    while ((res = pcap_next_ex(inHandle, &hdr, &data)) >= 0) {
        if (res == 0) continue;
        if (outCount >= maxPackets) break;

        if (outCount > 0) out << ",\n";
        outCount++;

        double ts = static_cast<double>(hdr->ts.tv_sec) + static_cast<double>(hdr->ts.tv_usec) / 1e6;
        out << "  {\n"
            << "    \"frame\": " << outCount << ",\n"
            << "    \"time\": " << std::fixed << std::setprecision(6) << ts << ",\n"
            << "    \"length\": " << hdr->len;

        size_t ipOffset = 0;
        bool hasEth = false;
        if (findIpv4Offset(linkType, data, hdr->caplen, ipOffset, hasEth)) {
            if (ipOffset + 20 <= hdr->caplen && (data[ipOffset] >> 4) == 4) {
                const uint8_t* ipHdr = data + ipOffset;
                size_t ihl = static_cast<size_t>(ipHdr[0] & 0x0F) * 4;
                uint8_t proto = ipHdr[9];

                out << ",\n    \"ip_src\": \"" << ipv4ToString(ipHdr + 12) << "\"";
                out << ",\n    \"ip_dst\": \"" << ipv4ToString(ipHdr + 16) << "\"";

                if (proto == 6 && ipOffset + ihl + 4 <= hdr->caplen) {
                    out << ",\n    \"protocol\": \"TCP\"";
                    out << ",\n    \"src_port\": " << readBe16(ipHdr + ihl);
                    out << ",\n    \"dst_port\": " << readBe16(ipHdr + ihl + 2);
                } else if (proto == 17 && ipOffset + ihl + 4 <= hdr->caplen) {
                    out << ",\n    \"protocol\": \"UDP\"";
                    out << ",\n    \"src_port\": " << readBe16(ipHdr + ihl);
                    out << ",\n    \"dst_port\": " << readBe16(ipHdr + ihl + 2);
                } else if (proto == 1) {
                    out << ",\n    \"protocol\": \"ICMP\"";
                } else {
                    out << ",\n    \"protocol\": \"IP(" << static_cast<int>(proto) << ")\"";
                }
            }
        }
        out << "\n  }";
    }
    out << "\n]\n";
    out.close();
    pcap_close(inHandle);
    return true;
}
