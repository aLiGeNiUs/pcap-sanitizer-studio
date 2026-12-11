#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

struct SanitizeStats {
    uint64_t totalPackets = 0;
    uint64_t anonymizedIps = 0;
    uint64_t anonymizedMacs = 0;
    uint64_t redactedPayloads = 0;
};

class PcapSanitizer {
public:
    explicit PcapSanitizer(bool anonymizePublicIps = false);

    bool sanitizeFile(const std::string& inputPath,
                      const std::string& outputPath,
                      std::string& errorMessage);

    static bool exportFallbackJson(const std::string& pcapPath,
                                   const std::string& jsonPath,
                                   int maxPackets,
                                   int& outCount,
                                   std::string& errorMessage);

    const SanitizeStats& stats() const { return m_stats; }

private:
    bool m_anonymizePublicIps;
    SanitizeStats m_stats;

    std::unordered_map<uint32_t, uint32_t> m_ipMap;
    std::unordered_map<uint64_t, uint64_t> m_macMap;
    uint32_t m_privateIpCounter = 1;
    uint32_t m_publicIpCounter = 1;
    uint32_t m_macCounter = 1;

    void anonymizeMac(uint8_t* mac);
    bool anonymizeIpv4(uint8_t* ipBytes);
    bool redactPayloadInPlace(uint8_t* payload, size_t len);

    static uint16_t computeChecksum(const uint8_t* data, size_t len);
    static void recomputeIpv4Checksum(uint8_t* ipHdr, size_t ihl);
    static void recomputeTcpChecksum(const uint8_t* ipHdr, uint8_t* tcpSeg, size_t tcpLen);
    static void recomputeUdpChecksum(const uint8_t* ipHdr, uint8_t* udpSeg, size_t udpLen);
    static std::string escapeJson(const std::string& s);
};
