FROM python:3.11-slim

LABEL org.opencontainers.image.source="https://github.com/aLiGeNiUs/pcap-sanitizer-studio" \
      org.opencontainers.image.description="PCAP Sanitizer Studio CLI - Consistent IP/MAC anonymization and length-preserving payload redaction" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Ali Al-Kazaly (aLi GeNiUs)"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && \
    apt-get install -y --no-install-recommends tshark && \
    rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir scapy

WORKDIR /app
COPY sanitize_pcap.py /app/sanitize_pcap.py

ENTRYPOINT ["python3", "/app/sanitize_pcap.py"]
CMD ["--help"]