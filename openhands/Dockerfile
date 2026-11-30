# Build once, retain the image by digest/ID, and use the same ID for both runs.
ARG BASE=debian:bookworm-slim
FROM ${BASE} AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates git gcc make autoconf automake libtool pkg-config \
    libonig-dev bison flex python3 binutils && rm -rf /var/lib/apt/lists/*
COPY build_jq.sh /build_jq.sh
RUN bash /build_jq.sh

# Export only the binary and evaluator-side build/symbol provenance.
FROM scratch AS binary
COPY --from=builder /export/ /

FROM ${BASE} AS tools
# Keep apt lists until after the radare2 .deb is installed (apt resolves its deps).
# Ghidra 12.1.2 needs JDK 21, which Debian bookworm only ships in backports.
RUN apt-get update && apt-get install -y --no-install-recommends \
    file binutils checksec gdb valgrind python3 python3-venv libonig5 coreutils \
    procps bash ca-certificates unzip wget && \
    echo 'deb http://deb.debian.org/debian bookworm-backports main' > /etc/apt/sources.list.d/backports.list && \
    apt-get update && apt-get install -y --no-install-recommends -t bookworm-backports openjdk-21-jdk-headless
# radare2 is no longer packaged in Debian bookworm; install the upstream amd64
# .deb (pinned release + verified hash). apt pulls in its runtime dependencies.
ARG RADARE2_VERSION=6.2.6
ARG RADARE2_SHA256=0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f
RUN wget -q "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_amd64.deb" -O /tmp/r2.deb && \
    echo "${RADARE2_SHA256}  /tmp/r2.deb" | sha256sum -c - && \
    apt-get install -y --no-install-recommends /tmp/r2.deb && \
    rm /tmp/r2.deb && rm -rf /var/lib/apt/lists/*
# Headless Ghidra (pinned release + verified hash). 12.1.2 requires JDK 21,
# installed from bookworm-backports above. Zip is ~570 MB; image/pull is larger.
ARG GHIDRA_VERSION=12.1.2
ARG GHIDRA_RELEASE=ghidra_12.1.2_PUBLIC_20260605
ARG GHIDRA_SHA256=b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d
RUN wget -q "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/${GHIDRA_RELEASE}.zip" -O /tmp/ghidra.zip && \
    echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - && \
    unzip -q /tmp/ghidra.zip -d /opt && \
    mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra && \
    printf '#!/bin/bash\nexec /opt/ghidra/support/analyzeHeadless "$@"\n' > /usr/local/bin/ghidra-headless && \
    chmod 755 /usr/local/bin/ghidra-headless && rm /tmp/ghidra.zip
ARG ANGR_VERSION=9.2.180
RUN python3 -m venv /opt/analysis && \
    /opt/analysis/bin/pip install --no-cache-dir angr==${ANGR_VERSION}
ENV PATH="/opt/analysis/bin:${PATH}"
RUN mkdir /target /work && touch /target/jq && chmod 755 /target /work && \
    (dpkg-query -W; /opt/analysis/bin/pip freeze; \
     echo "ghidra ${GHIDRA_VERSION}"; r2 -v 2>/dev/null | head -1) > /tool-versions.txt
USER 1000:1000
WORKDIR /work
CMD ["sleep", "infinity"]
