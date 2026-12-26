# Optional portable toolchain container for byt3-lab (Podman / Docker).
# SECURITY WARNING: Containers share the host kernel and are ONLY for Stages 1-7
# (safe binaries & learning). Stage 8 live malware MUST run in isolated VMs only.

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    python3 \
    build-essential \
    nasm \
    gdb \
    strace \
    binutils \
    cmake \
    file \
    xxd \
    manpages-dev \
    mingw-w64 \
    fp-compiler \
    rustc \
    cargo \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash analyst
USER analyst
WORKDIR /workspace/byt3-lab

ENTRYPOINT ["/bin/bash"]
