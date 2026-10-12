FROM ubuntu:24.04

# Install core toolchain
RUN apt update && DEBIAN_FRONTEND=noninteractive apt install -y \
    gcc \
    gdb \
    python3 \
    python3-pip \
    tmux \
    git \
    file \
    vim \
    curl \
    python3-pwntools \
    && rm -rf /var/lib/apt/lists/*

# Install pwndbg (recommended GDB plugin)
RUN git clone --depth=1 https://github.com/pwndbg/pwndbg /opt/pwndbg \
    && cd /opt/pwndbg && ./setup.sh

# Make pwndbg the default gdb
RUN echo 'alias gdb="/opt/pwndbg/.venv/bin/pwndbg"' >> /root/.bashrc

# Create a working directory
WORKDIR /workspace