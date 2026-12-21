FROM kalilinux/kali-rolling
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap curl gobuster dirb sshpass openssh-client postgresql-client jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /root
CMD ["bash"]
