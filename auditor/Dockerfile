FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssl curl tcpdump python3 faketime git ca-certificates bsdextrautils dnsutils procps iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN sed -i 's/^MinProtocol.*/MinProtocol = None/; s/^CipherString.*/CipherString = DEFAULT:@SECLEVEL=0/' /etc/ssl/openssl.cnf
RUN git clone --depth 1 --branch 3.2 https://github.com/testssl/testssl.sh.git /opt/testssl
COPY build_panel.py /opt/lab/build_panel.py
COPY bin/ /usr/local/bin/
RUN sed -i 's/\r$//' /usr/local/bin/* /opt/lab/build_panel.py && chmod +x /usr/local/bin/*
WORKDIR /root
CMD ["sleep", "infinity"]
