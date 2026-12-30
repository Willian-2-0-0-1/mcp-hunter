# syntax=docker/dockerfile:1
# ============================================================================
# MCP Hunter — imagem Debian isolada (bookworm-slim, multi-stage com estágio Go)
# Fonte dos itens: bloco "## INSTALL" de docs/KOBBT-CATALOGO.md + lista padrão
# de pentest aprovada (SPEC §4.2) + CLIs das tools ADOPT + runtime (SPEC §4.3).
# Todas as versões foram verificadas ao vivo (proxy.golang.org, GitHub Releases,
# nodejs.org, sources.debian.org) — nenhuma "@latest".
# ============================================================================

# ---------------------------------------------------------------------------
# ESTÁGIO 1 (base): apt do bookworm. Editável via
#   docker build --build-arg APT_PACKAGES="..." .
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS base
ARG DEBIAN_FRONTEND=noninteractive
# Lista padrão (SPEC §4.2: curl wget git jq python3 python3-pip nmap whatweb
# netcat-openbsd openssh-client bind9-dnsutils/dnsutils whois) + INSTALL apt
# (parallel prips masscan chromium awscli openssl build-essential libpcap-dev
# python3-venv unzip) + runtime (bash procps iproute2 xz-utils file ca-certificates)
# + ADOPT (dirb p/ dir_bust). sqlmap entra via PIP (decisão do INSTALL).
# "chromium-browser" NÃO entra: não existe no bookworm (bloco nao: do INSTALL).
ARG APT_PACKAGES="ca-certificates curl wget git jq parallel whois dnsutils bind9-dnsutils unzip xz-utils file bash procps iproute2 openssh-client openssl python3 python3-pip python3-venv build-essential libpcap-dev nmap masscan netcat-openbsd prips chromium awscli dirb whatweb"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ${APT_PACKAGES} \
 && rm -rf /var/lib/apt/lists/*

# venv /opt/venv: PEP 668 proíbe pip global no bookworm.
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

# ---------------------------------------------------------------------------
# ESTÁGIO 2 (gobuild): toolchain Go oficial via tarball (golang-go do bookworm
# é 1.19 e não compila nuclei v3/amass v4) + os 33 módulos Go do bloco INSTALL
# com módulo@versão confirmado no proxy.golang.org. GOBIN isolado em /out/go-bin
# para o COPY não vazar o toolchain (os binários terminam em /usr/local/bin).
# ---------------------------------------------------------------------------
FROM base AS gobuild
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOPATH=/go GOBIN=/out/go-bin
RUN curl -fsSL https://go.dev/dl/go1.27.5.linux-amd64.tar.gz -o /tmp/go.tgz \
 && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
ENV PATH="/usr/local/go/bin:${PATH}"
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1 \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
 && go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0 \
 && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0 \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 \
 && go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.2.1 \
 && go install github.com/projectdiscovery/mapcidr/cmd/mapcidr@v1.1.97 \
 && go install github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.4 \
 && go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.4.1 \
 && go install github.com/projectdiscovery/notify/cmd/notify@v1.0.7 \
 && go install github.com/projectdiscovery/chaos-client/cmd/chaos@v0.5.2 \
 && go install github.com/tomnomnom/waybackurls@v0.1.0 \
 && go install github.com/tomnomnom/anew@v0.1.1 \
 && go install github.com/tomnomnom/qsreplace@v0.0.3 \
 && go install github.com/tomnomnom/unfurl@v0.4.3 \
 && go install github.com/tomnomnom/gf@v0.0.0-20200618134122-dcd4c361f9f5 \
 && go install github.com/tomnomnom/assetfinder@v0.1.1 \
 && go install github.com/tomnomnom/httprobe@v0.1.2 \
 && go install github.com/lc/gau/v2/cmd/gau@v2.2.4 \
 && go install github.com/lc/subjs@v1.0.1 \
 && go install github.com/ffuf/ffuf/v2@v2.3.0 \
 && go install github.com/hahwul/dalfox/v2@v2.13.2 \
 && go install github.com/Emoe/kxss@v0.0.0-20260531193025-acb2dc76e840 \
 && go install github.com/ferreiraklet/airixss@v0.0.0-20220913191250-4c36e01b78fd \
 && go install github.com/jaeles-project/gospider@v1.1.6 \
 && go install github.com/hakluke/hakrawler@v0.0.0-20260805040537-52a16fe61bd1 \
 && go install github.com/hakluke/hakrevdns@v0.0.0-20260805040540-2a847d3a1edc \
 && go install github.com/edoardottt/cariddi/cmd/cariddi@v1.4.6 \
 && go install github.com/d3mondev/puredns/v2@v2.1.1 \
 && go install github.com/sensepost/gowitness@v0.0.0-20261011045312-601c84367aaf \
 && go install github.com/gwen001/github-subdomains@v1.2.2 \
 && go install github.com/j3ssie/metabigor@v1.2.8

# ---------------------------------------------------------------------------
# ESTÁGIO 3 (runtime): binários Go + Releases fixados + massdns do fonte +
# dados (INSTALL git:/wget:) + Node 22 fixado + pip do INSTALL + servidor MCP.
# ---------------------------------------------------------------------------
FROM base AS runtime
ENV PATH="/opt/venv/bin:${PATH}"

# --- binários Go compilados no estágio gobuild ---
COPY --from=gobuild /out/go-bin/ /usr/local/bin/

# --- binario: GitHub Releases (versões verificadas por HTTP nesta pesquisa) ---
ARG FEROXBUSTER_VERSION=2.14.0
ARG X8_VERSION=4.3.0
ARG TRUFFLEHOG_VERSION=3.101.0
RUN curl -fsSL "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VERSION}/x86_64-linux-feroxbuster.tar.gz" -o /tmp/ferox.tgz \
 && tar -C /usr/local/bin -xzf /tmp/ferox.tgz feroxbuster && rm -f /tmp/ferox.tgz \
 && curl -fsSL "https://github.com/Sh1Yo/x8/releases/download/v${X8_VERSION}/x86_64-linux-x8.gz" -o /tmp/x8.gz \
 && gunzip -c /tmp/x8.gz > /usr/local/bin/x8 && chmod 0755 /usr/local/bin/x8 && rm -f /tmp/x8.gz \
 && curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" -o /tmp/th.tgz \
 && tar -C /usr/local/bin -xzf /tmp/th.tgz trufflehog && rm -f /tmp/th.tgz

# --- apt: massdns (INSTALL) — NÃO existe no bookworm (verificado em
#     sources.debian.org). A tentativa apt falha de forma controlada e o
#     binário é compilado do fonte (build-essential já instalado) para que
#     shuffledns/puredns tenham o backend de resolução.
RUN apt-get update \
 && (apt-get install -y --no-install-recommends massdns || echo "massdns ausente do bookworm — compilando do fonte") \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://github.com/blechschmidt/massdns /tmp/massdns \
 && make -C /tmp/massdns \
 && install -m 0755 /tmp/massdns/bin/massdns /usr/local/bin/massdns \
 && rm -rf /tmp/massdns

# --- git: (INSTALL) padrões gf + wordlists + templates ---
RUN git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns /tmp/Gf-Patterns \
 && mkdir -p /root/.gf /usr/share/wordlists \
 && cp /tmp/Gf-Patterns/*.json /root/.gf/ \
 && rm -rf /tmp/Gf-Patterns
RUN git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/wordlists/seclists
RUN git clone --depth 1 https://github.com/six2dez/OneListForAll /usr/share/wordlists/OneListForAll
RUN git clone --depth 1 https://github.com/Ademking/php2shell-nuclei-templates /opt/nuclei-extra/php2shell

# --- wget: (INSTALL) resolvers trickest + gist do jhaddix (26 MB, verificado) ---
RUN wget -qO /usr/share/wordlists/resolvers.txt https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
 && wget -qO /usr/share/wordlists/resolvers-trusted.txt https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt \
 && wget -qO /usr/share/wordlists/jhaddix-all.txt https://gist.githubusercontent.com/jhaddix/86a06c5dc309d08580a018c66354a056/raw/all.txt

# --- npm: bloco npm do INSTALL é vazio — node/npm só servem ao servidor MCP ---
# --- Node 22 fixado (nodejs.org/dist, v22.24.0 verificada) ---
ARG NODE_VERSION=22.24.0
RUN curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" -o /tmp/node.tar.xz \
 && mkdir -p /usr/local/node \
 && tar -xJf /tmp/node.tar.xz -C /usr/local/node --strip-components=1 \
 && rm -f /tmp/node.tar.xz
ENV PATH="/usr/local/node/bin:${PATH}"

# --- pip: (INSTALL) dentro do venv /opt/venv ---
# paramspider FORA COM JUSTIFICATIVA: pacote inexistente no PyPI (404 verificado
# ao vivo nesta pesquisa); fica registrado aqui para auditoria:
#   /opt/venv/bin/pip install paramspider   # <- 404 no PyPI
# ghauri FORA COM JUSTIFICATIVA: também inexistente no PyPI (404 verificado ao
# vivo no build da imagem; "No matching distribution found for ghauri"):
#   /opt/venv/bin/pip install ghauri        # <- 404 no PyPI
RUN /opt/venv/bin/pip install --no-cache-dir certstream uro arjun shodan censys bbrf dnsgen waymore s3scanner sqlmap mmh3 \
 && rm -rf /root/.cache
# symlinks /usr/local/bin -> venv (caso um exec não herde o PATH do venv)
RUN for b in certstream uro arjun shodan censys bbrf dnsgen waymore s3scanner sqlmap; do \
      [ -f "/opt/venv/bin/$b" ] && ln -sf "/opt/venv/bin/$b" "/usr/local/bin/$b" || true; \
    done

# --- usuário não-root + workspace ---
RUN useradd -u 1000 -m -s /bin/bash hunter \
 && mkdir -p /workspace /home/hunter/.gf \
 && (cp /root/.gf/*.json /home/hunter/.gf/ || true) \
 && chown -R hunter:hunter /workspace /home/hunter

# --- servidor MCP Hunter (TypeScript -> dist/) ---
WORKDIR /opt/hunter
COPY package.json package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build

# --- pos-install: (INSTALL) templates do nuclei, legíveis pelo usuário hunter ---
RUN /usr/local/bin/nuclei -update-templates \
 && mv /root/nuclei-templates /opt/nuclei-templates \
 && ln -s /opt/nuclei-templates /home/hunter/nuclei-templates \
 && chown -h hunter:hunter /home/hunter/nuclei-templates \
 && chown -R hunter:hunter /opt/nuclei-templates /opt/hunter

ENV HUNTER_WORKSPACE=/workspace
RUN chmod -R a+rX /opt/nuclei-templates && (useradd -u 10001 -M -d /home/exec -s /bin/bash exec || true) && mkdir -p /home/exec/.config/nuclei /home/exec/.gf /home/exec/.local && (cp /home/hunter/.gf/*.json /home/exec/.gf/ || true) && chown -R 10001:10001 /home/exec
RUN git clone --depth 1 https://github.com/kingofbugbounty/kingofbugbountytips /opt/nuclei-extra/kingofbounty && cp /opt/nuclei-extra/kingofbounty/*.yaml /opt/nuclei-extra/ 2>/dev/null || true && cp /opt/nuclei-extra/kingofbounty/SSRF /usr/share/wordlists/ssrf-bypass.txt
USER hunter
WORKDIR /opt/hunter
# stdio puro (sem -t: TTY injeta \r e corrompe o JSON-RPC)
CMD ["node", "dist/index.js"]