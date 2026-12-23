#!/usr/bin/env bash
SCRIPT_VERSION="1.0.0"
if [[ "${1:-}" == "--version" || "${1:-}" == "-V" ]]; then
  echo "medir_link.sh ${SCRIPT_VERSION}"
  exit 0
fi
set -uo pipefail

# ==============================================================================
# Monitor de Qualidade de Link de Internet — Relatório HTML Contínuo
# Compatível com Kubuntu 26.04 LTS e servidores Debian/Ubuntu (execução sem root)
# ==============================================================================

# --- Configurações Padrão de SLA e Destino (podem ser alteradas via parâmetros) ---
SERVER_ID=""                  # Ex: "12345" (vazio = seleção automática pela Ookla)
SLA_MIN_DOWN="100"            # Download mínimo esperado em Mbps
SLA_MIN_UP="50"               # Upload mínimo esperado em Mbps
SLA_MAX_LAT="40"              # Latência máxima aceitável em ms
SLA_MAX_LOSS="1.0"            # Perda de pacotes máxima aceitável em %
SKIP_INSTALL_PROMPT="false"   # true = não pergunta sobre apt (modo cron/systemd)

REPORT_DIR="${HOME}/relatorios_rede"
REPORT_FILE="${REPORT_DIR}/historico_link.html"
LOCK_FILE="/tmp/medir_link_${USER}.lock"
SPEEDTEST_BIN="$(command -v speedtest 2>/dev/null || echo "/usr/local/bin/speedtest")"

# --- Ajuda e Leitura de Argumentos ---
mostrar_ajuda() {
    cat <<EOF
Uso: $(basename "$0") [OPÇÕES]

Executa diagnóstico completo do link de Internet (Ookla Speedtest, ping, mtr,
dig, curl, IPs de saída Speedtest/Web e interface física/Wi-Fi) e atualiza o
relatório HTML contínuo.

Opções:
  -s, --server ID       Fixa o ID do servidor da Ookla (ex: -s 12345)
  --min-down MBPS       SLA: Download mínimo em Mbps (padrão: ${SLA_MIN_DOWN})
  --min-up MBPS         SLA: Upload mínimo em Mbps (padrão: ${SLA_MIN_UP})
  --max-lat MS          SLA: Latência máxima em ms (padrão: ${SLA_MAX_LAT})
  --max-loss PCT        SLA: Perda máxima de pacotes em % (padrão: ${SLA_MAX_LOSS})
  --sem-instalacao      Não pergunta sobre instalação de pacotes ausentes (ideal para cron)
  -h, --help            Exibe esta ajuda

Exemplo:
  $(basename "$0") -s 29112 --min-down 300 --min-up 150 --max-lat 25
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--server)
            SERVER_ID="${2:-}"
            shift 2
            ;;
        --min-down)
            SLA_MIN_DOWN="${2:-$SLA_MIN_DOWN}"
            shift 2
            ;;
        --min-up)
            SLA_MIN_UP="${2:-$SLA_MIN_UP}"
            shift 2
            ;;
        --max-lat)
            SLA_MAX_LAT="${2:-$SLA_MAX_LAT}"
            shift 2
            ;;
        --max-loss)
            SLA_MAX_LOSS="${2:-$SLA_MAX_LOSS}"
            shift 2
            ;;
        --sem-instalacao)
            SKIP_INSTALL_PROMPT="true"
            shift
            ;;
        -h|--help)
            mostrar_ajuda
            exit 0
            ;;
        *)
            echo "Parâmetro desconhecido: $1" >&2
            mostrar_ajuda
            exit 1
            ;;
    esac
done

mkdir -p "${REPORT_DIR}"

# --- 1. Verificação de Ferramentas Auxiliares (com pergunta interativa) ---
verificar_ferramentas() {
    local missing_pkgs=()
    local missing_names=()

    command -v mtr >/dev/null 2>&1      || { missing_pkgs+=("mtr-tiny"); missing_names+=("mtr"); }
    command -v dig >/dev/null 2>&1      || { missing_pkgs+=("dnsutils"); missing_names+=("dig"); }
    command -v ethtool >/dev/null 2>&1  || { missing_pkgs+=("ethtool");  missing_names+=("ethtool"); }
    command -v iw >/dev/null 2>&1       || { missing_pkgs+=("iw");       missing_names+=("iw"); }
    command -v curl >/dev/null 2>&1     || { missing_pkgs+=("curl");     missing_names+=("curl"); }

    if [[ "${#missing_pkgs[@]}" -eq 0 ]]; then
        return 0
    fi

    # Só pergunta se estiver em terminal interativo e não houver flag --sem-instalacao
    if [[ -t 0 ]] && [[ "${SKIP_INSTALL_PROMPT}" == "false" ]]; then
        echo "Ferramentas opcionais de diagnóstico não encontradas: ${missing_names[*]}"
        echo "Pacotes APT correspondentes: ${missing_pkgs[*]}"
        read -r -p "Deseja instalar essas ferramentas agora via apt (solicitará sudo)? [s/N]: " RESP
        if [[ "${RESP}" =~ ^[SsYy]$ ]]; then
            sudo apt-get update -qq && sudo apt-get install -y "${missing_pkgs[@]}"
        else
            echo " -> Prosseguindo sem instalar os pacotes ausentes (módulos usarão alternativas nativas)."
        fi
    fi
}

verificar_ferramentas

# --- 2. Diagnóstico da Interface Física / Wi-Fi e Rede Local ---
echo "[1/5] Coletando estado da interface de rede e gateway..."

DEFAULT_ROUTE="$(ip -4 route show default 2>/dev/null | awk 'NR==1 {print $3 "|" $5}')"
GATEWAY_IP="${DEFAULT_ROUTE%%|*}"
ACTIVE_IFACE="${DEFAULT_ROUTE##*|}"

GATEWAY_IP="${GATEWAY_IP:-N/D}"
ACTIVE_IFACE="${ACTIVE_IFACE:-N/D}"

LOCAL_IP="N/D"
MAC_ADDR="N/D"
IFACE_STATE="N/D"
LINK_TYPE="Desconhecido"
LINK_DETAIL="N/D"

if [[ "${ACTIVE_IFACE}" != "N/D" ]] && [[ -d "/sys/class/net/${ACTIVE_IFACE}" ]]; then
    LOCAL_IP="$(ip -4 -o addr show dev "${ACTIVE_IFACE}" 2>/dev/null | awk '{print $4}' | paste -sd ', ' -)"
    LOCAL_IP="${LOCAL_IP:-N/D}"
    MAC_ADDR="$(cat "/sys/class/net/${ACTIVE_IFACE}/address" 2>/dev/null || echo "N/D")"
    IFACE_STATE="$(cat "/sys/class/net/${ACTIVE_IFACE}/operstate" 2>/dev/null || echo "N/D")"

    if [[ -d "/sys/class/net/${ACTIVE_IFACE}/wireless" ]]; then
        LINK_TYPE="Wi-Fi (Sem fio)"
        if command -v iw >/dev/null 2>&1; then
            IW_OUT="$(iw dev "${ACTIVE_IFACE}" link 2>/dev/null || true)"
            SSID="$(echo "${IW_OUT}" | awk -F'SSID: ' '/SSID:/ {print $2; exit}')"
            FREQ="$(echo "${IW_OUT}" | awk '/freq:/ {print $2 " MHz"; exit}')"
            SIGNAL="$(echo "${IW_OUT}" | awk '/signal:/ {print $2 " " $3; exit}')"
            TX_RATE="$(echo "${IW_OUT}" | awk -F'tx bitrate: ' '/tx bitrate:/ {print $2; exit}')"
            PS_STATE="$(iw dev "${ACTIVE_IFACE}" get power_save 2>/dev/null | awk -F': ' '{print $2}' || echo "N/D")"
            LINK_DETAIL="SSID: ${SSID:-N/D} | Sinal: ${SIGNAL:-N/D} | Freq: ${FREQ:-N/D} | Taxa TX: ${TX_RATE:-N/D} | PowerSave: ${PS_STATE}"
        else
            WIFI_QUAL="$(awk -v iface="${ACTIVE_IFACE}:" '$1==iface {print "Link=" $3 " Sinal=" $4 "dBm"}' /proc/net/wireless 2>/dev/null || true)"
            LINK_DETAIL="${WIFI_QUAL:-Ferramenta iw não instalada}"
        fi
    else
        LINK_TYPE="Ethernet (Cabo)"
        ETH_SPEED="$(cat "/sys/class/net/${ACTIVE_IFACE}/speed" 2>/dev/null || echo "")"
        ETH_DUPLEX="$(cat "/sys/class/net/${ACTIVE_IFACE}/duplex" 2>/dev/null || echo "")"
        if [[ -n "${ETH_SPEED}" ]] && [[ "${ETH_SPEED}" != "-1" ]]; then
            LINK_DETAIL="Velocidade: ${ETH_SPEED} Mb/s | Duplex: ${ETH_DUPLEX:-N/D} | Estado: ${IFACE_STATE}"
        elif command -v ethtool >/dev/null 2>&1; then
            ETH_OUT="$(ethtool "${ACTIVE_IFACE}" 2>/dev/null || true)"
            SP="$(echo "${ETH_OUT}" | awk -F': ' '/Speed:/ {print $2; exit}')"
            DP="$(echo "${ETH_OUT}" | awk -F': ' '/Duplex:/ {print $2; exit}')"
            LD="$(echo "${ETH_OUT}" | awk -F': ' '/Link detected:/ {print $2; exit}')"
            LINK_DETAIL="Velocidade: ${SP:-N/D} | Duplex: ${DP:-N/D} | Link físico: ${LD:-N/D}"
        else
            LINK_DETAIL="Estado físico: ${IFACE_STATE}"
        fi
    fi
fi

# --- 3. Latência e Perda de Pacotes ICMP (ping e mtr) ---
echo "[2/5] Testando latência e perda de pacotes ICMP (Gateway, 1.1.1.1, 8.8.8.8)..."

executar_ping() {
    local alvo="$1"
    local count="$2"
    if [[ -z "${alvo}" ]] || [[ "${alvo}" == "N/D" ]]; then
        echo "N/D|N/D|N/D"
        return
    fi
    local out
    out="$(LC_ALL=C ping -c "${count}" -i 0.2 -W 2 "${alvo}" 2>/dev/null || true)"
    local loss rtt_avg rtt_mdev
    loss="$(echo "${out}" | grep -oE '[0-9.]+% packet loss' | awk '{print $1}' || echo "100%")"
    rtt_avg="$(echo "${out}" | awk -F'/' '/rtt|round-trip/ {print $5 " ms"}')"
    rtt_mdev="$(echo "${out}" | awk -F'/' '/rtt|round-trip/ {gsub(/ ms/,"",$7); print $7 " ms"}')"
    echo "${loss:-100%}|${rtt_avg:-Falha}|${rtt_mdev:-N/D}"
}

PING_GW="$(executar_ping "${GATEWAY_IP}" 5)"
PING_CF="$(executar_ping "1.1.1.1" 10)"
PING_GG="$(executar_ping "8.8.8.8" 10)"

echo "[3/5] Executando rastreamento de rota (mtr)..."
if command -v mtr >/dev/null 2>&1; then
    MTR_OUT="$(LC_ALL=C mtr -r -w -c 8 -n 1.1.1.1 2>/dev/null || echo "Falha ao executar mtr.")"
else
    MTR_OUT="Ferramenta 'mtr' não instalada (execute manualmente com terminal interativo ou instale 'mtr-tiny')."
fi

# --- 4. Resolução DNS e Resposta Web (dig e curl) ---
echo "[4/5] Medindo tempo de resolução DNS (dig) e resposta HTTPS TTFB (curl)..."

ACTIVE_DNS="N/D"
if command -v resolvectl >/dev/null 2>&1; then
    ACTIVE_DNS="$(resolvectl dns 2>/dev/null | awk -F': ' '/: / && $2!="" {print $2}' | paste -sd ', ' -)"
fi
if [[ -z "${ACTIVE_DNS}" ]] || [[ "${ACTIVE_DNS}" == "N/D" ]]; then
    ACTIVE_DNS="$(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null | paste -sd ', ' -)"
fi
ACTIVE_DNS="${ACTIVE_DNS:-N/D}"

if command -v dig >/dev/null 2>&1; then
    DIG_SYS="$(LC_ALL=C dig +stats +time=3 +tries=1 google.com 2>/dev/null | awk '/Query time:/ {print $4 " ms"; exit}')"
    DIG_CF="$(LC_ALL=C dig @1.1.1.1 +stats +time=3 +tries=1 google.com 2>/dev/null | awk '/Query time:/ {print $4 " ms"; exit}')"
    DNS_METRIC="DNS Sistema: ${DIG_SYS:-Falha} | Direto 1.1.1.1: ${DIG_CF:-Falha}"
else
    DNS_METRIC="$(python3 -c '
import socket, time
t0 = time.perf_counter()
try:
    socket.gethostbyname("google.com")
    dt = (time.perf_counter() - t0) * 1000
    print(f"Resolução sistema: {dt:.1f} ms (dig não instalado)")
except Exception:
    print("Falha na resolução DNS (dig não instalado)")
' 2>/dev/null)"
fi

if command -v curl >/dev/null 2>&1; then
    CURL_RAW="$(LC_ALL=C curl -o /dev/null -s -w "%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}|%{time_total}" --max-time 8 "https://www.google.com" 2>/dev/null || echo "000|0|0|0|0|0")"
    WEB_METRIC="$(python3 -c "
parts = '${CURL_RAW}'.split('|')
code = parts[0]
if code == '000':
    print('Falha na conexão HTTPS (sem resposta)')
else:
    dns, tcp, tls, ttfb, tot = [float(x)*1000 for x in parts[1:6]]
    print(f'HTTP {code} | DNS: {dns:.0f}ms | TCP: {tcp:.0f}ms | TLS: {tls:.0f}ms | TTFB: {ttfb:.0f}ms | Total: {tot:.0f}ms')
" 2>/dev/null)"
else
    WEB_METRIC="Ferramenta 'curl' não instalada."
fi

# --- 5. Medição Oficial Ookla Speedtest CLI e IP Público Web ---
echo "[5/5] Executando teste de largura de banda (Ookla Speedtest) e verificando IP Web..."

SPEEDTEST_JSON=""
if [[ -x "${SPEEDTEST_BIN}" ]]; then
    ST_ARGS=(--accept-license --accept-gdpr --format=json)
    if [[ -n "${SERVER_ID}" ]]; then
        ST_ARGS+=(--server-id="${SERVER_ID}")
    fi
    SPEEDTEST_JSON="$("${SPEEDTEST_BIN}" "${ST_ARGS[@]}" 2>/dev/null || true)"
else
    echo "Aviso: binário oficial '${SPEEDTEST_BIN}' não encontrado." >&2
fi

# Consulta independente do IP público IPv4 de saída Web (HTTP/HTTPS)
WEB_PUB_IP="N/D"
if command -v curl >/dev/null 2>&1; then
    WEB_PUB_IP="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null \
        || curl -4 -fsS --max-time 5 https://ifconfig.me/ip 2>/dev/null \
        || echo "N/D")"
fi

# --- 6. Processamento, Avaliação de SLA e Geração do Bloco HTML ---
TIMESTAMP="$(date '+%d/%m/%Y %H:%M:%S')"
HOSTNAME_STR="$(hostname)"
OS_NAME="$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d'"' -f2 || uname -s)"

export TIMESTAMP HOSTNAME_STR OS_NAME
export ACTIVE_IFACE LINK_TYPE LINK_DETAIL LOCAL_IP MAC_ADDR GATEWAY_IP
export PING_GW PING_CF PING_GG MTR_OUT
export ACTIVE_DNS DNS_METRIC WEB_METRIC
export SPEEDTEST_JSON WEB_PUB_IP SERVER_ID
export SLA_MIN_DOWN SLA_MIN_UP SLA_MAX_LAT SLA_MAX_LOSS
export REPORT_FILE

(
    flock -x 200

    python3 - << 'PYEOF'
import os
import json
import html
from pathlib import Path

def esc(val):
    return html.escape(str(val if val is not None else "N/D"))

timestamp = os.environ["TIMESTAMP"]
hostname_str = os.environ["HOSTNAME_STR"]
os_name = os.environ["OS_NAME"]

active_iface = os.environ["ACTIVE_IFACE"]
link_type = os.environ["LINK_TYPE"]
link_detail = os.environ["LINK_DETAIL"]
local_ip = os.environ["LOCAL_IP"]
mac_addr = os.environ["MAC_ADDR"]
gateway_ip = os.environ["GATEWAY_IP"]

ping_gw = os.environ["PING_GW"].split("|")
ping_cf = os.environ["PING_CF"].split("|")
ping_gg = os.environ["PING_GG"].split("|")
mtr_out = os.environ["MTR_OUT"]

active_dns = os.environ["ACTIVE_DNS"]
dns_metric = os.environ["DNS_METRIC"]
web_metric = os.environ["WEB_METRIC"]

st_raw = os.environ["SPEEDTEST_JSON"].strip()
web_pub_ip = os.environ["WEB_PUB_IP"].strip() or "N/D"
fixed_server_id = os.environ["SERVER_ID"]

sla_min_down = float(os.environ["SLA_MIN_DOWN"])
sla_min_up = float(os.environ["SLA_MIN_UP"])
sla_max_lat = float(os.environ["SLA_MAX_LAT"])
sla_max_loss = float(os.environ["SLA_MAX_LOSS"])
report_file = Path(os.environ["REPORT_FILE"])

# Parse Speedtest JSON
down_mbps = None
up_mbps = None
st_lat = None
st_jitter = None
st_loss = None
isp_name = "N/D"
st_pub_ip = "N/D"
server_desc = f"ID Fixo #{fixed_server_id} (falha)" if fixed_server_id else "Automático (falha)"
result_url = ""
st_ok = False

if st_raw:
    for line in st_raw.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                data = json.loads(line)
                if data.get("type") == "result":
                    st_ok = True
                    down_mbps = (data.get("download", {}).get("bandwidth", 0) * 8) / 1_000_000
                    up_mbps = (data.get("upload", {}).get("bandwidth", 0) * 8) / 1_000_000
                    ping_obj = data.get("ping", {})
                    st_lat = ping_obj.get("latency")
                    st_jitter = ping_obj.get("jitter")
                    st_loss = data.get("packetLoss")
                    isp_name = data.get("isp", "N/D")
                    st_pub_ip = data.get("interface", {}).get("externalIp", "N/D")
                    srv = data.get("server", {})
                    server_desc = f"{srv.get('name', 'N/D')} — {srv.get('location', '')} (ID: {srv.get('id', 'N/D')})"
                    result_url = data.get("result", {}).get("url", "")
                    break
            except Exception:
                pass

# Avaliação de SLA (NORMAL vs DEGRADADO)
alertas = []

if not st_ok:
    alertas.append("Falha na execução do Speedtest oficial (sem conectividade ou servidor indisponível)")
else:
    if down_mbps is not None and down_mbps < sla_min_down:
        alertas.append(f"Download abaixo do SLA ({down_mbps:.2f} Mbps < {sla_min_down:.0f} Mbps)")
    if up_mbps is not None and up_mbps < sla_min_up:
        alertas.append(f"Upload abaixo do SLA ({up_mbps:.2f} Mbps < {sla_min_up:.0f} Mbps)")
    if st_lat is not None and st_lat > sla_max_lat:
        alertas.append(f"Latência acima do SLA ({st_lat:.2f} ms > {sla_max_lat:.0f} ms)")
    if st_loss is not None and float(st_loss) > sla_max_loss:
        alertas.append(f"Perda de pacotes Speedtest acima do SLA ({float(st_loss):.2f}% > {sla_max_loss:.1f}%)")

# Verifica também perda ICMP externa (1.1.1.1)
try:
    cf_loss_val = float(ping_cf[0].replace("%", ""))
    if cf_loss_val > sla_max_loss:
        alertas.append(f"Perda ICMP externa (1.1.1.1) elevada ({cf_loss_val:.1f}% > {sla_max_loss:.1f}%)")
except Exception:
    pass

is_degraded = len(alertas) > 0
status_slug = "degraded" if is_degraded else "normal"
status_label = "DEGRADADO" if is_degraded else "NORMAL"
status_icon = "⚠" if is_degraded else "✓"

down_str = f"{down_mbps:.2f} Mbps" if down_mbps is not None else "Falha"
up_str = f"{up_mbps:.2f} Mbps" if up_mbps is not None else "Falha"
lat_str = f"{st_lat:.2f} ms" if st_lat is not None else (ping_cf[1] if len(ping_cf) > 1 else "Falha")
jitter_str = f"{st_jitter:.2f} ms" if st_jitter is not None else "N/D"
loss_str = f"{float(st_loss):.2f}%" if st_loss is not None else (ping_cf[0] if len(ping_cf) > 0 else "N/D")

alert_banner_html = ""
if is_degraded:
    itens_alerta = "".join(f"<li>{esc(a)}</li>" for a in alertas)
    alert_banner_html = f"""
    <div class="sla-alert">
        <strong>Motivos do alerta de SLA:</strong>
        <ul>{itens_alerta}</ul>
    </div>
    """

route_diff_chip = ""
if st_pub_ip != "N/D" and web_pub_ip != "N/D" and st_pub_ip != web_pub_ip:
    route_diff_chip = '<span class="meta-chip" style="background:#fef3c7;color:#92400e;border-color:#fde68a;font-weight:600;">⇄ Rotas distintas (Multi-WAN / Pool NAT)</span>'

result_link_html = ""
if result_url:
    result_link_html = f'<a class="ookla-link" href="{esc(result_url)}" target="_blank" rel="noopener noreferrer">Ver comprovante oficial na Ookla ↗</a>'

mtr_open_attr = " open" if is_degraded else ""

card_html = f"""
<article class="report-card status-{status_slug}" data-status="{status_slug}">
    <div class="card-header">
        <div class="header-main">
            <span class="badge badge-{status_slug}">{status_icon} {status_label}</span>
            <time class="timestamp">{esc(timestamp)}</time>
            <span class="meta-chip">{esc(hostname_str)}</span>
            <span class="meta-chip">ISP: {esc(isp_name)}</span>
            <span class="meta-chip">IP Speedtest: {esc(st_pub_ip)}</span>
            <span class="meta-chip">IP Web: {esc(web_pub_ip)}</span>
            {route_diff_chip}
        </div>
        <div class="header-sub">
            Servidor Ookla: <strong>{esc(server_desc)}</strong>
        </div>
    </div>

    {alert_banner_html}

    <div class="kpi-grid">
        <div class="kpi-box">
            <span class="kpi-label">Download</span>
            <span class="kpi-value">{esc(down_str)}</span>
            <span class="kpi-sla">SLA mín: {sla_min_down:.0f} Mbps</span>
        </div>
        <div class="kpi-box">
            <span class="kpi-label">Upload</span>
            <span class="kpi-value">{esc(up_str)}</span>
            <span class="kpi-sla">SLA mín: {sla_min_up:.0f} Mbps</span>
        </div>
        <div class="kpi-box">
            <span class="kpi-label">Latência / Jitter</span>
            <span class="kpi-value">{esc(lat_str)}</span>
            <span class="kpi-sla">Jitter: {esc(jitter_str)} | SLA máx: {sla_max_lat:.0f} ms</span>
        </div>
        <div class="kpi-box">
            <span class="kpi-label">Perda de Pacotes</span>
            <span class="kpi-value">{esc(loss_str)}</span>
            <span class="kpi-sla">ICMP 1.1.1.1: {esc(ping_cf[0])} | SLA máx: {sla_max_loss:.1f}%</span>
        </div>
    </div>

    <div class="details-grid">
        <section class="detail-panel">
            <h3>Interface Física / Wi-Fi & Rede Local</h3>
            <dl class="kv-list">
                <div><dt>Interface Ativa</dt><dd>{esc(active_iface)} ({esc(link_type)})</dd></div>
                <div><dt>Parâmetros Físicos</dt><dd>{esc(link_detail)}</dd></div>
                <div><dt>IP Local / MAC</dt><dd>{esc(local_ip)} ({esc(mac_addr)})</dd></div>
                <div><dt>Gateway Padrão</dt><dd>{esc(gateway_ip)}</dd></div>
            </dl>
        </section>

        <section class="detail-panel">
            <h3>Latência & Perda ICMP (Ping)</h3>
            <table class="mini-table">
                <thead>
                    <tr><th>Destino</th><th>Perda</th><th>Média</th><th>Jitter</th></tr>
                </thead>
                <tbody>
                    <tr>
                        <td>Gateway ({esc(gateway_ip)})</td>
                        <td>{esc(ping_gw[0])}</td>
                        <td>{esc(ping_gw[1])}</td>
                        <td>{esc(ping_gw[2])}</td>
                    </tr>
                    <tr>
                        <td>Cloudflare (1.1.1.1)</td>
                        <td>{esc(ping_cf[0])}</td>
                        <td>{esc(ping_cf[1])}</td>
                        <td>{esc(ping_cf[2])}</td>
                    </tr>
                    <tr>
                        <td>Google (8.8.8.8)</td>
                        <td>{esc(ping_gg[0])}</td>
                        <td>{esc(ping_gg[1])}</td>
                        <td>{esc(ping_gg[2])}</td>
                    </tr>
                </tbody>
            </table>
        </section>

        <section class="detail-panel">
            <h3>Resolução DNS & Resposta Web (HTTPS)</h3>
            <dl class="kv-list">
                <div><dt>Servidores DNS</dt><dd>{esc(active_dns)}</dd></div>
                <div><dt>Tempo Consulta DNS</dt><dd>{esc(dns_metric)}</dd></div>
                <div><dt>Resposta Web (TTFB)</dt><dd>{esc(web_metric)}</dd></div>
            </dl>
        </section>
    </div>

    <details class="mtr-details"{mtr_open_attr}>
        <summary>Rastreamento de Rota Saltos (MTR → 1.1.1.1)</summary>
        <pre class="mtr-pre">{esc(mtr_out)}</pre>
    </details>

    <div class="card-footer">
        <span>Sistema: {esc(os_name)}</span>
        {result_link_html}
    </div>
</article>
"""

MARKER = "<!-- NOVO_RELATORIO_AQUI -->"

BASE_HTML = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Histórico de Monitoramento de Link — {esc(hostname_str)}</title>
<style>
    :root {{
        --bg: #f3f5f8;
        --surface: #ffffff;
        --surface-soft: #f8fafc;
        --border: #e2e8f0;
        --text: #1e293b;
        --text-muted: #64748b;
        --primary: #2563eb;
        --ok-bg: #ecfdf5;
        --ok-text: #065f46;
        --ok-border: #a7f3d0;
        --deg-bg: #fef2f2;
        --deg-text: #991b1b;
        --deg-border: #fecaca;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        background: var(--bg);
        color: var(--text);
        line-height: 1.5;
        padding: 1.5rem 1rem 3rem;
    }}
    .container {{ max-width: 1140px; margin: 0 auto; }}
    .inst-header {{
        background: #ffffff;
        border: 1px solid var(--border);
        border-radius: 14px;
        padding: 1rem 1.4rem;
        margin-bottom: 1rem;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
        display: grid;
        grid-template-columns: 1fr auto 1fr;
        align-items: center;
        gap: 1.25rem;
    }}
    .inst-logo-ufopa {{
        height: 74px;
        width: auto;
        object-fit: contain;
        justify-self: start;
    }}
    .inst-text {{
        text-align: center;
        display: flex;
        flex-direction: column;
        gap: 0.12rem;
    }}
    .inst-univ {{
        font-size: 1.05rem;
        font-weight: 700;
        color: #0f172a;
        letter-spacing: 0.01em;
    }}
    .inst-sup {{
        font-size: 0.88rem;
        font-weight: 600;
        color: #1e293b;
    }}
    .inst-dir {{
        font-size: 0.81rem;
        font-weight: 500;
        color: #475569;
    }}
    .inst-coord {{
        font-size: 0.84rem;
        font-weight: 700;
        color: #1d4ed8;
        margin-top: 0.1rem;
    }}
    .inst-logos-right {{
        display: flex;
        align-items: center;
        gap: 0.85rem;
        justify-self: end;
    }}
    .inst-divider {{
        width: 1px;
        height: 44px;
        background: var(--border);
    }}
    .inst-logo-sti {{
        height: 46px;
        width: auto;
        object-fit: contain;
    }}
    .inst-logo-cird {{
        height: 52px;
        width: auto;
        object-fit: contain;
    }}
    @media (max-width: 840px) {{
        .inst-header {{
            grid-template-columns: 1fr;
            justify-items: center;
            text-align: center;
            padding: 1rem;
        }}
        .inst-logo-ufopa, .inst-logos-right {{ justify-self: center; }}
        .inst-logo-ufopa {{ height: 64px; }}
        .inst-logo-sti {{ height: 38px; }}
        .inst-logo-cird {{ height: 42px; }}
    }}
    .page-header {{
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 1.25rem 1.5rem;
        margin-bottom: 1.25rem;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 1rem;
    }}
    .page-header h1 {{ font-size: 1.25rem; font-weight: 700; color: #0f172a; }}
    .page-header p {{ font-size: 0.875rem; color: var(--text-muted); margin-top: 0.2rem; }}
    .toolbar {{
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        align-items: center;
    }}
    .filter-btn {{
        border: 1px solid var(--border);
        background: var(--surface-soft);
        color: var(--text);
        padding: 0.4rem 0.8rem;
        border-radius: 8px;
        font-size: 0.82rem;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.15s ease;
    }}
    .filter-btn:hover {{ background: #e2e8f0; }}
    .filter-btn.active {{ background: var(--primary); color: #fff; border-color: var(--primary); }}
    .search-input {{
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 0.4rem 0.75rem;
        font-size: 0.82rem;
        min-width: 210px;
        background: var(--surface);
        color: var(--text);
    }}
    .report-card {{
        background: var(--surface);
        border: 1px solid var(--border);
        border-left: 5px solid #10b981;
        border-radius: 12px;
        padding: 1.25rem 1.4rem;
        margin-bottom: 1.25rem;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
    }}
    .report-card.status-degraded {{ border-left-color: #ef4444; }}
    .card-header {{
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.6rem;
        padding-bottom: 0.85rem;
        border-bottom: 1px solid var(--border);
        margin-bottom: 1rem;
    }}
    .header-main {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }}
    .timestamp {{ font-weight: 700; font-size: 0.98rem; color: #0f172a; margin-right: 0.25rem; }}
    .badge {{
        display: inline-flex;
        align-items: center;
        gap: 0.3rem;
        padding: 0.22rem 0.65rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 700;
        letter-spacing: 0.03em;
    }}
    .badge-normal {{ background: var(--ok-bg); color: var(--ok-text); border: 1px solid var(--ok-border); }}
    .badge-degraded {{ background: var(--deg-bg); color: var(--deg-text); border: 1px solid var(--deg-border); }}
    .meta-chip {{
        background: var(--surface-soft);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 0.15rem 0.5rem;
        font-size: 0.78rem;
        color: var(--text-muted);
    }}
    .header-sub {{ font-size: 0.82rem; color: var(--text-muted); }}
    .sla-alert {{
        background: var(--deg-bg);
        border: 1px solid var(--deg-border);
        color: var(--deg-text);
        border-radius: 8px;
        padding: 0.7rem 1rem;
        margin-bottom: 1rem;
        font-size: 0.84rem;
    }}
    .sla-alert ul {{ margin: 0.3rem 0 0 1.2rem; }}
    .kpi-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
        gap: 0.75rem;
        margin-bottom: 1rem;
    }}
    .kpi-box {{
        background: var(--surface-soft);
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 0.75rem 0.9rem;
        display: flex;
        flex-direction: column;
    }}
    .kpi-label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); font-weight: 600; }}
    .kpi-value {{ font-size: 1.3rem; font-weight: 700; color: #0f172a; margin: 0.15rem 0; }}
    .kpi-sla {{ font-size: 0.75rem; color: var(--text-muted); }}
    .details-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
        gap: 0.85rem;
        margin-bottom: 0.85rem;
    }}
    .detail-panel {{
        background: var(--surface-soft);
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 0.8rem 0.95rem;
    }}
    .detail-panel h3 {{
        font-size: 0.82rem;
        font-weight: 700;
        color: #334155;
        margin-bottom: 0.55rem;
        text-transform: uppercase;
        letter-spacing: 0.03em;
    }}
    .kv-list div {{
        display: flex;
        flex-direction: column;
        padding: 0.28rem 0;
        border-bottom: 1px dashed #e2e8f0;
        font-size: 0.82rem;
    }}
    .kv-list div:last-child {{ border-bottom: none; }}
    .kv-list dt {{ color: var(--text-muted); font-size: 0.75rem; }}
    .kv-list dd {{ font-weight: 500; color: var(--text); word-break: break-word; }}
    .mini-table {{ width: 100%; border-collapse: collapse; font-size: 0.81rem; }}
    .mini-table th, .mini-table td {{
        text-align: left;
        padding: 0.35rem 0.4rem;
        border-bottom: 1px solid var(--border);
    }}
    .mini-table th {{ color: var(--text-muted); font-weight: 600; font-size: 0.75rem; }}
    .mini-table tr:last-child td {{ border-bottom: none; }}
    .mtr-details {{
        background: #0f172a;
        color: #e2e8f0;
        border-radius: 8px;
        padding: 0.55rem 0.85rem;
        margin-bottom: 0.75rem;
        font-size: 0.8rem;
    }}
    .mtr-details summary {{ cursor: pointer; font-weight: 600; color: #93c5fd; user-select: none; }}
    .mtr-pre {{
        margin-top: 0.55rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.76rem;
        line-height: 1.4;
        overflow-x: auto;
        white-space: pre;
    }}
    .card-footer {{
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.5rem;
        font-size: 0.78rem;
        color: var(--text-muted);
    }}
    .ookla-link {{ color: var(--primary); text-decoration: none; font-weight: 600; }}
    .ookla-link:hover {{ text-decoration: underline; }}
    @media print {{
        body {{
            background: #fff;
            padding: 0;
            -webkit-print-color-adjust: exact;
            print-color-adjust: exact;
        }}
        .inst-header {{
            display: grid !important;
            grid-template-columns: 1fr auto 1fr !important;
            box-shadow: none;
            border: 1px solid #cbd5e1;
            break-inside: avoid;
        }}
        .inst-logo-ufopa {{ justify-self: start !important; }}
        .inst-logos-right {{ justify-self: end !important; }}
        .toolbar {{ display: none !important; }}
        .report-card {{ break-inside: avoid; box-shadow: none; }}
    }}
</style>
</head>
<body>
<div class="container">
    <header class="inst-header">
        <img src="img/ufopa.jpg" alt="Brasão da UFOPA" class="inst-logo-ufopa">
        <div class="inst-text">
            <span class="inst-univ">Universidade Federal do Oeste do Pará</span>
            <span class="inst-sup">Superintendência de Tecnologia da Informação</span>
            <span class="inst-dir">Diretoria de Infraestrutura e Serviços de Tecnologia da Informação</span>
            <span class="inst-coord">Coordenação de Infraestrutura de Redes e Dados</span>
        </div>
        <div class="inst-logos-right">
            <img src="img/sti.jpg" alt="Logo STI" class="inst-logo-sti">
            <span class="inst-divider"></span>
            <img src="img/cird.png" alt="Logo CIRD" class="inst-logo-cird">
        </div>
    </header>

    <header class="page-header">
        <div>
            <h1>Histórico de Monitoramento de Link de Internet</h1>
            <p id="stats-summary">Carregando resumo das medições...</p>
        </div>
        <div class="toolbar">
            <button class="filter-btn active" onclick="filtrar('all', this)">Todos</button>
            <button class="filter-btn" onclick="filtrar('normal', this)">Normal</button>
            <button class="filter-btn" onclick="filtrar('degraded', this)">Degradado</button>
            <input class="search-input" type="search" placeholder="Filtrar data, IP, ISP, servidor..." oninput="buscar(this.value)">
        </div>
    </header>

    <main id="reports-list">
        {MARKER}
    </main>
</div>

<script>
let filtroAtual = 'all';
let termoBusca = '';

function atualizarView() {{
    const cards = document.querySelectorAll('.report-card');
    let total = cards.length, normais = 0, degradados = 0;
    cards.forEach(c => {{
        const st = c.dataset.status;
        if (st === 'normal') normais++;
        if (st === 'degraded') degradados++;
        const matchStatus = (filtroAtual === 'all' || st === filtroAtual);
        const matchText = (!termoBusca || c.innerText.toLowerCase().includes(termoBusca));
        c.style.display = (matchStatus && matchText) ? '' : 'none';
    }});
    const el = document.getElementById('stats-summary');
    if (el) {{
        el.textContent = `Total de registros: ${{total}} • Normais: ${{normais}} • Degradados: ${{degradados}}`;
    }}
}}

function filtrar(status, btn) {{
    filtroAtual = status;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    atualizarView();
}}

function buscar(val) {{
    termoBusca = val.trim().toLowerCase();
    atualizarView();
}}

document.addEventListener('DOMContentLoaded', atualizarView);
</script>
</body>
</html>
"""

if report_file.exists():
    content = report_file.read_text(encoding="utf-8")
else:
    content = BASE_HTML

if MARKER in content:
    new_content = content.replace(MARKER, f"{MARKER}\n{card_html}", 1)
else:
    new_content = BASE_HTML.replace(MARKER, f"{MARKER}\n{card_html}", 1)

tmp_file = report_file.with_suffix(".html.tmp")
tmp_file.write_text(new_content, encoding="utf-8")
tmp_file.replace(report_file)

print(f"\n[{timestamp}] Status do Link: {status_label}")
print(f"IP Speedtest: {st_pub_ip} | IP Web: {web_pub_ip}")
print(f"Download: {down_str} | Upload: {up_str} | Latência: {lat_str} | Perda: {loss_str}")
if alertas:
    for a in alertas:
        print(f"  ! {a}")
print(f"Relatório HTML atualizado em: {report_file}")
PYEOF

) 200>"${LOCK_FILE}"
