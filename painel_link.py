#!/usr/bin/env python3
"""
Painel Web Leve com HTTPS Nativo e Verificação Humana Offline — UFOPA / STI / DISTI / CIRD
Integra-se com ~/relatorios_rede/medir_link.sh sem dependências externas.
"""

from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib
import hmac
import html
import json
import os
import random
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
import updater_web

APP_VERSION = "1.0.0"

HOST = "0.0.0.0"
HTTPS_PORT = 8443
HTTP_FALLBACK_PORT = 8080

BASE_DIR = Path.home() / "relatorios_rede"
IMG_DIR = BASE_DIR / "img"
CERT_DIR = BASE_DIR / "certs"
CERT_FILE = CERT_DIR / "fullchain.pem"
KEY_FILE = CERT_DIR / "privkey.pem"
SECRET_FILE = BASE_DIR / ".secret_key"
SCRIPT_PATH = BASE_DIR / "medir_link.sh"
HISTORY_PATH = BASE_DIR / "historico_link.html"

ALLOWED_IMAGES = {
    "ufopa.jpg": "image/jpeg",
    "sti.jpg": "image/jpeg",
    "cird.png": "image/png",
}

SESSION_COOKIE_NAME = "cird_human_session"
SESSION_TTL = 7200      # 2 horas de sessão autenticada
CHALLENGE_TTL = 300     # 5 minutos para resolver cada desafio

RUN_LOCK = threading.Lock()
RUN_STATE = {"running": False, "started_at": 0.0}

AUTH_LOCK = threading.Lock()
USED_CHALLENGES = {}
FAILED_ATTEMPTS = {}


def carregar_ou_gerar_segredo():
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.is_file():
        chave = SECRET_FILE.read_bytes().strip()
        if len(chave) >= 32:
            return chave
    chave = secrets.token_hex(32).encode("ascii")
    SECRET_FILE.write_bytes(chave)
    os.chmod(SECRET_FILE, 0o600)
    return chave


SECRET_KEY = carregar_ou_gerar_segredo()


def gerar_desafio_offline():
    ops = [
        ("+", lambda a, b: a + b),
        ("-", lambda a, b: a - b),
    ]
    op_sym, op_fn = secrets.choice(ops)
    if op_sym == "+":
        a = secrets.randbelow(14) + 2       # 2..15
        b = secrets.randbelow(11) + 1       # 1..11
    else:
        b = secrets.randbelow(9) + 1        # 1..9
        a = b + secrets.randbelow(11) + 2   # resultado positivo >= 2

    resposta = str(op_fn(a, b))
    texto = f"{a} {op_sym} {b} = ?"

    rng = random.SystemRandom()
    linhas_svg = []
    for _ in range(5):
        x1, y1 = rng.randint(0, 175), rng.randint(0, 48)
        x2, y2 = rng.randint(0, 175), rng.randint(0, 48)
        cor = rng.choice(["#94a3b8", "#cbd5e1", "#93c5fd"])
        linhas_svg.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
            f'stroke="{cor}" stroke-width="1.2" opacity="0.65"/>'
        )

    pontos_svg = []
    for _ in range(14):
        cx, cy = rng.randint(4, 171), rng.randint(4, 44)
        pontos_svg.append(
            f'<circle cx="{cx}" cy="{cy}" r="1.2" fill="#64748b" opacity="0.5"/>'
        )

    chars_svg = []
    x_pos = 16
    for ch in texto:
        if ch == " ":
            x_pos += 10
            continue
        y_pos = 31 + rng.randint(-3, 3)
        rot = rng.randint(-8, 8)
        chars_svg.append(
            f'<text x="{x_pos}" y="{y_pos}" transform="rotate({rot} {x_pos} {y_pos})" '
            f'font-family="monospace" font-size="21" font-weight="700" fill="#0f172a">'
            f"{html.escape(ch)}</text>"
        )
        x_pos += 18

    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="175" height="48" viewBox="0 0 175 48" '
        'style="background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;display:block;">'
        + "".join(linhas_svg)
        + "".join(pontos_svg)
        + "".join(chars_svg)
        + "</svg>"
    )

    cid = secrets.token_hex(16)
    exp = int(time.time()) + CHALLENGE_TTL
    payload = f"challenge:{cid}:{exp}:{resposta}"
    sig = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    token = f"{cid}:{exp}:{sig}"
    return {"token": token, "svg": svg}


def validar_desafio_offline(client_ip, token, resposta_usuario, honeypot=""):
    agora = int(time.time())

    with AUTH_LOCK:
        # Limpeza periódica de registros expirados
        expirados = [k for k, v in USED_CHALLENGES.items() if v < agora]
        for k in expirados:
            del USED_CHALLENGES[k]

        historico_ip = [t for t in FAILED_ATTEMPTS.get(client_ip, []) if agora - t < 60]
        if historico_ip:
            FAILED_ATTEMPTS[client_ip] = historico_ip
        elif client_ip in FAILED_ATTEMPTS:
            del FAILED_ATTEMPTS[client_ip]

        if len(historico_ip) >= 10:
            return False, "Muitas tentativas incorretas. Aguarde 1 minuto e tente novamente."

        def registrar_falha():
            FAILED_ATTEMPTS.setdefault(client_ip, []).append(agora)

        if str(honeypot).strip():
            registrar_falha()
            return False, "Falha na validação de segurança."

        try:
            parts = str(token).split(":")
            if len(parts) != 3:
                registrar_falha()
                return False, "Desafio inválido. Atualize e tente novamente."
            cid, exp_str, sig = parts
            exp = int(exp_str)
        except Exception:
            registrar_falha()
            return False, "Desafio inválido. Atualize e tente novamente."

        if exp < agora:
            return False, "O desafio expirou. Um novo código foi gerado."

        if cid in USED_CHALLENGES:
            return False, "Este desafio já foi utilizado. Resolva o novo código."

        resp_limpa = str(resposta_usuario).strip()
        if not resp_limpa:
            return False, "Informe o resultado do cálculo ao lado."

        payload = f"challenge:{cid}:{exp}:{resp_limpa}"
        expected_sig = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(sig, expected_sig):
            registrar_falha()
            return False, "Resposta incorreta. Confira o cálculo e tente novamente."

        USED_CHALLENGES[cid] = exp
        FAILED_ATTEMPTS.pop(client_ip, None)
        return True, ""


def criar_token_sessao():
    exp = int(time.time()) + SESSION_TTL
    nonce = secrets.token_hex(8)
    payload = f"session:{exp}:{nonce}"
    sig = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{exp}.{nonce}.{sig}"


def validar_token_sessao(token):
    try:
        parts = str(token).split(".")
        if len(parts) != 3:
            return False
        exp_str, nonce, sig = parts
        exp = int(exp_str)
        if exp < int(time.time()):
            return False
        payload = f"session:{exp}:{nonce}"
        expected_sig = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected_sig)
    except Exception:
        return False


def obter_ips_locais():
    ips = []
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=2).strip()
        for ip in out.split():
            if ":" not in ip and not ip.startswith("127."):
                ips.append(ip)
    except Exception:
        pass
    return ips or ["127.0.0.1"]


def extrair_ultimo_cartao_html():
    if not HISTORY_PATH.exists():
        return None
    content = HISTORY_PATH.read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r'(<article class="report-card\b.*?</article>)',
        content,
        flags=re.DOTALL,
    )
    return match.group(1) if match else None


def validar_parametros(payload):
    args = ["--sem-instalacao"]

    server_id = str(payload.get("server_id", "")).strip()
    if server_id:
        if not re.fullmatch(r"\d{1,10}", server_id):
            raise ValueError("O ID do servidor Ookla deve conter apenas números.")
        args.extend(["--server", server_id])

    campos_sla = [
        ("min_down", "--min-down", "Download mínimo"),
        ("min_up", "--min-up", "Upload mínimo"),
        ("max_lat", "--max-lat", "Latência máxima"),
        ("max_loss", "--max-loss", "Perda máxima"),
    ]

    for chave, flag, rotulo in campos_sla:
        val_raw = str(payload.get(chave, "")).strip().replace(",", ".")
        if val_raw:
            try:
                val = float(val_raw)
                if val < 0 or val > 1_000_000:
                    raise ValueError()
            except ValueError:
                raise ValueError(f"Valor inválido para {rotulo}.")
            args.extend([flag, f"{val:g}"])

    return args


class HTTPSThreadingServer(ThreadingHTTPServer):
    """Servidor HTTP multithread com TLS nativo e recarga automática de certificado."""

    def __init__(self, server_address, RequestHandlerClass, cert_file, key_file):
        super().__init__(server_address, RequestHandlerClass)
        self.cert_file = Path(cert_file)
        self.key_file = Path(key_file)
        self._cert_mtime = None
        self._ssl_ctx = None
        self._reload_context_if_needed()

    def _build_context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.cert_file), keyfile=str(self.key_file))
        return ctx

    def _reload_context_if_needed(self):
        mtime = (self.cert_file.stat().st_mtime, self.key_file.stat().st_mtime)
        if mtime != self._cert_mtime:
            self._ssl_ctx = self._build_context()
            self._cert_mtime = mtime
            print(f"[{time.strftime('%d/%m/%Y %H:%M:%S')}] Certificado TLS carregado/atualizado.")

    def get_request(self):
        sock, addr = super().get_request()
        try:
            self._reload_context_if_needed()
            ssl_sock = self._ssl_ctx.wrap_socket(sock, server_side=True)
            return ssl_sock, addr
        except Exception:
            sock.close()
            raise


CHALLENGE_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Verificação de Segurança — CIRD / STI / UFOPA</title>
<style>
    :root {
        --bg: #f3f5f8;
        --surface: #ffffff;
        --surface-soft: #f8fafc;
        --border: #e2e8f0;
        --text: #1e293b;
        --text-muted: #64748b;
        --primary: #2563eb;
        --primary-hover: #1d4ed8;
        --deg-bg: #fef2f2;
        --deg-text: #991b1b;
        --deg-border: #fecaca;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        background: var(--bg);
        color: var(--text);
        line-height: 1.5;
        min-height: 100vh;
        padding: 1.25rem 1rem 3rem;
    }
    .container { max-width: 1120px; margin: 0 auto; }

    .inst-header {
        background: #ffffff;
        border: 1px solid var(--border);
        border-radius: 14px;
        padding: 1rem 1.4rem;
        margin-bottom: 1.5rem;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
        display: grid;
        grid-template-columns: 1fr auto 1fr;
        align-items: center;
        gap: 1.25rem;
    }
    .inst-logo-ufopa {
        height: 74px;
        width: auto;
        object-fit: contain;
        justify-self: start;
    }
    .inst-text {
        text-align: center;
        display: flex;
        flex-direction: column;
        gap: 0.12rem;
    }
    .inst-univ { font-size: 1.05rem; font-weight: 700; color: #0f172a; letter-spacing: 0.01em; }
    .inst-sup { font-size: 0.88rem; font-weight: 600; color: #1e293b; }
    .inst-dir { font-size: 0.81rem; font-weight: 500; color: #475569; }
    .inst-coord { font-size: 0.84rem; font-weight: 700; color: #1d4ed8; margin-top: 0.1rem; }
    .inst-logos-right { display: flex; align-items: center; gap: 0.85rem; justify-self: end; }
    .inst-divider { width: 1px; height: 44px; background: var(--border); }
    .inst-logo-sti { height: 46px; width: auto; object-fit: contain; }
    .inst-logo-cird { height: 52px; width: auto; object-fit: contain; }

    .gate-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 16px;
        padding: 2rem 1.75rem;
        max-width: 520px;
        margin: 1rem auto;
        box-shadow: 0 6px 22px rgba(15, 23, 42, 0.05);
    }
    .gate-badge {
        display: inline-flex;
        align-items: center;
        gap: 0.4rem;
        background: #eff6ff;
        color: #1d4ed8;
        border: 1px solid #bfdbfe;
        border-radius: 999px;
        padding: 0.22rem 0.75rem;
        font-size: 0.76rem;
        font-weight: 700;
        margin-bottom: 0.75rem;
    }
    .gate-card h1 {
        font-size: 1.32rem;
        font-weight: 700;
        color: #0f172a;
        margin-bottom: 0.35rem;
    }
    .gate-desc {
        color: var(--text-muted);
        font-size: 0.9rem;
        margin-bottom: 1.35rem;
    }

    .robot-box {
        background: var(--surface-soft);
        border: 1px solid #cbd5e1;
        border-radius: 12px;
        padding: 1rem 1.1rem;
        margin-bottom: 1.1rem;
    }
    .robot-check-row {
        display: flex;
        align-items: center;
        gap: 0.75rem;
        cursor: pointer;
        user-select: none;
        padding-bottom: 0.9rem;
        border-bottom: 1px dashed #cbd5e1;
        margin-bottom: 0.9rem;
    }
    .robot-check-row input[type="checkbox"] {
        width: 22px;
        height: 22px;
        accent-color: var(--primary);
        cursor: pointer;
        flex-shrink: 0;
    }
    .robot-check-label {
        font-size: 0.98rem;
        font-weight: 700;
        color: #0f172a;
    }

    .challenge-row {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.75rem;
    }
    .svg-group {
        display: flex;
        align-items: center;
        gap: 0.45rem;
    }
    .btn-refresh {
        background: var(--surface);
        border: 1px solid var(--border);
        color: var(--text);
        width: 36px;
        height: 36px;
        border-radius: 8px;
        font-size: 1.05rem;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        transition: all 0.15s ease;
    }
    .btn-refresh:hover {
        border-color: var(--primary);
        color: var(--primary);
    }
    .answer-group {
        display: flex;
        flex-direction: column;
        gap: 0.2rem;
        flex: 1;
        min-width: 120px;
    }
    .answer-group label {
        font-size: 0.74rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.03em;
        color: var(--text-muted);
    }
    .answer-group input {
        width: 100%;
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        padding: 0.52rem 0.75rem;
        font-size: 1rem;
        font-weight: 700;
        background: #ffffff;
        color: #0f172a;
    }
    .answer-group input:focus {
        outline: 2px solid rgba(37, 99, 235, 0.25);
        border-color: var(--primary);
    }

    .gate-error {
        display: none;
        background: var(--deg-bg);
        border: 1px solid var(--deg-border);
        color: var(--deg-text);
        border-radius: 9px;
        padding: 0.65rem 0.85rem;
        font-size: 0.85rem;
        font-weight: 600;
        margin-bottom: 1rem;
    }

    .btn-verify {
        width: 100%;
        background: var(--primary);
        color: #ffffff;
        border: none;
        border-radius: 10px;
        padding: 0.82rem 1.2rem;
        font-size: 0.96rem;
        font-weight: 700;
        cursor: pointer;
        box-shadow: 0 6px 16px rgba(37, 99, 235, 0.24);
        transition: background 0.15s ease;
    }
    .btn-verify:hover { background: var(--primary-hover); }
    .btn-verify:disabled { opacity: 0.65; cursor: wait; }

    .gate-foot {
        margin-top: 0.85rem;
        text-align: center;
        font-size: 0.76rem;
        color: var(--text-muted);
    }

    @media (max-width: 840px) {
        .inst-header {
            grid-template-columns: 1fr;
            justify-items: center;
            text-align: center;
            padding: 1rem;
        }
        .inst-logo-ufopa, .inst-logos-right { justify-self: center; }
        .inst-logo-ufopa { height: 64px; }
        .inst-logo-sti { height: 38px; }
        .inst-logo-cird { height: 42px; }
    }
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

    <main class="gate-card">
        <span class="gate-badge">Proteção Local Offline</span>
        <h1>Diagnóstico de Link de Internet</h1>
        <p class="gate-desc">Confirme que você é um operador humano antes de acessar o painel de mensuração.</p>

        <div id="gate-error" class="gate-error"></div>

        <form id="verify-form" onsubmit="enviarVerificacao(event)">
            <input type="hidden" id="challenge-token" value="__CHALLENGE_TOKEN__">
            <input type="text" id="hp-website" name="website" tabindex="-1" autocomplete="off"
                   style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0;">

            <div class="robot-box">
                <label class="robot-check-row" for="chk-humano">
                    <input type="checkbox" id="chk-humano" onchange="aoMarcarHumano()">
                    <span class="robot-check-label">Não sou um robô</span>
                </label>

                <div class="challenge-row">
                    <div class="svg-group">
                        <div id="svg-wrapper">__CHALLENGE_SVG__</div>
                        <button type="button" class="btn-refresh" title="Gerar outro cálculo" onclick="atualizarDesafio()">↻</button>
                    </div>
                    <div class="answer-group">
                        <label for="challenge-answer">Resultado</label>
                        <input type="text" id="challenge-answer" inputmode="numeric" pattern="[0-9]*"
                               placeholder="Digite aqui" autocomplete="off" required>
                    </div>
                </div>
            </div>

            <button type="submit" id="btn-submit" class="btn-verify">Verificar e Acessar Painel</button>
        </form>

        <p class="gate-foot">Validação local sem dependência de internet • Sessão válida por 2 horas</p>
    </main>
</div>

<script>
function aoMarcarHumano() {
    if (document.getElementById("chk-humano").checked) {
        document.getElementById("challenge-answer").focus();
    }
}

function mostrarErroGate(msg) {
    const el = document.getElementById("gate-error");
    el.textContent = msg;
    el.style.display = "block";
}

function limparErroGate() {
    const el = document.getElementById("gate-error");
    el.style.display = "none";
    el.textContent = "";
}

async function atualizarDesafio() {
    try {
        const resp = await fetch("/api/desafio");
        if (!resp.ok) return;
        const data = await resp.json();
        if (data.ok) {
            document.getElementById("challenge-token").value = data.token;
            document.getElementById("svg-wrapper").innerHTML = data.svg;
            const input = document.getElementById("challenge-answer");
            input.value = "";
            input.focus();
        }
    } catch (_) {}
}

async function enviarVerificacao(event) {
    event.preventDefault();
    limparErroGate();

    if (!document.getElementById("chk-humano").checked) {
        mostrarErroGate('Marque a caixa "Não sou um robô" para continuar.');
        return;
    }

    const answer = document.getElementById("challenge-answer").value.trim();
    if (!answer) {
        mostrarErroGate("Informe o resultado do cálculo.");
        document.getElementById("challenge-answer").focus();
        return;
    }

    const btn = document.getElementById("btn-submit");
    btn.disabled = true;
    btn.textContent = "Verificando...";

    try {
        const resp = await fetch("/api/verificar", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                token: document.getElementById("challenge-token").value,
                answer: answer,
                website: document.getElementById("hp-website").value
            })
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
            mostrarErroGate(data.erro || "Falha na verificação.");
            if (data.novo_desafio) {
                document.getElementById("challenge-token").value = data.novo_desafio.token;
                document.getElementById("svg-wrapper").innerHTML = data.novo_desafio.svg;
                document.getElementById("challenge-answer").value = "";
                document.getElementById("challenge-answer").focus();
            }
            btn.disabled = false;
            btn.textContent = "Verificar e Acessar Painel";
            return;
        }
        window.location.reload();
    } catch (_) {
        mostrarErroGate("Erro de comunicação com o servidor local.");
        btn.disabled = false;
        btn.textContent = "Verificar e Acessar Painel";
    }
}
</script>
</body>
</html>
"""


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Diagnóstico de Link — CIRD / STI / UFOPA</title>
<style>
    :root {
        --bg: #f3f5f8;
        --surface: #ffffff;
        --surface-soft: #f8fafc;
        --border: #e2e8f0;
        --text: #1e293b;
        --text-muted: #64748b;
        --primary: #2563eb;
        --primary-hover: #1d4ed8;
        --ok-bg: #ecfdf5;
        --ok-text: #065f46;
        --ok-border: #a7f3d0;
        --deg-bg: #fef2f2;
        --deg-text: #991b1b;
        --deg-border: #fecaca;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        background: var(--bg);
        color: var(--text);
        line-height: 1.5;
        min-height: 100vh;
        padding: 1.25rem 1rem 3rem;
    }
    .container { max-width: 1120px; margin: 0 auto; }

    /* Cabeçalho Institucional Simétrico */
    .inst-header {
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
    }
    .inst-logo-ufopa {
        height: 74px;
        width: auto;
        object-fit: contain;
        justify-self: start;
    }
    .inst-text {
        text-align: center;
        display: flex;
        flex-direction: column;
        gap: 0.12rem;
    }
    .inst-univ { font-size: 1.05rem; font-weight: 700; color: #0f172a; letter-spacing: 0.01em; }
    .inst-sup { font-size: 0.88rem; font-weight: 600; color: #1e293b; }
    .inst-dir { font-size: 0.81rem; font-weight: 500; color: #475569; }
    .inst-coord { font-size: 0.84rem; font-weight: 700; color: #1d4ed8; margin-top: 0.1rem; }
    .inst-logos-right { display: flex; align-items: center; gap: 0.85rem; justify-self: end; }
    .inst-divider { width: 1px; height: 44px; background: var(--border); }
    .inst-logo-sti { height: 46px; width: auto; object-fit: contain; }
    .inst-logo-cird { height: 52px; width: auto; object-fit: contain; }

    /* Barra da Ferramenta */
    .topbar {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.75rem;
        margin-bottom: 1.25rem;
        padding: 0 0.25rem;
    }
    .brand { display: flex; align-items: center; gap: 0.6rem; }
    .brand-dot {
        width: 11px; height: 11px; border-radius: 50%;
        background: #10b981;
        box-shadow: 0 0 0 4px rgba(16, 185, 129, 0.16);
    }
    .brand h1 { font-size: 1.12rem; font-weight: 700; color: #0f172a; }
    .topbar-actions {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.55rem;
    }
    .history-nav, .share-btn {
        display: inline-flex;
        align-items: center;
        gap: 0.4rem;
        background: var(--surface);
        border: 1px solid var(--border);
        color: var(--text);
        text-decoration: none;
        padding: 0.48rem 0.9rem;
        border-radius: 9px;
        font-size: 0.85rem;
        font-weight: 600;
        cursor: pointer;
        font-family: inherit;
        transition: all 0.15s ease;
    }
    .history-nav:hover, .share-btn:hover {
        border-color: var(--primary);
        color: var(--primary);
    }

    /* Modal de Compartilhamento */
    .modal-backdrop {
        display: none;
        position: fixed;
        inset: 0;
        background: rgba(15, 23, 42, 0.52);
        backdrop-filter: blur(2px);
        z-index: 1000;
        align-items: center;
        justify-content: center;
        padding: 1rem;
    }
    .modal-backdrop.open { display: flex; }
    .modal-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 16px;
        max-width: 560px;
        width: 100%;
        padding: 1.4rem 1.5rem;
        box-shadow: 0 20px 40px rgba(15, 23, 42, 0.22);
    }
    .modal-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding-bottom: 0.8rem;
        border-bottom: 1px solid var(--border);
        margin-bottom: 1rem;
    }
    .modal-header h3 { font-size: 1.05rem; font-weight: 700; color: #0f172a; }
    .modal-close {
        background: transparent;
        border: none;
        font-size: 1.35rem;
        line-height: 1;
        color: var(--text-muted);
        cursor: pointer;
        padding: 0.2rem 0.45rem;
        border-radius: 6px;
    }
    .modal-close:hover { background: var(--surface-soft); color: #0f172a; }
    .modal-label {
        display: block;
        font-size: 0.78rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.03em;
        color: var(--text-muted);
        margin-bottom: 0.45rem;
    }
    .ip-pills { display: flex; flex-wrap: wrap; gap: 0.45rem; margin-bottom: 1rem; }
    .ip-pill {
        border: 1px solid var(--border);
        background: var(--surface-soft);
        color: var(--text);
        border-radius: 8px;
        padding: 0.4rem 0.75rem;
        font-size: 0.83rem;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.15s ease;
    }
    .ip-pill:hover { border-color: var(--primary); }
    .ip-pill.active { background: #eff6ff; border-color: var(--primary); color: var(--primary); }
    .share-textarea {
        width: 100%;
        min-height: 185px;
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 0.75rem 0.85rem;
        font-family: inherit;
        font-size: 0.84rem;
        line-height: 1.45;
        color: var(--text);
        background: var(--surface-soft);
        resize: vertical;
        margin-bottom: 1rem;
    }
    .share-textarea:focus { outline: 2px solid rgba(37, 99, 235, 0.25); border-color: var(--primary); }
    .modal-footer { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 0.55rem; }
    .btn-copy-ok { background: #10b981 !important; border-color: #10b981 !important; color: #ffffff !important; }

    /* Cartão Inicial de Disparo */
    .hero-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 16px;
        padding: 2.25rem 1.5rem;
        text-align: center;
        box-shadow: 0 4px 16px rgba(15, 23, 42, 0.04);
        max-width: 640px;
        margin: 1rem auto;
    }
    .hero-card h2 { font-size: 1.45rem; font-weight: 700; color: #0f172a; margin-bottom: 0.45rem; }
    .hero-card p { color: var(--text-muted); font-size: 0.93rem; max-width: 480px; margin: 0 auto 1.6rem; }

    .btn-start {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 0.65rem;
        background: var(--primary);
        color: #fff;
        border: none;
        border-radius: 999px;
        padding: 0.95rem 2.6rem;
        font-size: 1.08rem;
        font-weight: 700;
        letter-spacing: 0.02em;
        cursor: pointer;
        box-shadow: 0 8px 20px rgba(37, 99, 235, 0.28);
        transition: transform 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
    }
    .btn-start:hover {
        background: var(--primary-hover);
        transform: translateY(-1px);
        box-shadow: 0 10px 24px rgba(37, 99, 235, 0.34);
    }
    .btn-start:active { transform: translateY(0); }

    /* Configurações Opcionais Recolhíveis */
    .adv-box {
        margin-top: 1.6rem;
        text-align: left;
        background: var(--surface-soft);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 0.75rem 1rem;
    }
    .adv-box summary {
        cursor: pointer;
        font-size: 0.85rem;
        font-weight: 600;
        color: #334155;
        user-select: none;
        list-style: none;
        display: flex;
        align-items: center;
        justify-content: space-between;
    }
    .adv-box summary::-webkit-details-marker { display: none; }
    .adv-box summary::after { content: "▾"; font-size: 0.95rem; color: var(--text-muted); }
    .adv-box[open] summary::after { content: "▴"; }
    .adv-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
        gap: 0.75rem;
        margin-top: 0.9rem;
        padding-top: 0.85rem;
        border-top: 1px solid var(--border);
    }
    .field { display: flex; flex-direction: column; gap: 0.25rem; }
    .field label { font-size: 0.76rem; font-weight: 600; color: var(--text-muted); }
    .field input {
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 0.45rem 0.65rem;
        font-size: 0.88rem;
        background: var(--surface);
        color: var(--text);
    }
    .field input:focus { outline: 2px solid rgba(37, 99, 235, 0.25); border-color: var(--primary); }

    /* Estado de Carregamento */
    .loading-card {
        display: none;
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 16px;
        padding: 2.5rem 1.5rem;
        text-align: center;
        box-shadow: 0 4px 16px rgba(15, 23, 42, 0.04);
        max-width: 580px;
        margin: 1rem auto;
    }
    .spinner {
        width: 52px; height: 52px;
        border: 4px solid #dbeafe;
        border-top-color: var(--primary);
        border-radius: 50%;
        animation: spin 0.9s linear infinite;
        margin: 0 auto 1.2rem;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .progress-track {
        width: 100%; height: 8px;
        background: #e2e8f0;
        border-radius: 999px;
        overflow: hidden;
        margin: 1.1rem 0 0.75rem;
    }
    .progress-bar {
        height: 100%; width: 12%;
        background: linear-gradient(90deg, #2563eb, #3b82f6);
        border-radius: 999px;
        transition: width 0.6s ease;
    }
    .step-text { font-size: 0.9rem; font-weight: 600; color: #1e293b; }
    .timer-text { font-size: 0.8rem; color: var(--text-muted); margin-top: 0.3rem; }

    /* Erro */
    .error-banner {
        display: none;
        background: var(--deg-bg);
        border: 1px solid var(--deg-border);
        color: var(--deg-text);
        border-radius: 12px;
        padding: 1rem 1.2rem;
        max-width: 640px;
        margin: 1rem auto;
        font-size: 0.9rem;
    }

    /* Área de Resultado Atual */
    #result-section { display: none; }
    .result-actions {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.75rem;
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 0.85rem 1.2rem;
        margin-bottom: 1rem;
    }
    .result-actions span { font-size: 0.88rem; font-weight: 600; color: #0f172a; }
    .btn-group { display: flex; flex-wrap: wrap; gap: 0.5rem; }
    .btn-secondary {
        background: var(--surface-soft);
        border: 1px solid var(--border);
        color: var(--text);
        padding: 0.45rem 0.9rem;
        border-radius: 8px;
        font-size: 0.84rem;
        font-weight: 600;
        cursor: pointer;
        text-decoration: none;
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
    }
    .btn-secondary:hover { background: #e2e8f0; }
    .btn-primary-sm {
        background: var(--primary);
        border: 1px solid var(--primary);
        color: #fff;
        padding: 0.45rem 0.95rem;
        border-radius: 8px;
        font-size: 0.84rem;
        font-weight: 600;
        cursor: pointer;
        text-decoration: none;
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
    }
    .btn-primary-sm:hover { background: var(--primary-hover); }

    /* Estilos compatíveis com o cartão gerado pelo medir_link.sh */
    .report-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-left: 5px solid #10b981;
        border-radius: 12px;
        padding: 1.25rem 1.4rem;
        box-shadow: 0 2px 8px rgba(15, 23, 42, 0.05);
    }
    .report-card.status-degraded { border-left-color: #ef4444; }
    .card-header {
        display: flex; flex-wrap: wrap; justify-content: space-between;
        align-items: center; gap: 0.6rem;
        padding-bottom: 0.85rem; border-bottom: 1px solid var(--border); margin-bottom: 1rem;
    }
    .header-main { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
    .timestamp { font-weight: 700; font-size: 0.98rem; color: #0f172a; margin-right: 0.25rem; }
    .badge {
        display: inline-flex; align-items: center; gap: 0.3rem;
        padding: 0.22rem 0.65rem; border-radius: 999px;
        font-size: 0.76rem; font-weight: 700; letter-spacing: 0.03em;
    }
    .badge-normal { background: var(--ok-bg); color: var(--ok-text); border: 1px solid var(--ok-border); }
    .badge-degraded { background: var(--deg-bg); color: var(--deg-text); border: 1px solid var(--deg-border); }
    .meta-chip {
        background: var(--surface-soft); border: 1px solid var(--border);
        border-radius: 6px; padding: 0.15rem 0.5rem; font-size: 0.78rem; color: var(--text-muted);
    }
    .header-sub { font-size: 0.82rem; color: var(--text-muted); }
    .sla-alert {
        background: var(--deg-bg); border: 1px solid var(--deg-border); color: var(--deg-text);
        border-radius: 8px; padding: 0.7rem 1rem; margin-bottom: 1rem; font-size: 0.84rem;
    }
    .sla-alert ul { margin: 0.3rem 0 0 1.2rem; }
    .kpi-grid {
        display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 0.75rem; margin-bottom: 1rem;
    }
    .kpi-box {
        background: var(--surface-soft); border: 1px solid var(--border);
        border-radius: 10px; padding: 0.75rem 0.9rem; display: flex; flex-direction: column;
    }
    .kpi-label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); font-weight: 600; }
    .kpi-value { font-size: 1.3rem; font-weight: 700; color: #0f172a; margin: 0.15rem 0; }
    .kpi-sla { font-size: 0.75rem; color: var(--text-muted); }
    .details-grid {
        display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
        gap: 0.85rem; margin-bottom: 0.85rem;
    }
    .detail-panel {
        background: var(--surface-soft); border: 1px solid var(--border);
        border-radius: 10px; padding: 0.8rem 0.95rem;
    }
    .detail-panel h3 {
        font-size: 0.82rem; font-weight: 700; color: #334155;
        margin-bottom: 0.55rem; text-transform: uppercase; letter-spacing: 0.03em;
    }
    .kv-list div {
        display: flex; flex-direction: column; padding: 0.28rem 0;
        border-bottom: 1px dashed #e2e8f0; font-size: 0.82rem;
    }
    .kv-list div:last-child { border-bottom: none; }
    .kv-list dt { color: var(--text-muted); font-size: 0.75rem; }
    .kv-list dd { font-weight: 500; color: var(--text); word-break: break-word; }
    .mini-table { width: 100%; border-collapse: collapse; font-size: 0.81rem; }
    .mini-table th, .mini-table td { text-align: left; padding: 0.35rem 0.4rem; border-bottom: 1px solid var(--border); }
    .mini-table th { color: var(--text-muted); font-weight: 600; font-size: 0.75rem; }
    .mini-table tr:last-child td { border-bottom: none; }
    .mtr-details {
        background: #0f172a; color: #e2e8f0; border-radius: 8px;
        padding: 0.55rem 0.85rem; margin-bottom: 0.75rem; font-size: 0.8rem;
    }
    .mtr-details summary { cursor: pointer; font-weight: 600; color: #93c5fd; user-select: none; }
    .mtr-pre {
        margin-top: 0.55rem; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.76rem; line-height: 1.4; overflow-x: auto; white-space: pre;
    }
    .card-footer {
        display: flex; flex-wrap: wrap; justify-content: space-between;
        align-items: center; gap: 0.5rem; font-size: 0.78rem; color: var(--text-muted);
    }
    .ookla-link { color: var(--primary); text-decoration: none; font-weight: 600; }
    .ookla-link:hover { text-decoration: underline; }

    @media (max-width: 840px) {
        .inst-header {
            grid-template-columns: 1fr;
            justify-items: center;
            text-align: center;
            padding: 1rem;
        }
        .inst-logo-ufopa, .inst-logos-right { justify-self: center; }
        .inst-logo-ufopa { height: 64px; }
        .inst-logo-sti { height: 38px; }
        .inst-logo-cird { height: 42px; }
    }

    @media print {
        body {
            background: #ffffff;
            padding: 0;
            -webkit-print-color-adjust: exact;
            print-color-adjust: exact;
        }
        .inst-header {
            display: grid !important;
            grid-template-columns: 1fr auto 1fr !important;
            box-shadow: none;
            border: 1px solid #cbd5e1;
            break-inside: avoid;
        }
        .inst-logo-ufopa { justify-self: start !important; }
        .inst-logos-right { justify-self: end !important; }
        .topbar, .result-actions, .hero-card, .loading-card, .modal-backdrop { display: none !important; }
        .report-card { break-inside: avoid; box-shadow: none; }
    }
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

    <div class="topbar">
        <div class="brand">
            <span class="brand-dot"></span>
            <h1>Diagnóstico de Link de Internet</h1>
        </div>
        <div class="topbar-actions">
            <button type="button" id="btn-share" class="share-btn" onclick="abrirModalCompartilhar()">
                Compartilhar ↗
            </button>
            <a class="history-nav" href="/historico_link.html" target="_blank" rel="noopener">
                Histórico completo ↗
            </a>
        </div>
    </div>

    <div id="error-box" class="error-banner"></div>

    <!-- Tela Inicial -->
    <section id="start-section" class="hero-card">
        <h2>Mensuração Completa da Conexão</h2>
        <p>Avalia interface física/Wi-Fi, ping ICMP, rota MTR, DNS, TTFB HTTPS, IPs públicos e velocidade oficial Ookla.</p>

        <button id="btn-iniciar" class="btn-start" onclick="iniciarTeste()">
            ▶ Iniciar
        </button>

        <details class="adv-box">
            <summary>Opções avançadas (Servidor Ookla e limites de SLA)</summary>
            <div class="adv-grid">
                <div class="field">
                    <label for="server_id">ID Servidor Ookla (-s)</label>
                    <input id="server_id" type="text" inputmode="numeric" placeholder="Automático">
                </div>
                <div class="field">
                    <label for="min_down">Download mín. (Mbps)</label>
                    <input id="min_down" type="number" step="1" min="0" placeholder="100 (padrão)">
                </div>
                <div class="field">
                    <label for="min_up">Upload mín. (Mbps)</label>
                    <input id="min_up" type="number" step="1" min="0" placeholder="50 (padrão)">
                </div>
                <div class="field">
                    <label for="max_lat">Latência máx. (ms)</label>
                    <input id="max_lat" type="number" step="1" min="0" placeholder="40 (padrão)">
                </div>
                <div class="field">
                    <label for="max_loss">Perda máx. (%)</label>
                    <input id="max_loss" type="number" step="0.1" min="0" placeholder="1.0 (padrão)">
                </div>
            </div>
        </details>
    </section>

    <!-- Tela de Carregamento -->
    <section id="loading-section" class="loading-card">
        <div class="spinner"></div>
        <h2>Executando mensuração do link...</h2>
        <div class="progress-track">
            <div id="progress-bar" class="progress-bar"></div>
        </div>
        <div id="step-text" class="step-text">Iniciando diagnóstico de interface e gateway...</div>
        <div id="timer-text" class="timer-text">Tempo decorrido: 0s (duração média: 25 a 35s)</div>
    </section>

    <!-- Resultado Atual -->
    <section id="result-section">
        <div class="result-actions">
            <span>Resultado da medição atual concluída</span>
            <div class="btn-group">
                <button class="btn-primary-sm" onclick="voltarInicio()">
                    ↻ Novo Teste
                </button>
            </div>
        </div>
        <div id="current-result-container"></div>
    </section>
</div>

<!-- Modal de Compartilhamento -->
<div id="share-modal" class="modal-backdrop" onclick="fecharModalSeFundo(event)">
    <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="share-modal-title">
        <div class="modal-header">
            <h3 id="share-modal-title">Compartilhar Acesso ao Diagnóstico de Link</h3>
            <button type="button" class="modal-close" aria-label="Fechar" onclick="fecharModalCompartilhar()">×</button>
        </div>

        <span class="modal-label">Selecione o endereço de rede da máquina:</span>
        <div id="ip-pills" class="ip-pills"></div>

        <label class="modal-label" for="share-preview">Mensagem pronta para WhatsApp, e-mail ou chamado:</label>
        <textarea id="share-preview" class="share-textarea" readonly></textarea>

        <div class="modal-footer">
            <button type="button" id="btn-copy-url" class="btn-secondary" onclick="copiarTextoCompartilhamento('url')">
                Copiar apenas o link
            </button>
            <button type="button" id="btn-copy-msg" class="btn-primary-sm" onclick="copiarTextoCompartilhamento('msg')">
                Copiar mensagem completa
            </button>
        </div>
    </div>
</div>

<script>
const ETAPAS = [
    { sec: 0,  pct: 12, texto: "[1/5] Coletando estado da interface de rede e gateway..." },
    { sec: 3,  pct: 28, texto: "[2/5] Testando latência e perda ICMP (Gateway, 1.1.1.1, 8.8.8.8)..." },
    { sec: 8,  pct: 48, texto: "[3/5] Executando rastreamento de rota (MTR)..." },
    { sec: 14, pct: 65, texto: "[4/5] Medindo resolução DNS e resposta HTTPS (TTFB)..." },
    { sec: 18, pct: 85, texto: "[5/5] Medindo largura de banda oficial (Ookla Speedtest)..." },
    { sec: 32, pct: 95, texto: "Finalizando relatório e salvando histórico..." }
];

let timerInterval = null;
let urlSelecionada = window.location.origin;

function gerarMensagemCompartilhamento(url) {
    let host = url;
    try {
        host = new URL(url).hostname;
    } catch (_) {}

    return [
        "*Diagnóstico de Link de Internet — CIRD / STI / UFOPA*",
        "",
        "Acesse o painel pelo navegador (na rede interna da UFOPA):",
        url,
        "",
        "*Como acessar (1º acesso):*",
        "Como o painel utiliza certificado digital local da rede interna, o navegador exibirá um aviso de segurança na primeira abertura:",
        '• *Firefox:* clique em "Avançado..." → "Aceitar o risco e continuar"',
        `• *Chrome / Edge:* clique em "Avançado" → "Ir para ${host} (não seguro)"`
    ].join("\n");
}

function selecionarUrlCompartilhamento(url) {
    urlSelecionada = url;
    document.querySelectorAll(".ip-pill").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.url === url);
    });
    document.getElementById("share-preview").value = gerarMensagemCompartilhamento(url);
}

async function abrirModalCompartilhar() {
    const modal = document.getElementById("share-modal");
    const pillsContainer = document.getElementById("ip-pills");
    pillsContainer.innerHTML = "<span style='font-size:0.82rem;color:#64748b;'>Carregando endereços locais...</span>";
    modal.classList.add("open");

    const proto = window.location.protocol || "https:";
    const port = window.location.port ? `:${window.location.port}` : "";
    const hostAtual = window.location.hostname;
    const candidatos = [];

    try {
        const resp = await fetch("/api/rede");
        if (resp.status === 401) {
            window.location.reload();
            return;
        }
        if (resp.ok) {
            const info = await resp.json();
            const p = info.protocolo ? `${info.protocolo}:` : proto;
            const pt = info.porta ? `:${info.porta}` : port;
            (info.ips || []).forEach((ip) => {
                const u = `${p}//${ip}${pt}`;
                if (!candidatos.includes(u)) candidatos.push(u);
            });
        }
    } catch (_) {}

    if (hostAtual && hostAtual !== "localhost" && !hostAtual.startsWith("127.")) {
        const atualUrl = `${proto}//${hostAtual}${port}`;
        if (!candidatos.includes(atualUrl)) candidatos.unshift(atualUrl);
    }

    if (candidatos.length === 0) {
        candidatos.push(window.location.origin);
    }

    pillsContainer.innerHTML = "";
    candidatos.forEach((u) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ip-pill";
        btn.dataset.url = u;
        btn.textContent = u;
        btn.onclick = () => selecionarUrlCompartilhamento(u);
        pillsContainer.appendChild(btn);
    });

    const preferida = candidatos.find((u) => u.includes(hostAtual) && hostAtual !== "localhost" && !hostAtual.startsWith("127.")) || candidatos[0];
    selecionarUrlCompartilhamento(preferida);
}

function fecharModalCompartilhar() {
    document.getElementById("share-modal").classList.remove("open");
}

function fecharModalSeFundo(event) {
    if (event.target.id === "share-modal") {
        fecharModalCompartilhar();
    }
}

async function copiarTextoCompartilhamento(modo) {
    const texto = modo === "url"
        ? urlSelecionada
        : document.getElementById("share-preview").value;
    const botao = document.getElementById(modo === "url" ? "btn-copy-url" : "btn-copy-msg");
    const rotuloOriginal = botao.textContent;

    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(texto);
        } else {
            const aux = document.createElement("textarea");
            aux.value = texto;
            aux.style.position = "fixed";
            aux.style.opacity = "0";
            document.body.appendChild(aux);
            aux.select();
            document.execCommand("copy");
            document.body.removeChild(aux);
        }
        botao.textContent = "✓ Copiado!";
        botao.classList.add("btn-copy-ok");
        setTimeout(() => {
            botao.textContent = rotuloOriginal;
            botao.classList.remove("btn-copy-ok");
        }, 2000);
    } catch (_) {
        const preview = document.getElementById("share-preview");
        preview.focus();
        preview.select();
    }
}

document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") fecharModalCompartilhar();
});

function mostrarErro(msg) {
    const box = document.getElementById("error-box");
    box.textContent = msg;
    box.style.display = "block";
}

function limparErro() {
    const box = document.getElementById("error-box");
    box.style.display = "none";
    box.textContent = "";
}

function voltarInicio() {
    limparErro();
    document.getElementById("result-section").style.display = "none";
    document.getElementById("loading-section").style.display = "none";
    document.getElementById("start-section").style.display = "block";
}

async function iniciarTeste() {
    limparErro();

    const payload = {
        server_id: document.getElementById("server_id").value,
        min_down: document.getElementById("min_down").value,
        min_up: document.getElementById("min_up").value,
        max_lat: document.getElementById("max_lat").value,
        max_loss: document.getElementById("max_loss").value
    };

    document.getElementById("start-section").style.display = "none";
    document.getElementById("result-section").style.display = "none";
    document.getElementById("loading-section").style.display = "block";

    const progressBar = document.getElementById("progress-bar");
    const stepText = document.getElementById("step-text");
    const timerText = document.getElementById("timer-text");

    const inicio = Date.now();
    progressBar.style.width = "12%";
    stepText.textContent = ETAPAS[0].texto;
    timerText.textContent = "Tempo decorrido: 0s (duração média: 25 a 35s)";

    clearInterval(timerInterval);
    timerInterval = setInterval(() => {
        const seg = Math.floor((Date.now() - inicio) / 1000);
        timerText.textContent = `Tempo decorrido: ${seg}s (duração média: 25 a 35s)`;
        for (let i = ETAPAS.length - 1; i >= 0; i--) {
            if (seg >= ETAPAS[i].sec) {
                progressBar.style.width = ETAPAS[i].pct + "%";
                stepText.textContent = ETAPAS[i].texto;
                break;
            }
        }
    }, 500);

    const controller = new AbortController();
    const abortId = setTimeout(() => controller.abort(), 180000);

    try {
        const resp = await fetch("/api/medir", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            signal: controller.signal
        });
        clearTimeout(abortId);
        clearInterval(timerInterval);

        if (resp.status === 401) {
            window.location.reload();
            return;
        }

        const data = await resp.json();
        if (!resp.ok || !data.ok) {
            throw new Error(data.erro || "Falha ao executar a mensuração.");
        }

        progressBar.style.width = "100%";
        document.getElementById("current-result-container").innerHTML = data.card_html;
        document.getElementById("loading-section").style.display = "none";
        document.getElementById("result-section").style.display = "block";
    } catch (err) {
        clearTimeout(abortId);
        clearInterval(timerInterval);
        document.getElementById("loading-section").style.display = "none";
        document.getElementById("start-section").style.display = "block";
        mostrarErro(err.name === "AbortError"
            ? "Tempo limite excedido aguardando a conclusão do teste."
            : err.message);
    }
}
</script>
</body>
</html>
"""


def _allow_remote_ideas():
    try:
        cfg = updater_web.upd.load_config()
        val = cfg.get("allow_remote_ideas")
        return True if val is None else bool(val)
    except Exception:
        return True


class PainelHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[{time.strftime('%d/%m/%Y %H:%M:%S')}] {self.address_string()} - {fmt % args}")

    def _sessao_valida(self):
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return False
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return False
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return bool(morsel and validar_token_sessao(morsel.value))

    def _send_bytes(self, status, content_type, data, cache_control="no-store", extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache_control)
        if isinstance(self.server, HTTPSThreadingServer):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status, obj, extra_headers=None):
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            json.dumps(obj, ensure_ascii=False).encode("utf-8"),
            extra_headers=extra_headers,
        )

    def _renderizar_tela_verificacao(self):
        desafio = gerar_desafio_offline()
        pagina = (
            CHALLENGE_HTML_TEMPLATE
            .replace("__CHALLENGE_TOKEN__", html.escape(desafio["token"], quote=True))
            .replace("__CHALLENGE_SVG__", desafio["svg"])
        )
        self._send_bytes(200, "text/html; charset=utf-8", pagina.encode("utf-8"))

    def do_GET(self):
        path = self.path.split("?", 1)[0]

        # Imagens institucionais e geração de novo desafio são públicos
        if path.startswith("/img/"):
            filename = path[len("/img/"):]
            if filename in ALLOWED_IMAGES:
                img_file = IMG_DIR / filename
                if img_file.is_file():
                    self._send_bytes(
                        200,
                        ALLOWED_IMAGES[filename],
                        img_file.read_bytes(),
                        cache_control="public, max-age=86400",
                    )
                    return
            self._send_json(404, {"ok": False, "erro": "Imagem não encontrada."})
            return

        if path == "/api/desafio":
            desafio = gerar_desafio_offline()
            self._send_json(200, {"ok": True, **desafio})
            return

        # Exige verificação humana para todas as páginas e APIs operacionais
        if not self._sessao_valida():
            if path in ("/", "/index.html"):
                self._renderizar_tela_verificacao()
            elif path in ("/historico_link.html", "/historico"):
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
            else:
                self._send_json(401, {"ok": False, "erro": "Verificação humana necessária."})
            return

        if path in ("/", "/index.html"):
            is_local = updater_web.is_localhost_client(self.client_address[0])
            addon = updater_web.render_panel_addon(
                is_localhost=is_local,
                allow_remote_ideas=_allow_remote_ideas(),
            )
            page_html = INDEX_HTML
            if addon:
                if "</body>" in page_html:
                    head, tail = page_html.rsplit("</body>", 1)
                    page_html = f"{head}{addon}\n</body>{tail}"
                else:
                    page_html = page_html + addon
            self._send_bytes(200, "text/html; charset=utf-8", page_html.encode("utf-8"))
            return

        if path in ("/historico_link.html", "/historico"):
            if HISTORY_PATH.exists():
                data = HISTORY_PATH.read_bytes()
                self._send_bytes(200, "text/html; charset=utf-8", data)
            else:
                aviso = (
                    "<!DOCTYPE html><html lang='pt-BR'><meta charset='UTF-8'>"
                    "<body style='font-family:sans-serif;padding:2rem;'>"
                    "<h2>Nenhum histórico encontrado ainda</h2>"
                    "<p>Execute uma primeira medição na página inicial para gerar o arquivo "
                    "<code>historico_link.html</code>.</p>"
                    "<p><a href='/'>← Voltar para o painel</a></p></body></html>"
                )
                self._send_bytes(200, "text/html; charset=utf-8", aviso.encode("utf-8"))
            return

        if path == "/api/rede":
            is_https = isinstance(self.server, HTTPSThreadingServer)
            self._send_json(
                200,
                {
                    "ok": True,
                    "protocolo": "https" if is_https else "http",
                    "porta": HTTPS_PORT if is_https else HTTP_FALLBACK_PORT,
                    "hostname": socket.gethostname(),
                    "ips": obter_ips_locais(),
                },
            )
            return

        if path == "/api/status":
            self._send_json(200, RUN_STATE)
            return

        if path == "/api/updater/status":
            if not updater_web.is_localhost_client(self.client_address[0]):
                self._send_json(403, {"ok": False, "erro": "Acesso restrito ao localhost."})
                return
            self._send_json(200, updater_web.get_status_payload())
            return

        if path == "/api/ideias":
            if not updater_web.is_localhost_client(self.client_address[0]):
                self._send_json(403, {"ok": False, "erro": "Acesso restrito ao localhost."})
                return
            self._send_json(200, {"ok": True, "ideas": updater_web.load_ideas(limit=100)})
            return

        if path == "/api/ideias/download":
            if not updater_web.is_localhost_client(self.client_address[0]):
                self._send_json(403, {"ok": False, "erro": "Acesso restrito ao localhost."})
                return
            self._send_bytes(
                200,
                "text/plain; charset=utf-8",
                updater_web.format_ideas_txt(),
                extra_headers=[
                    ("Content-Disposition", 'attachment; filename="ideias_melhorias.txt"'),
                    ("X-Content-Type-Options", "nosniff"),
                ],
            )
            return

        self._send_json(404, {"ok": False, "erro": "Página não encontrada."})

    def do_POST(self):
        path = self.path.split("?", 1)[0]

        if path == "/api/verificar":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw_body.decode("utf-8"))
                if not isinstance(payload, dict):
                    payload = {}
            except Exception:
                self._send_json(400, {"ok": False, "erro": "Requisição inválida."})
                return

            client_ip = self.client_address[0]
            ok, erro = validar_desafio_offline(
                client_ip,
                payload.get("token", ""),
                payload.get("answer", ""),
                payload.get("website", ""),
            )
            if not ok:
                novo_desafio = gerar_desafio_offline()
                self._send_json(
                    403,
                    {"ok": False, "erro": erro, "novo_desafio": novo_desafio},
                )
                return

            session_token = criar_token_sessao()
            secure_flag = "; Secure" if isinstance(self.server, HTTPSThreadingServer) else ""
            cookie_val = (
                f"{SESSION_COOKIE_NAME}={session_token}; Path=/; "
                f"Max-Age={SESSION_TTL}; HttpOnly; SameSite=Strict{secure_flag}"
            )
            self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie_val)])
            return

        if path in ("/api/updater/check", "/api/updater/apply"):
            if not self._sessao_valida():
                self._send_json(401, {"ok": False, "erro": "Sessão expirada ou não verificada.", "message": "Sessão expirada ou não verificada."})
                return
            if not updater_web.is_localhost_client(self.client_address[0]):
                self._send_json(403, {"ok": False, "erro": "Acesso restrito ao localhost.", "message": "Acesso restrito ao localhost."})
                return
            if not updater_web.is_same_origin(self.headers):
                self._send_json(403, {"ok": False, "erro": "Origem da requisição inválida.", "message": "Origem da requisição inválida."})
                return
            try:
                if path == "/api/updater/check":
                    res = updater_web.start_check_async()
                else:
                    res = updater_web.start_apply_async()
                self._send_json(202 if res.get("ok") else 409, res)
            except Exception as exc:
                self._send_json(500, {"ok": False, "erro": str(exc), "message": f"Erro ao iniciar operação: {exc}"})
            return

        if path == "/api/ideias":
            if not self._sessao_valida():
                self._send_json(401, {"ok": False, "error": "Sessão expirada ou não verificada."})
                return
            if not updater_web.is_same_origin(self.headers):
                self._send_json(403, {"ok": False, "error": "Origem da requisição inválida."})
                return
            client_ip = self.client_address[0]
            if not updater_web.is_localhost_client(client_ip) and not _allow_remote_ideas():
                self._send_json(403, {"ok": False, "error": "Envio remoto de sugestões desativado neste servidor."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Cabeçalho Content-Length inválido."})
                return
            if length <= 0 or length > 16384:
                self._send_json(400 if length <= 0 else 413, {"ok": False, "error": "Tamanho de requisição inválido."})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON inválido.")
            except Exception:
                self._send_json(400, {"ok": False, "error": "Corpo JSON inválido."})
                return
            try:
                entry = updater_web.save_idea(
                    message=payload.get("message", ""),
                    author=payload.get("author", ""),
                    category=payload.get("category", "melhoria"),
                    client_ip=client_ip,
                )
                self._send_json(201, {"ok": True, "idea": entry})
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except RuntimeError as exc:
                self._send_json(507, {"ok": False, "error": str(exc)})
            except Exception:
                self._send_json(500, {"ok": False, "error": "Erro interno ao salvar sugestão."})
            return

        if path != "/api/medir":
            self._send_json(404, {"ok": False, "erro": "Endpoint inválido."})
            return

        if not self._sessao_valida():
            self._send_json(401, {"ok": False, "erro": "Sessão expirada ou não verificada."})
            return

        if not SCRIPT_PATH.is_file():
            self._send_json(
                500,
                {"ok": False, "erro": f"Script não encontrado em {SCRIPT_PATH}."},
            )
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, dict):
                payload = {}
            args = validar_parametros(payload)
        except ValueError as exc:
            self._send_json(400, {"ok": False, "erro": str(exc)})
            return
        except Exception:
            self._send_json(400, {"ok": False, "erro": "Requisição JSON inválida."})
            return

        if not RUN_LOCK.acquire(blocking=False):
            decorrido = int(time.time() - RUN_STATE["started_at"])
            self._send_json(
                409,
                {
                    "ok": False,
                    "erro": f"Já existe uma medição em andamento (iniciada há {decorrido}s). Aguarde a conclusão.",
                },
            )
            return

        try:
            RUN_STATE["running"] = True
            RUN_STATE["started_at"] = time.time()

            proc = subprocess.run(
                ["/bin/bash", str(SCRIPT_PATH), *args],
                cwd=str(BASE_DIR),
                capture_output=True,
                text=True,
                timeout=180,
            )

            card_html = extrair_ultimo_cartao_html()
            if proc.returncode != 0 or not card_html:
                detalhe = (proc.stderr or proc.stdout or "").strip()
                self._send_json(
                    500,
                    {
                        "ok": False,
                        "erro": f"O script encerrou com erro (código {proc.returncode}). {detalhe}",
                    },
                )
                return

            self._send_json(
                200,
                {
                    "ok": True,
                    "card_html": card_html,
                    "resumo": proc.stdout.strip(),
                },
            )
        except subprocess.TimeoutExpired:
            self._send_json(
                504,
                {"ok": False, "erro": "A execução do script excedeu o tempo limite (180s)."},
            )
        except Exception as exc:
            self._send_json(
                500,
                {"ok": False, "erro": f"Erro interno ao executar medição: {html.escape(str(exc))}"},
            )
        finally:
            RUN_STATE["running"] = False
            RUN_LOCK.release()


def main():
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    IMG_DIR.mkdir(parents=True, exist_ok=True)
    CERT_DIR.mkdir(parents=True, exist_ok=True)

    ips = obter_ips_locais()
    if CERT_FILE.is_file() and KEY_FILE.is_file():
        server = HTTPSThreadingServer((HOST, HTTPS_PORT), PainelHandler, CERT_FILE, KEY_FILE)
        proto = "https"
        port = HTTPS_PORT
    else:
        print(f"Aviso: certificados não encontrados em {CERT_DIR}. Iniciando em HTTP na porta {HTTP_FALLBACK_PORT}.")
        server = ThreadingHTTPServer((HOST, HTTP_FALLBACK_PORT), PainelHandler)
        proto = "http"
        port = HTTP_FALLBACK_PORT

    print(f"Painel Web de Monitoramento de Link ({proto.upper()}) ativo!")
    print(f" -> Acesso local : {proto}://localhost:{port}")
    for ip in ips:
        print(f" -> Acesso na LAN: {proto}://{ip}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nEncerrando servidor...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
