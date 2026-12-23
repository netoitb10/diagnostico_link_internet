#!/usr/bin/env python3
"""
Atualizador e diagnosticador seguro para medir_link.sh e painel_link.py.
Zero dependencias externas (apenas biblioteca padrao Python 3).

Comandos:
  python3 atualizar_link.py check                  # Verifica versoes, manifesto, APT, Ookla e SO
  python3 atualizar_link.py check --if-due         # Verifica apenas se atingiu o periodo (padrao: 30 dias)
  python3 atualizar_link.py apply                  # Baixa, valida SHA-256/sintaxe, backup, aplica, reinicia e faz rollback se falhar
  python3 atualizar_link.py apply --from-web       # Modo chamado pela interface web
  python3 atualizar_link.py apply --force          # Forca reaplicacao mesmo se versao local >= remota
  python3 atualizar_link.py status                 # Exibe updater_state.json
  python3 atualizar_link.py rollback [backup_dir]  # Restaura manualmente o ultimo backup (ou pasta informada)
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

UPDATER_VERSION = "1.0.0"

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "updater_config.json"
TOKEN_FILE = BASE_DIR / ".updater_token"
STATE_FILE = BASE_DIR / "updater_state.json"
LOCK_FILE = BASE_DIR / ".updater.lock"
LOG_FILE = BASE_DIR / "updater.log"
BACKUPS_DIR = BASE_DIR / "backups"
MAX_BACKUPS = 5
MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024  # 5 MB por arquivo

ALLOWED_FILES = {
    "medir_link.sh": 0o755,
    "painel_link.py": 0o755,
    "atualizar_link.py": 0o755,
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "github_owner": "SEU_USUARIO_GITHUB",
    "github_repo": "diagnostico_link_internet",
    "github_branch": "main",
    "manifest_path": "manifest.json",
    "check_interval_days": 30,
    "service_name": "painel-link.service",
    "apt_packages": ["mtr-tiny", "dnsutils", "ethtool", "iw", "curl"],
    "https_port": 8443,
    "http_port": 8080,
    "healthcheck_timeout_sec": 25,
    "max_backups": MAX_BACKUPS,
}

MEDIR_PRESERVE_VARS = [
    "SERVER_ID",
    "OOKLA_SERVER_ID",
    "SLA_MIN_DOWN",
    "SLA_MIN_UP",
    "SLA_MAX_LAT",
    "SLA_DOWN_MIN",
    "SLA_UP_MIN",
    "SLA_LAT_MAX",
    "MIN_DOWN",
    "MIN_UP",
    "MAX_LAT",
    "DOWNLOAD_MIN",
    "UPLOAD_MIN",
    "LATENCIA_MAX",
]

PAINEL_PRESERVE_VARS = [
    "HTTPS_PORT",
    "HTTP_PORT",
    "PORT",
    "TLS_PORT",
    "SERVER_PORT",
    "BIND_HOST",
]

VERSION_RE_PY = re.compile(
    r'^\s*(?:APP_VERSION|SCRIPT_VERSION|VERSAO)\s*=\s*["\']([0-9]+(?:\.[0-9]+){1,3})["\']',
    re.MULTILINE,
)
VERSION_RE_SH = re.compile(
    r'^\s*(?:readonly\s+)?(?:APP_VERSION|SCRIPT_VERSION|VERSAO)\s*=\s*["\']?([0-9]+(?:\.[0-9]+){1,3})["\']?',
    re.MULTILINE,
)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAFE_NUMERIC_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
SAFE_BIND_RE = re.compile(r"^[0-9a-fA-F.:]+$")


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def log_msg(msg: str) -> None:
    line = f"[{now_iso()}] {msg}\n"
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass
    if sys.stdout.isatty() or os.environ.get("UPDATER_VERBOSE") == "1":
        sys.stdout.write(line)
        sys.stdout.flush()


def ensure_user_systemd_env() -> Dict[str, str]:
    env = os.environ.copy()
    uid = os.getuid()
    runtime_dir = env.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"
    if Path(runtime_dir).is_dir():
        env["XDG_RUNTIME_DIR"] = runtime_dir
        bus_path = Path(runtime_dir) / "bus"
        if bus_path.exists() and not env.get("DBUS_SESSION_BUS_ADDRESS"):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_path}"
    return env


def atomic_write_bytes(path: Path, data: bytes, mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj: Dict[str, Any], mode: Optional[int] = 0o600) -> None:
    payload = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload, mode=mode)


def load_config() -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg.update(loaded)
        except Exception as exc:
            log_msg(f"AVISO: falha ao ler {CONFIG_FILE.name}: {exc}")
    else:
        atomic_write_json(CONFIG_FILE, cfg, mode=0o600)
    try:
        cfg["check_interval_days"] = max(1, int(cfg.get("check_interval_days", 30)))
    except (TypeError, ValueError):
        cfg["check_interval_days"] = 30
    return cfg


def load_state() -> Dict[str, Any]:
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {
        "updater_version": UPDATER_VERSION,
        "last_check": None,
        "next_check_due": None,
        "job_status": "idle",
        "last_update": None,
        "last_error": None,
        "updates_available": False,
        "files": {},
        "changelog": [],
        "system_alerts": {},
        "applied_manifest_hashes": {},
    }


def save_state(state: Dict[str, Any]) -> None:
    state["updater_version"] = UPDATER_VERSION
    atomic_write_json(STATE_FILE, state, mode=0o644)


def load_github_token() -> Optional[str]:
    env_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if TOKEN_FILE.exists():
        try:
            st = TOKEN_FILE.stat()
            if st.st_mode & 0o077:
                log_msg(
                    f"AVISO DE SEGURANCA: {TOKEN_FILE.name} possui permissoes abertas "
                    f"({oct(st.st_mode & 0o777)}). Execute: chmod 600 {TOKEN_FILE}"
                )
            tok = TOKEN_FILE.read_text(encoding="utf-8").strip()
            return tok or None
        except OSError as exc:
            log_msg(f"AVISO: nao foi possivel ler {TOKEN_FILE.name}: {exc}")
    return None


def parse_version(ver: Optional[str]) -> Tuple[int, ...]:
    if not ver:
        return (0, 0, 0)
    parts = [int(p) for p in re.findall(r"\d+", str(ver))[:4]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def get_local_version(filename: str) -> str:
    if filename == "atualizar_link.py":
        return UPDATER_VERSION
    path = BASE_DIR / filename
    if not path.exists():
        return "0.0.0"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "0.0.0"
    pattern = VERSION_RE_SH if filename.endswith(".sh") else VERSION_RE_PY
    m = pattern.search(text)
    return m.group(1) if m else "0.0.0"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_repo_configured(cfg: Dict[str, Any]) -> bool:
    owner = str(cfg.get("github_owner", "")).strip()
    repo = str(cfg.get("github_repo", "")).strip()
    return bool(owner and repo and "SEU_USUARIO" not in owner.upper())


def fetch_github_file(cfg: Dict[str, Any], remote_path: str, token: Optional[str]) -> bytes:
    owner = str(cfg["github_owner"]).strip()
    repo = str(cfg["github_repo"]).strip()
    branch = str(cfg.get("github_branch", "main")).strip()
    clean_path = remote_path.lstrip("/")
    if ".." in Path(clean_path).parts:
        raise ValueError(f"Caminho remoto invalido: {remote_path}")

    url = (
        f"https://api.github.com/repos/{owner}/{repo}/contents/{clean_path}"
        f"?ref={branch}"
    )
    headers = {
        "Accept": "application/vnd.github.raw+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"diagnostico-link-updater/{UPDATER_VERSION}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
            data = resp.read(MAX_DOWNLOAD_BYTES + 1)
            if len(data) > MAX_DOWNLOAD_BYTES:
                raise ValueError(f"Arquivo remoto excede o limite de {MAX_DOWNLOAD_BYTES} bytes.")
            return data
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise RuntimeError(
                "GitHub retornou HTTP 401 (token invalido ou expirado em .updater_token)."
            ) from exc
        if exc.code == 403:
            raise RuntimeError(
                "GitHub retornou HTTP 403 (limite de requisicoes ou token sem permissao Contents: Read)."
            ) from exc
        if exc.code == 404:
            raise RuntimeError(
                f"Arquivo '{clean_path}' nao encontrado em {owner}/{repo}@{branch} "
                "(verifique se o repositorio e privado e exige token)."
            ) from exc
        raise RuntimeError(f"Falha HTTP {exc.code} ao baixar '{clean_path}' do GitHub.") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Sem conexao HTTPS com GitHub: {exc.reason}") from exc


def fetch_manifest(cfg: Dict[str, Any], token: Optional[str]) -> Dict[str, Any]:
    raw = fetch_github_file(cfg, cfg.get("manifest_path", "manifest.json"), token)
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"manifest.json invalido: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise RuntimeError("manifest.json sem estrutura valida ('files').")
    return manifest


def _unquote_bash_value(rhs: str) -> str:
    rhs = rhs.strip()
    if "#" in rhs:
        if rhs.startswith('"') and rhs.count('"') >= 2:
            end = rhs.find('"', 1)
            rhs = rhs[: end + 1]
        elif rhs.startswith("'") and rhs.count("'") >= 2:
            end = rhs.find("'", 1)
            rhs = rhs[: end + 1]
        else:
            rhs = rhs.split("#", 1)[0].strip()
    if len(rhs) >= 2 and rhs[0] == rhs[-1] and rhs[0] in ("'", '"'):
        rhs = rhs[1:-1]
    m = re.match(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}$", rhs)
    if m:
        return m.group(1)
    return rhs


def extract_bash_params(text: str) -> Dict[str, str]:
    found: Dict[str, str] = {}
    for var in MEDIR_PRESERVE_VARS:
        m = re.search(rf"^(?:readonly\s+)?{re.escape(var)}=([^\n]+)", text, re.MULTILINE)
        if not m:
            continue
        val = _unquote_bash_value(m.group(1))
        if val == "" or SAFE_NUMERIC_RE.match(val):
            found[var] = val
    return found


def inject_bash_params(new_text: str, saved: Dict[str, str]) -> Tuple[str, List[str]]:
    applied: List[str] = []
    updated = new_text
    for var, val in saved.items():
        def _repl(match: re.Match[str]) -> str:
            prefix = match.group(1) or ""
            rhs = match.group(2)
            comment = ""
            if " #" in rhs and not rhs.lstrip().startswith("#"):
                idx = rhs.find(" #")
                comment = rhs[idx:]
                rhs_clean = rhs[:idx].strip()
            else:
                rhs_clean = rhs.strip()
            if re.match(r'^"?\$\{' + re.escape(var) + r':-[^}]*\}"?$', rhs_clean):
                if rhs_clean.startswith('"'):
                    new_rhs = f'"${{{var}:-{val}}}"'
                else:
                    new_rhs = f"${{{var}:-{val}}}"
            else:
                new_rhs = f'"{val}"'
            applied.append(f"{var}={val}")
            return f"{prefix}{var}={new_rhs}{comment}"

        updated, _ = re.subn(
            rf"^(readonly\s+)?{re.escape(var)}=([^\n]+)",
            _repl,
            updated,
            count=1,
            flags=re.MULTILINE,
        )
    return updated, applied


def extract_python_params(text: str) -> Dict[str, str]:
    found: Dict[str, str] = {}
    for var in PAINEL_PRESERVE_VARS:
        m = re.search(
            rf"^{re.escape(var)}\s*=\s*(?:int\(os\.environ\.get\([^,]+,\s*['\"]?([0-9]+)['\"]?\)\)|['\"]?([0-9a-fA-F.:]+)['\"]?)",
            text,
            re.MULTILINE,
        )
        if not m:
            continue
        val = (m.group(1) or m.group(2) or "").strip()
        if var == "BIND_HOST":
            if SAFE_BIND_RE.match(val):
                found[var] = val
        elif val.isdigit() and 1 <= int(val) <= 65535:
            found[var] = val
    return found


def inject_python_params(new_text: str, saved: Dict[str, str]) -> Tuple[str, List[str]]:
    applied: List[str] = []
    updated = new_text
    for var, val in saved.items():
        if var == "BIND_HOST":
            new_line = f'{var} = "{val}"'
            updated, count = re.subn(
                rf'^{re.escape(var)}\s*=\s*["\'][^"\']+["\']',
                new_line,
                updated,
                count=1,
                flags=re.MULTILINE,
            )
        else:
            def _repl_py(match: re.Match[str]) -> str:
                if "os.environ.get" in match.group(0):
                    return re.sub(
                        r'(os\.environ\.get\([^,]+,\s*["\']?)[0-9]+(["\']?\))',
                        rf"\g<1>{val}\g<2>",
                        match.group(0),
                        count=1,
                    )
                return f"{var} = {val}"

            updated, count = re.subn(
                rf"^{re.escape(var)}\s*=\s*(?:int\(os\.environ\.get\([^)]+\)\)|[0-9]+)",
                _repl_py,
                updated,
                count=1,
                flags=re.MULTILINE,
            )
        if count:
            applied.append(f"{var}={val}")
    return updated, applied


def validate_syntax(filename: str, content: bytes) -> None:
    if len(content.strip()) < 20:
        raise RuntimeError(f"Arquivo baixado '{filename}' esta vazio ou muito curto.")
    with tempfile.NamedTemporaryFile(
        prefix=f"check_{filename}_", suffix=Path(filename).suffix, delete=False
    ) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)
    try:
        if filename.endswith(".sh"):
            if b"<!doctype html" in content[:300].lower() or b"<html" in content[:300].lower():
                raise RuntimeError(f"'{filename}' parece ser HTML, nao script Shell.")
            res = subprocess.run(["bash", "-n", str(tmp_path)], capture_output=True, text=True, timeout=10)
            if res.returncode != 0:
                raise RuntimeError(f"Erro de sintaxe Bash em '{filename}': {res.stderr.strip()}")
        elif filename.endswith(".py"):
            res = subprocess.run(
                [sys.executable, "-m", "py_compile", str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode != 0:
                raise RuntimeError(f"Erro de sintaxe Python em '{filename}': {res.stderr.strip()}")
    finally:
        tmp_path.unlink(missing_ok=True)
        tmp_path.with_suffix(".pyc").unlink(missing_ok=True)


def _run_cmd(
    cmd: List[str],
    timeout: int = 15,
    env: Optional[Dict[str, str]] = None,
    force_c_locale: bool = False,
) -> Tuple[int, str, str]:
    run_env = env.copy() if env is not None else os.environ.copy()
    if force_c_locale:
        run_env["LC_ALL"] = "C"
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=run_env)
        return res.returncode, res.stdout, res.stderr
    except FileNotFoundError:
        return 127, "", f"Comando nao encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Timeout ({timeout}s)"


def check_system_updates(cfg: Dict[str, Any], manifest: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    monitored = [str(p).strip() for p in cfg.get("apt_packages", DEFAULT_CONFIG["apt_packages"]) if str(p).strip()]
    monitored_set = set(monitored)

    cache_age_days: Optional[float] = None
    for candidate in (Path("/var/cache/apt/pkgcache.bin"), Path("/var/lib/apt/lists")):
        if candidate.exists():
            age_sec = max(0.0, time.time() - candidate.stat().st_mtime)
            cache_age_days = round(age_sec / 86400.0, 1)
            break

    installed_pkgs: Dict[str, str] = {}
    for pkg in monitored:
        rc, out, _ = _run_cmd(["dpkg-query", "-W", "-f=${Status}|${Version}", pkg], timeout=5, force_c_locale=True)
        if rc == 0 and "install ok installed" in out:
            installed_pkgs[pkg] = out.split("|", 1)[1].strip()
        else:
            installed_pkgs[pkg] = "nao instalado"

    apt_monitored_updates: List[Dict[str, str]] = []
    apt_other_updates: List[str] = []
    apt_security_count = 0
    apt_error: Optional[str] = None

    if shutil.which("apt-get"):
        rc, out, err = _run_cmd(
            ["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"],
            timeout=30,
            force_c_locale=True,
        )
        if rc == 0:
            inst_re = re.compile(r"^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\((\S+)\s+([^)]*)\)")
            for line in out.splitlines():
                m = inst_re.match(line.strip())
                if not m:
                    continue
                pkg, cur_ver, new_ver, meta = m.groups()
                is_sec = "security" in meta.lower()
                if is_sec:
                    apt_security_count += 1
                if pkg in monitored_set:
                    apt_monitored_updates.append({
                        "package": pkg,
                        "current": cur_ver or "novo",
                        "candidate": new_ver,
                        "security": "sim" if is_sec else "nao",
                    })
                else:
                    apt_other_updates.append(pkg)
        else:
            apt_error = err.strip() or f"apt-get -s retornou codigo {rc}"
    else:
        apt_error = "apt-get nao disponivel neste sistema."

    ookla_path = shutil.which("speedtest")
    ookla_installed_ver: Optional[str] = None
    ookla_is_official = False
    ookla_via_apt = False
    if ookla_path:
        rc, out, err = _run_cmd([ookla_path, "--version"], timeout=5, force_c_locale=True)
        combined = f"{out}\n{err}".strip()
        if "ookla" in combined.lower():
            ookla_is_official = True
            vm = re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+){1,2})", combined)
            if vm:
                ookla_installed_ver = vm.group(1)
        rc_dpkg, out_dpkg, _ = _run_cmd(["dpkg-query", "-W", "-f=${Status}", "speedtest"], timeout=5, force_c_locale=True)
        if rc_dpkg == 0 and "install ok installed" in out_dpkg:
            ookla_via_apt = True

    ookla_manifest = (manifest or {}).get("ookla_speedtest") or {}
    ookla_rec_ver = str(ookla_manifest.get("recommended_version", "")).strip() or None
    ookla_update_available = False
    if ookla_rec_ver and ookla_installed_ver and ookla_is_official:
        ookla_update_available = parse_version(ookla_rec_ver) > parse_version(ookla_installed_ver)

    commands: List[Dict[str, str]] = []
    if cache_age_days is not None and cache_age_days > 7:
        commands.append({
            "label": f"Atualizar indice APT (cache com {cache_age_days} dias)",
            "command": "sudo apt update",
        })
    if apt_monitored_updates:
        pkgs_str = " ".join(sorted(item["package"] for item in apt_monitored_updates))
        commands.append({
            "label": "Atualizar pacotes de diagnostico monitorados",
            "command": f"sudo apt update && sudo apt install --only-upgrade -y {pkgs_str}",
        })
    if apt_other_updates:
        commands.append({
            "label": f"Atualizar demais pacotes do SO ({len(apt_other_updates)} pendente(s), {apt_security_count} de seguranca)",
            "command": "sudo apt update && sudo apt upgrade",
        })
    if not ookla_path or not ookla_is_official:
        commands.append({
            "label": "Instalar binario oficial Ookla Speedtest",
            "command": "Baixar o pacote Linux em https://www.speedtest.net/apps/cli e extrair para /usr/local/bin/speedtest",
        })
    elif ookla_update_available:
        if ookla_via_apt:
            commands.append({
                "label": f"Atualizar Ookla Speedtest ({ookla_installed_ver} -> {ookla_rec_ver})",
                "command": "sudo apt update && sudo apt install --only-upgrade -y speedtest",
            })
        else:
            commands.append({
                "label": f"Atualizar binario manual Ookla Speedtest ({ookla_installed_ver} -> {ookla_rec_ver})",
                "command": "Baixar nova versao em https://www.speedtest.net/apps/cli e substituir /usr/local/bin/speedtest",
            })

    return {
        "apt_cache_age_days": cache_age_days,
        "apt_error": apt_error,
        "monitored_installed": installed_pkgs,
        "monitored_updates": apt_monitored_updates,
        "os_other_updates_count": len(apt_other_updates),
        "os_security_updates_count": apt_security_count,
        "ookla": {
            "path": ookla_path,
            "is_official": ookla_is_official,
            "via_apt": ookla_via_apt,
            "installed_version": ookla_installed_ver,
            "recommended_version": ookla_rec_ver,
            "update_available": ookla_update_available,
            "notes": str(ookla_manifest.get("notes", "")).strip(),
        },
        "recommended_commands": commands,
    }


def detect_service_mode(service_name: str) -> str:
    env = ensure_user_systemd_env()
    if shutil.which("systemctl"):
        rc, out, _ = _run_cmd(
            ["systemctl", "--user", "show", "-p", "LoadState", "--value", service_name],
            timeout=5,
            env=env,
        )
        if rc == 0 and out.strip() == "loaded":
            return "systemd-user"
        rc2, out2, _ = _run_cmd(
            ["systemctl", "show", "-p", "LoadState", "--value", service_name],
            timeout=5,
        )
        if rc2 == 0 and out2.strip() == "loaded":
            return "systemd-system"
    return "manual"


def restart_service(service_name: str, mode: str) -> Tuple[bool, str]:
    env = ensure_user_systemd_env()
    if mode == "systemd-user":
        rc, _, err = _run_cmd(["systemctl", "--user", "restart", service_name], timeout=20, env=env)
        if rc == 0:
            return True, f"Servico de usuario '{service_name}' reiniciado."
        return False, f"Falha ao reiniciar servico de usuario: {err.strip()}"

    if mode == "systemd-system":
        if os.geteuid() == 0:
            rc, _, err = _run_cmd(["systemctl", "restart", service_name], timeout=20)
            if rc == 0:
                return True, f"Servico de sistema '{service_name}' reiniciado como root."
            return False, f"Falha ao reiniciar servico de sistema: {err.strip()}"
        rc, _, err = _run_cmd(["sudo", "-n", "systemctl", "restart", service_name], timeout=20)
        if rc == 0:
            return True, f"Servico de sistema '{service_name}' reiniciado via sudo."
        return False, (
            f"Sem permissao sudo sem senha para reiniciar '{service_name}'. "
            f"Execute: sudo systemctl restart {service_name} ({err.strip()})"
        )

    return False, "Servico systemd nao detectado. Reinicie manualmente o painel_link.py."


def get_effective_ports(cfg: Dict[str, Any]) -> Tuple[int, int]:
    https_port = int(cfg.get("https_port", 8443))
    http_port = int(cfg.get("http_port", 8080))
    painel = BASE_DIR / "painel_link.py"
    if painel.exists():
        params = extract_python_params(painel.read_text(encoding="utf-8", errors="replace"))
        if "HTTPS_PORT" in params:
            https_port = int(params["HTTPS_PORT"])
        elif "TLS_PORT" in params:
            https_port = int(params["TLS_PORT"])
        if "HTTP_PORT" in params:
            http_port = int(params["HTTP_PORT"])
        elif "PORT" in params and https_port == int(cfg.get("https_port", 8443)):
            p = int(params["PORT"])
            if p != http_port:
                https_port = p
    return https_port, http_port


def healthcheck_panel(cfg: Dict[str, Any]) -> Tuple[bool, str]:
    timeout_total = max(8, int(cfg.get("healthcheck_timeout_sec", 25)))
    https_port, http_port = get_effective_ports(cfg)
    certs_ok = (BASE_DIR / "certs" / "fullchain.pem").exists() and (
        BASE_DIR / "certs" / "privkey.pem"
    ).exists()

    targets: List[Tuple[str, bool]] = []
    if certs_ok:
        targets.append((f"https://127.0.0.1:{https_port}/", True))
    targets.append((f"http://127.0.0.1:{http_port}/", False))
    if not certs_ok:
        targets.append((f"https://127.0.0.1:{https_port}/", True))

    ctx_local = ssl.create_default_context()
    ctx_local.check_hostname = False
    ctx_local.verify_mode = ssl.CERT_NONE

    deadline = time.monotonic() + timeout_total
    consecutive_ok = 0
    last_err = "sem resposta"

    while time.monotonic() < deadline:
        hit = False
        for url, is_tls in targets:
            try:
                req = urllib.request.Request(url, method="GET")
                with urllib.request.urlopen(
                    req, timeout=3, context=(ctx_local if is_tls else None)
                ) as resp:
                    if resp.status in (200, 301, 302, 401, 403):
                        hit = True
                        break
            except urllib.error.HTTPError as exc:
                if exc.code in (200, 301, 302, 401, 403):
                    hit = True
                    break
                last_err = f"{url} -> HTTP {exc.code}"
            except Exception as exc:
                last_err = f"{url} -> {exc}"
        if hit:
            consecutive_ok += 1
            if consecutive_ok >= 2:
                return True, "Painel respondeu corretamente em 2 verificacoes consecutivas."
            time.sleep(1.0)
        else:
            consecutive_ok = 0
            time.sleep(1.2)

    return False, f"Painel nao respondeu apos reinicio ({last_err})."


def create_backup(files_to_backup: List[str], max_backups: int) -> Path:
    BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    bkp_dir = BACKUPS_DIR / f"backup_{ts}"
    suffix = 1
    while bkp_dir.exists():
        bkp_dir = BACKUPS_DIR / f"backup_{ts}_{suffix}"
        suffix += 1
    bkp_dir.mkdir(parents=True, exist_ok=True)

    meta: Dict[str, Any] = {"created_at": now_iso(), "files": []}
    for name in files_to_backup:
        src = BASE_DIR / name
        if src.exists() and src.is_file():
            shutil.copy2(src, bkp_dir / name)
            meta["files"].append(name)
    hist = BASE_DIR / "historico_link.html"
    if hist.exists() and hist.stat().st_size <= 20 * 1024 * 1024:
        shutil.copy2(hist, bkp_dir / "historico_link.html.bkp")
        meta["history_snapshot"] = True
    atomic_write_json(bkp_dir / "backup_meta.json", meta, mode=0o600)

    all_bkps = sorted(
        [p for p in BACKUPS_DIR.iterdir() if p.is_dir() and p.name.startswith("backup_")],
        key=lambda p: p.name,
        reverse=True,
    )
    for old in all_bkps[max(1, max_backups) :]:
        shutil.rmtree(old, ignore_errors=True)
    return bkp_dir


def restore_backup(bkp_dir: Path) -> List[str]:
    restored: List[str] = []
    if not bkp_dir.is_dir():
        raise RuntimeError(f"Diretorio de backup inexistente: {bkp_dir}")
    for name, mode in ALLOWED_FILES.items():
        src = bkp_dir / name
        if src.exists() and src.is_file():
            atomic_write_bytes(BASE_DIR / name, src.read_bytes(), mode=mode)
            restored.append(name)
    cfg_bkp = bkp_dir / "updater_config.json"
    if cfg_bkp.exists() and cfg_bkp.is_file():
        atomic_write_bytes(CONFIG_FILE, cfg_bkp.read_bytes(), mode=0o600)
    return restored


def latest_backup() -> Optional[Path]:
    if not BACKUPS_DIR.exists():
        return None
    dirs = sorted(
        [p for p in BACKUPS_DIR.iterdir() if p.is_dir() and p.name.startswith("backup_")],
        key=lambda p: p.name,
        reverse=True,
    )
    return dirs[0] if dirs else None


def is_check_due(state: Dict[str, Any], interval_days: int) -> bool:
    last_check = state.get("last_check")
    if not last_check:
        return True
    try:
        last_dt = dt.datetime.fromisoformat(last_check)
        if last_dt.tzinfo is None:
            last_dt = last_dt.astimezone()
        elapsed = dt.datetime.now(dt.timezone.utc) - last_dt.astimezone(dt.timezone.utc)
        return elapsed.total_seconds() >= interval_days * 86400
    except Exception:
        return True


def run_check(if_due: bool = False) -> Dict[str, Any]:
    cfg = load_config()
    state = load_state()

    if if_due and not is_check_due(state, cfg["check_interval_days"]):
        log_msg("Verificacao mensal ainda nao vencida (--if-due).")
        return state

    token = load_github_token()
    manifest: Optional[Dict[str, Any]] = None
    remote_error: Optional[str] = None

    if is_repo_configured(cfg):
        try:
            manifest = fetch_manifest(cfg, token)
        except Exception as exc:
            remote_error = str(exc)
            log_msg(f"ERRO ao consultar manifesto remoto: {remote_error}")
    else:
        remote_error = (
            "Repositorio GitHub nao configurado em updater_config.json (defina 'github_owner')."
        )

    files_info: Dict[str, Any] = {}
    updates_available = False
    manifest_files = (manifest or {}).get("files", {})

    for name in ("medir_link.sh", "painel_link.py", "atualizar_link.py"):
        local_ver = get_local_version(name)
        entry = manifest_files.get(name) if isinstance(manifest_files, dict) else None
        remote_ver = str(entry.get("version", "")).strip() if isinstance(entry, dict) else None
        remote_sha = str(entry.get("sha256", "")).strip() if isinstance(entry, dict) else None
        has_update = bool(remote_ver and parse_version(remote_ver) > parse_version(local_ver))
        if has_update:
            updates_available = True
        files_info[name] = {
            "local_version": local_ver,
            "remote_version": remote_ver,
            "remote_sha256": remote_sha,
            "update_available": has_update,
        }

    changelog = (manifest or {}).get("changelog", [])
    if not isinstance(changelog, list):
        changelog = []

    sys_alerts = check_system_updates(cfg, manifest)
    service_mode = detect_service_mode(cfg["service_name"])
    checked_at = dt.datetime.now(dt.timezone.utc).astimezone()
    next_due = checked_at + dt.timedelta(days=cfg["check_interval_days"])

    state.update({
        "last_check": checked_at.isoformat(timespec="seconds"),
        "next_check_due": next_due.isoformat(timespec="seconds"),
        "check_interval_days": cfg["check_interval_days"],
        "repo": f"{cfg['github_owner']}/{cfg['github_repo']}@{cfg['github_branch']}",
        "token_configured": bool(token),
        "service_name": cfg["service_name"],
        "service_mode": service_mode,
        "remote_error": remote_error,
        "updates_available": updates_available,
        "files": files_info,
        "changelog": changelog[:20],
        "system_alerts": sys_alerts,
    })
    if state.get("job_status") == "running":
        state["job_status"] = "idle"
    save_state(state)
    log_msg(
        f"Diagnostico concluido: atualizacao_scripts={'SIM' if updates_available else 'NAO'}, "
        f"apt_monitorados={len(sys_alerts['monitored_updates'])}, "
        f"so_outros={sys_alerts['os_other_updates_count']}"
    )
    return state


def run_apply(force: bool = False, from_web: bool = False) -> Dict[str, Any]:
    cfg = load_config()
    state = load_state()

    if not is_repo_configured(cfg):
        msg = "Repositorio GitHub nao configurado em updater_config.json."
        state.update({"job_status": "error", "last_error": msg})
        save_state(state)
        log_msg(f"ERRO: {msg}")
        return state

    state["job_status"] = "running"
    state["last_error"] = None
    save_state(state)

    token = load_github_token()
    try:
        manifest = fetch_manifest(cfg, token)
    except Exception as exc:
        msg = f"Falha ao obter manifesto: {exc}"
        state.update({"job_status": "error", "last_error": msg})
        save_state(state)
        log_msg(f"ERRO: {msg}")
        return state

    manifest_files = manifest.get("files", {})
    to_update: List[Tuple[str, Dict[str, Any]]] = []
    for name in ("medir_link.sh", "painel_link.py", "atualizar_link.py"):
        entry = manifest_files.get(name)
        if not isinstance(entry, dict):
            continue
        local_ver = get_local_version(name)
        remote_ver = str(entry.get("version", "")).strip()
        if not remote_ver:
            continue
        if force or parse_version(remote_ver) > parse_version(local_ver):
            to_update.append((name, entry))

    if not to_update:
        log_msg("Todos os scripts ja estao na versao mais recente.")
        state = run_check(if_due=False)
        state["job_status"] = "ok"
        state["last_update"] = {
            "timestamp": now_iso(),
            "status": "up_to_date",
            "message": "Nenhuma atualizacao de script pendente.",
            "updated_files": [],
        }
        save_state(state)
        return state

    staged: Dict[str, bytes] = {}
    preserved_notes: Dict[str, List[str]] = {}
    applied_hashes: Dict[str, str] = dict(state.get("applied_manifest_hashes") or {})

    try:
        for name, entry in to_update:
            remote_path = str(entry.get("path") or name).strip()
            expected_sha = str(entry.get("sha256", "")).strip().lower()
            if not SHA256_RE.match(expected_sha):
                raise RuntimeError(f"Checksum SHA-256 ausente ou invalido para '{name}' no manifesto.")
            raw = fetch_github_file(cfg, remote_path, token)
            actual_sha = sha256_hex(raw).lower()
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f"Integridade SHA-256 FALHOU para '{name}' "
                    f"(esperado {expected_sha[:12]}..., obtido {actual_sha[:12]}...)."
                )
            log_msg(f"SHA-256 verificado para {name} ({actual_sha[:12]}...).")

            final_bytes = raw
            if name == "medir_link.sh" and (BASE_DIR / name).exists():
                cur_text = (BASE_DIR / name).read_text(encoding="utf-8", errors="replace")
                saved_params = extract_bash_params(cur_text)
                if saved_params:
                    new_text, applied_list = inject_bash_params(raw.decode("utf-8"), saved_params)
                    final_bytes = new_text.encode("utf-8")
                    preserved_notes[name] = applied_list
            elif name == "painel_link.py" and (BASE_DIR / name).exists():
                cur_text = (BASE_DIR / name).read_text(encoding="utf-8", errors="replace")
                saved_params = extract_python_params(cur_text)
                if saved_params:
                    new_text, applied_list = inject_python_params(raw.decode("utf-8"), saved_params)
                    final_bytes = new_text.encode("utf-8")
                    preserved_notes[name] = applied_list

            validate_syntax(name, final_bytes)
            staged[name] = final_bytes
            applied_hashes[name] = actual_sha
    except Exception as exc:
        msg = f"Atualizacao abortada antes da troca (nenhum arquivo alterado): {exc}"
        state.update({"job_status": "error", "last_error": msg})
        save_state(state)
        log_msg(f"ERRO: {msg}")
        return state

    try:
        bkp_dir = create_backup(
            ["medir_link.sh", "painel_link.py", "atualizar_link.py", "updater_config.json"],
            int(cfg.get("max_backups", MAX_BACKUPS)),
        )
        log_msg(f"Backup criado em {bkp_dir}")
    except Exception as exc:
        msg = f"Falha ao criar backup (nenhum arquivo alterado): {exc}"
        state.update({"job_status": "error", "last_error": msg})
        save_state(state)
        log_msg(f"ERRO: {msg}")
        return state

    updated_names: List[str] = []
    try:
        for name, content in staged.items():
            atomic_write_bytes(BASE_DIR / name, content, mode=ALLOWED_FILES[name])
            updated_names.append(name)
            log_msg(f"Arquivo atualizado: {name}")
    except Exception as exc:
        log_msg(f"ERRO na troca atomica: {exc}. Iniciando rollback imediato...")
        restore_backup(bkp_dir)
        msg = f"Falha ao gravar arquivos; rollback restaurado de {bkp_dir.name}: {exc}"
        state.update({"job_status": "rollback", "last_error": msg})
        save_state(state)
        return state

    restart_note = "Reinicio nao necessario (painel_link.py nao foi alterado)."
    if "painel_link.py" in updated_names:
        mode = detect_service_mode(cfg["service_name"])
        restarted, restart_msg = restart_service(cfg["service_name"], mode)
        if restarted:
            ok_hc, hc_msg = healthcheck_panel(cfg)
            if not ok_hc:
                log_msg(f"HEALTHCHECK FALHOU: {hc_msg}. Executando rollback automatico...")
                restored = restore_backup(bkp_dir)
                restart_service(cfg["service_name"], mode)
                msg = (
                    f"Rollback automatico executado ({', '.join(restored)}) a partir de {bkp_dir.name}. "
                    f"Motivo: {hc_msg}"
                )
                state.update({
                    "job_status": "rollback",
                    "last_error": msg,
                    "last_update": {
                        "timestamp": now_iso(),
                        "status": "rollback",
                        "backup": bkp_dir.name,
                        "message": msg,
                    },
                })
                save_state(state)
                log_msg(msg)
                return state
            restart_note = f"{restart_msg} {hc_msg}"
        else:
            restart_note = f"Arquivos gravados. ATENCAO: {restart_msg}"

    state["applied_manifest_hashes"] = applied_hashes
    state = run_check(if_due=False)
    state["job_status"] = "ok"
    state["last_error"] = None
    state["last_update"] = {
        "timestamp": now_iso(),
        "status": "ok",
        "updated_files": updated_names,
        "preserved_params": preserved_notes,
        "backup": bkp_dir.name,
        "message": restart_note,
    }
    save_state(state)
    log_msg(f"Atualizacao concluida com sucesso: {updated_names}. {restart_note}")
    return state


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 1

    cmd = sys.argv[1].lower()
    args = set(sys.argv[2:])

    if cmd == "status":
        print(json.dumps(load_state(), ensure_ascii=False, indent=2))
        return 0

    with LOCK_FILE.open("w", encoding="utf-8") as lock_f:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            msg = "Outra operacao de verificacao/atualizacao ja esta em andamento."
            log_msg(msg)
            print(msg, file=sys.stderr)
            return 2

        if cmd == "check":
            res = run_check(if_due=("--if-due" in args))
            if "--from-web" not in args:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if not res.get("remote_error") else 1

        if cmd == "apply":
            res = run_apply(force=("--force" in args), from_web=("--from-web" in args))
            if "--from-web" not in args:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("job_status") in ("ok", "idle") else 1

        if cmd == "rollback":
            bkp = Path(sys.argv[2]) if len(sys.argv) >= 3 and not sys.argv[2].startswith("-") else latest_backup()
            if not bkp:
                print("Nenhum backup disponivel.", file=sys.stderr)
                return 1
            if not bkp.is_absolute():
                bkp = BACKUPS_DIR / bkp
            restored = restore_backup(bkp)
            cfg = load_config()
            mode = detect_service_mode(cfg["service_name"])
            ok_r, msg_r = restart_service(cfg["service_name"], mode)
            state = load_state()
            state["job_status"] = "rollback"
            state["last_update"] = {
                "timestamp": now_iso(),
                "status": "manual_rollback",
                "backup": bkp.name,
                "restored": restored,
                "message": msg_r,
            }
            save_state(state)
            print(json.dumps(state["last_update"], ensure_ascii=False, indent=2))
            return 0 if ok_r else 1

    print(f"Comando desconhecido: {cmd}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
