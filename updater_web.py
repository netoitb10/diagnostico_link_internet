#!/usr/bin/env python3
"""
Modulo web de integracao para painel_link.py (Python 3 puro).
"""

from __future__ import annotations

import datetime as dt
import fcntl
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List

import atualizar_link as upd

BASE_DIR = Path(__file__).resolve().parent
IDEAS_FILE = BASE_DIR / "ideias_melhorias.jsonl"
MAX_IDEAS_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_IDEA_LEN = 1000
MAX_AUTHOR_LEN = 80

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def is_localhost_client(client_ip: str) -> bool:
    """Valida exclusivamente o IP real da conexao TCP (ignora X-Forwarded-For/Host)."""
    try:
        addr = ipaddress.ip_address(str(client_ip).strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr.is_loopback
    except ValueError:
        return False


def is_same_origin(headers: Any) -> bool:
    """Protege endpoints POST contra CSRF de outras abas/portas no mesmo host."""
    origin = headers.get("Origin") if headers else None
    host = (headers.get("Host") or "").strip().lower() if headers else ""
    target = origin or (headers.get("Referer") if headers else None)
    if not target:
        return True
    parsed = urllib.parse.urlparse(target)
    return bool(parsed.netloc and host and parsed.netloc.lower() == host)


def _clean_text(val: str, max_len: int) -> str:
    return _CTRL_RE.sub("", str(val or "")).strip()[:max_len]


def save_idea(message: str, author: str = "", category: str = "melhoria", client_ip: str = "") -> Dict[str, Any]:
    msg = _clean_text(message, MAX_IDEA_LEN)
    if len(msg) < 3:
        raise ValueError("Escreva ao menos 3 caracteres na sugestao.")
    auth = _clean_text(author, MAX_AUTHOR_LEN) or "Anonimo"
    cat = _clean_text(category, 32).lower()
    if cat not in ("melhoria", "correcao", "relatorio", "outro"):
        cat = "melhoria"

    if IDEAS_FILE.exists() and IDEAS_FILE.stat().st_size >= MAX_IDEAS_FILE_BYTES:
        raise RuntimeError("Arquivo de ideias atingiu 5 MB. Exporte e arquive entradas antigas.")

    entry = {
        "timestamp": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "author": auth,
        "category": cat,
        "message": msg,
        "origin_local": is_localhost_client(client_ip),
    }
    line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")

    IDEAS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with IDEAS_FILE.open("ab") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    try:
        os.chmod(IDEAS_FILE, 0o600)
    except OSError:
        pass
    return entry


def load_ideas(limit: int = 100) -> List[Dict[str, Any]]:
    if not IDEAS_FILE.exists():
        return []
    items: List[Dict[str, Any]] = []
    try:
        with IDEAS_FILE.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        items.append(obj)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []
    items.reverse()
    return items[: max(1, min(limit, 500))]


def format_ideas_txt() -> bytes:
    ideas = load_ideas(limit=500)
    lines = ["=== Caixa de Ideias e Melhorias (Diagnostico de Link) ===", ""]
    if not ideas:
        lines.append("Nenhuma sugestao registrada ate o momento.")
    else:
        for i, item in enumerate(ideas, 1):
            lines.append(
                f"{i}. [{item.get('timestamp', '')}] ({item.get('category', 'melhoria')}) "
                f"{item.get('author', 'Anonimo')}: {item.get('message', '')}"
            )
    return ("\n".join(lines) + "\n").encode("utf-8")


def get_status_payload() -> Dict[str, Any]:
    state = upd.load_state()
    cfg = upd.load_config()
    files = state.get("files") or {}
    for fname in ("medir_link.sh", "painel_link.py", "atualizar_link.py"):
        entry = dict(files.get(fname) or {})
        local_ver = upd.get_local_version(fname)
        entry["local_version"] = local_ver
        remote_ver = entry.get("remote_version")
        entry["update_available"] = bool(
            remote_ver and upd.parse_version(remote_ver) > upd.parse_version(local_ver)
        )
        files[fname] = entry
    state["files"] = files
    state["updates_available"] = any(bool(v.get("update_available")) for v in files.values())
    state["check_interval_days"] = cfg.get("check_interval_days", 30)
    state["service_mode"] = upd.detect_service_mode(cfg.get("service_name", "painel-link.service"))
    state["ideas_count"] = len(load_ideas(limit=500))
    return state


def start_check_async() -> Dict[str, Any]:
    script = str(BASE_DIR / "atualizar_link.py")
    subprocess.Popen(
        [sys.executable, script, "check", "--from-web"],
        cwd=str(BASE_DIR),
        env=upd.ensure_user_systemd_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {"ok": True, "message": "Verificacao iniciada."}


def start_apply_async() -> Dict[str, Any]:
    cfg = upd.load_config()
    state = upd.load_state()
    if state.get("job_status") == "running":
        return {"ok": False, "message": "Ja existe uma atualizacao em andamento."}

    state["job_status"] = "running"
    state["last_error"] = None
    upd.save_state(state)

    script = str(BASE_DIR / "atualizar_link.py")
    mode = upd.detect_service_mode(cfg.get("service_name", "painel-link.service"))
    env = upd.ensure_user_systemd_env()

    # Escapa o cgroup do painel-link.service para que o reinicio nao interrompa healthcheck/rollback
    if mode == "systemd-user" and shutil.which("systemd-run"):
        unit_name = f"painel-link-update-{int(time.time())}"
        res = subprocess.run(
            [
                "systemd-run", "--user", "--quiet", "--collect",
                f"--unit={unit_name}",
                sys.executable, script, "apply", "--from-web",
            ],
            env=env, capture_output=True, text=True, timeout=10,
        )
        if res.returncode == 0:
            return {
                "ok": True,
                "mode": mode,
                "isolated": True,
                "message": "Atualizacao iniciada em unidade isolada. O painel reiniciara automaticamente.",
            }

    subprocess.Popen(
        [sys.executable, script, "apply", "--from-web"],
        cwd=str(BASE_DIR),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {
        "ok": True,
        "mode": mode,
        "isolated": False,
        "message": (
            "Atualizacao iniciada. Se o servico for de sistema sem sudo NOPASSWD, "
            "reinicie painel-link.service manualmente ao concluir."
        ),
    }


def render_panel_addon(is_localhost: bool, allow_remote_ideas: bool = True) -> str:
    """Retorna HTML/CSS/JS seguro para injetar logo antes de </body> no painel_link.py."""
    if not is_localhost and not allow_remote_ideas:
        return ""

    admin_html = ""
    admin_js = ""
    if is_localhost:
        admin_html = r"""
<div id="upd-banner" class="upd-banner" hidden>
  <span id="upd-banner-text"></span>
  <div style="display:flex;gap:6px;align-items:center">
    <button type="button" id="upd-open-btn" class="upd-btn upd-btn-primary">Ver e Atualizar</button>
    <button type="button" id="upd-dismiss-btn" class="upd-btn" title="Ocultar aviso">&times;</button>
  </div>
</div>
<button type="button" id="upd-fab" class="upd-fab upd-fab-admin" title="Central de Atualizacoes (Localhost)">Atualizacoes</button>

<div id="upd-modal" class="upd-modal" hidden>
  <div class="upd-card" role="dialog" aria-modal="true" aria-labelledby="upd-title">
    <div class="upd-header">
      <h2 id="upd-title">Central de Atualizacoes (Acesso Local)</h2>
      <button type="button" id="upd-close-btn" class="upd-btn">Fechar</button>
    </div>
    <p id="upd-meta" class="upd-muted"></p>
    <div id="upd-alert" class="upd-alert" hidden></div>
    <h3>Scripts</h3>
    <table class="upd-table">
      <thead><tr><th>Arquivo</th><th>Atual</th><th>Remota</th><th>Status</th></tr></thead>
      <tbody id="upd-files-body"></tbody>
    </table>
    <div class="upd-actions">
      <button type="button" id="upd-check-btn" class="upd-btn">Verificar Agora</button>
      <button type="button" id="upd-apply-btn" class="upd-btn upd-btn-primary">Atualizar Tudo Agora</button>
    </div>
    <h3>Melhorias Surgidas (Changelog)</h3>
    <ul id="upd-changelog" class="upd-list"></ul>
    <h3>Pacotes APT, Ookla e Sistema Operacional</h3>
    <div id="upd-sys-summary" class="upd-muted"></div>
    <div id="upd-cmds"></div>
    <div class="upd-header" style="margin-top:16px">
      <h3 style="margin:0">Ideias Salvas no Servidor</h3>
      <a href="/api/ideias/download" class="upd-btn" style="text-decoration:none">Baixar (.txt)</a>
    </div>
    <ul id="upd-ideas-list" class="upd-list"></ul>
  </div>
</div>
"""
        admin_js = r"""
(function(){
  const banner = document.getElementById('upd-banner');
  const bannerText = document.getElementById('upd-banner-text');
  const fab = document.getElementById('upd-fab');
  const modal = document.getElementById('upd-modal');
  const meta = document.getElementById('upd-meta');
  const alertBox = document.getElementById('upd-alert');
  const tbody = document.getElementById('upd-files-body');
  const chgList = document.getElementById('upd-changelog');
  const sysSum = document.getElementById('upd-sys-summary');
  const cmdsDiv = document.getElementById('upd-cmds');
  const ideasList = document.getElementById('upd-ideas-list');
  const applyBtn = document.getElementById('upd-apply-btn');
  const checkBtn = document.getElementById('upd-check-btn');
  let pollTimer = null;
  let bannerDismissed = false;

  function el(tag, cls, txt) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }

  function showAlert(txt, isError) {
    if (!txt) { alertBox.hidden = true; return; }
    alertBox.hidden = false;
    alertBox.className = isError ? 'upd-alert upd-alert-err' : 'upd-alert upd-alert-ok';
    alertBox.textContent = txt;
  }

  function renderStatus(d) {
    meta.textContent = 'Ultima verificacao: ' + (d.last_check || 'ainda nao verificada') +
      ' | Proxima (mensal/' + (d.check_interval_days || 30) + 'd): ' + (d.next_check_due || '-') +
      ' | Servico: ' + (d.service_mode || '-');

    tbody.textContent = '';
    const files = d.files || {};
    Object.keys(files).sort().forEach(function(name){
      const f = files[name];
      const tr = el('tr');
      tr.appendChild(el('td', '', name));
      tr.appendChild(el('td', '', f.local_version || '0.0.0'));
      tr.appendChild(el('td', '', f.remote_version || '-'));
      tr.appendChild(el('td', f.update_available ? 'upd-badge-warn' : 'upd-badge-ok', f.update_available ? 'Atualizacao disponivel' : 'Atualizado'));
      tbody.appendChild(tr);
    });

    chgList.textContent = '';
    const chg = d.changelog || [];
    if (!chg.length) {
      chgList.appendChild(el('li', 'upd-muted', 'Sem notas de melhoria no manifesto remoto.'));
    } else {
      chg.forEach(function(item){
        const line = typeof item === 'string'
          ? item
          : ((item.version ? 'v' + item.version + ' ' : '') + (item.date ? '(' + item.date + ') ' : '') + (item.summary || item.description || JSON.stringify(item)));
        chgList.appendChild(el('li', '', line));
      });
    }

    const sa = d.system_alerts || {};
    const monUpd = sa.monitored_updates || [];
    const ookla = sa.ookla || {};
    const parts = [
      'Pacotes monitorados com update: ' + monUpd.length,
      'Outros pacotes do SO: ' + (sa.os_other_updates_count || 0) + ' (' + (sa.os_security_updates_count || 0) + ' seguranca)',
      'Ookla Speedtest: ' + (ookla.installed_version || 'nao detectado') + (ookla.update_available ? ' -> ' + ookla.recommended_version : '')
    ];
    if (sa.apt_cache_age_days !== null && sa.apt_cache_age_days !== undefined) {
      parts.push('Cache APT: ' + sa.apt_cache_age_days + ' dia(s)');
    }
    sysSum.textContent = parts.join(' | ');

    cmdsDiv.textContent = '';
    (sa.recommended_commands || []).forEach(function(c){
      const box = el('div', 'upd-cmd-box');
      box.appendChild(el('div', 'upd-cmd-lbl', c.label));
      const row = el('div', 'upd-cmd-row');
      row.appendChild(el('code', 'upd-code', c.command));
      if (String(c.command).indexOf('sudo ') === 0) {
        const cp = el('button', 'upd-btn', 'Copiar');
        cp.type = 'button';
        cp.addEventListener('click', function(){
          if (navigator.clipboard) {
            navigator.clipboard.writeText(c.command).then(function(){
              cp.textContent = 'Copiado!';
              setTimeout(function(){ cp.textContent = 'Copiar'; }, 1500);
            });
          }
        });
        row.appendChild(cp);
      }
      box.appendChild(row);
      cmdsDiv.appendChild(box);
    });

    const hasCmds = (sa.recommended_commands || []).length > 0;
    const isErr = d.job_status === 'error' || d.job_status === 'rollback';
    if (d.job_status === 'running') {
      showAlert('Atualizacao em andamento... aguarde o reinicio do painel.', false);
      applyBtn.disabled = true;
    } else if (isErr) {
      showAlert(d.last_error || ((d.last_update || {}).message) || 'Falha na ultima atualizacao.', true);
      applyBtn.disabled = false;
    } else if (d.remote_error) {
      showAlert(d.remote_error, true);
      applyBtn.disabled = false;
    } else if (d.last_update && d.last_update.status === 'ok') {
      showAlert('Ultima atualizacao: ' + (d.last_update.message || 'OK'), false);
      applyBtn.disabled = !d.updates_available;
    } else {
      showAlert('', false);
      applyBtn.disabled = !d.updates_available;
    }

    if (d.updates_available || hasCmds || isErr) {
      if (!bannerDismissed) banner.hidden = false;
      const msgs = [];
      if (d.updates_available) msgs.push('Nova versao dos scripts disponivel no GitHub');
      if (hasCmds) msgs.push('Alertas de pacotes APT/Ookla/SO');
      if (isErr) msgs.push('Aviso: ' + (d.job_status === 'rollback' ? 'rollback executado' : 'erro na atualizacao'));
      bannerText.textContent = '[Localhost] ' + msgs.join(' | ');
      fab.textContent = 'Atualizacoes (!)';
    } else {
      banner.hidden = true;
      fab.textContent = 'Atualizacoes';
    }
  }

  async function loadIdeas() {
    try {
      const r = await fetch('/api/ideias', { credentials: 'same-origin' });
      if (!r.ok) return;
      const d = await r.json();
      ideasList.textContent = '';
      const arr = d.ideas || [];
      if (!arr.length) {
        ideasList.appendChild(el('li', 'upd-muted', 'Nenhuma sugestao salva ainda.'));
        return;
      }
      arr.slice(0, 30).forEach(function(i){
        ideasList.appendChild(el('li', '', '[' + (i.timestamp || '') + '] (' + (i.category || '') + ') ' + (i.author || 'Anonimo') + ': ' + (i.message || '')));
      });
    } catch (_) {}
  }

  async function loadStatus() {
    try {
      const r = await fetch('/api/updater/status', { credentials: 'same-origin' });
      if (!r.ok) return;
      const d = await r.json();
      renderStatus(d);
      if (d.job_status === 'running') {
        schedulePoll();
      } else if (pollTimer) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    } catch (_) {
      schedulePoll();
    }
  }

  function schedulePoll() {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = setTimeout(loadStatus, 3000);
  }

  function openModal() { modal.hidden = false; loadStatus(); loadIdeas(); }
  document.getElementById('upd-open-btn').addEventListener('click', openModal);
  document.getElementById('upd-dismiss-btn').addEventListener('click', function(){ bannerDismissed = true; banner.hidden = true; });
  fab.addEventListener('click', openModal);
  document.getElementById('upd-close-btn').addEventListener('click', function(){ modal.hidden = true; });

  checkBtn.addEventListener('click', async function(){
    checkBtn.disabled = true;
    showAlert('Consultando GitHub e pacotes do sistema...', false);
    try {
      const r = await fetch('/api/updater/check', { method: 'POST', credentials: 'same-origin' });
      if (r.ok) { setTimeout(loadStatus, 2500); }
    } finally {
      setTimeout(function(){ checkBtn.disabled = false; }, 2500);
    }
  });

  applyBtn.addEventListener('click', async function(){
    if (!confirm('Confirma baixar, validar (SHA-256 + sintaxe), fazer backup automatico e atualizar os scripts agora?')) return;
    applyBtn.disabled = true;
    showAlert('Iniciando atualizacao com backup automatico...', false);
    try {
      const r = await fetch('/api/updater/apply', { method: 'POST', credentials: 'same-origin' });
      const d = await r.json();
      showAlert(d.message || 'Atualizacao disparada.', !r.ok);
      schedulePoll();
    } catch (_) {
      showAlert('Aguardando reinicio do servico...', false);
      schedulePoll();
    }
  });

  loadStatus();
})();
"""

    ideas_html = r"""
<button type="button" id="idea-fab" class="upd-fab upd-fab-idea" title="Enviar sugestao de melhoria">Caixa de Ideias</button>
<div id="idea-modal" class="upd-modal" hidden>
  <div class="upd-card upd-card-sm" role="dialog" aria-modal="true" aria-labelledby="idea-title">
    <div class="upd-header">
      <h2 id="idea-title">Caixa de Ideias e Melhorias</h2>
      <button type="button" id="idea-close-btn" class="upd-btn">Fechar</button>
    </div>
    <p class="upd-muted">As sugestoes ficam salvas localmente neste servidor para analise da equipe.</p>
    <form id="idea-form">
      <label class="upd-lbl">Seu nome ou setor (opcional)
        <input id="idea-author" class="upd-input" maxlength="80" placeholder="Ex.: CIRD / Fulano">
      </label>
      <label class="upd-lbl">Tipo
        <select id="idea-cat" class="upd-input">
          <option value="melhoria">Melhoria</option>
          <option value="correcao">Correcao</option>
          <option value="relatorio">Relatorio</option>
          <option value="outro">Outro</option>
        </select>
      </label>
      <label class="upd-lbl">Sugestao
        <textarea id="idea-msg" class="upd-input" rows="4" maxlength="1000" required placeholder="Descreva sua ideia..."></textarea>
      </label>
      <div id="idea-status" class="upd-alert" hidden></div>
      <div class="upd-actions">
        <button type="submit" class="upd-btn upd-btn-primary">Enviar Sugestao</button>
      </div>
    </form>
  </div>
</div>
"""

    ideas_js = r"""
(function(){
  const modal = document.getElementById('idea-modal');
  const form = document.getElementById('idea-form');
  const st = document.getElementById('idea-status');
  document.getElementById('idea-fab').addEventListener('click', function(){ modal.hidden = false; st.hidden = true; });
  document.getElementById('idea-close-btn').addEventListener('click', function(){ modal.hidden = true; });
  form.addEventListener('submit', async function(ev){
    ev.preventDefault();
    st.hidden = false;
    st.className = 'upd-alert';
    st.textContent = 'Salvando...';
    try {
      const r = await fetch('/api/ideias', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          author: document.getElementById('idea-author').value,
          category: document.getElementById('idea-cat').value,
          message: document.getElementById('idea-msg').value
        })
      });
      const d = await r.json();
      if (r.ok) {
        st.className = 'upd-alert upd-alert-ok';
        st.textContent = 'Sugestao salva com sucesso no servidor!';
        form.reset();
      } else {
        st.className = 'upd-alert upd-alert-err';
        st.textContent = d.error || 'Erro ao salvar sugestao.';
      }
    } catch (_) {
      st.className = 'upd-alert upd-alert-err';
      st.textContent = 'Falha de comunicacao com o servidor.';
    }
  });
})();
"""

    css = r"""
<style>
.upd-banner{position:fixed;top:0;left:0;right:0;z-index:9990;background:#1e3a5f;color:#fff;padding:10px 16px;display:flex;align-items:center;justify-content:space-between;gap:12px;font-family:sans-serif;font-size:14px;box-shadow:0 2px 8px rgba(0,0,0,.25)}
.upd-fab{position:fixed;right:18px;z-index:9989;padding:10px 14px;border-radius:20px;border:1px solid #cbd5e1;background:#0f172a;color:#fff;font:600 13px/1 sans-serif;cursor:pointer;box-shadow:0 3px 10px rgba(0,0,0,.25)}
.upd-fab-idea{bottom:18px}
.upd-fab-admin{bottom:62px;background:#1e40af}
.upd-modal{position:fixed;inset:0;z-index:9999;background:rgba(15,23,42,.6);display:flex;align-items:center;justify-content:center;padding:16px}
.upd-modal[hidden],.upd-banner[hidden],.upd-alert[hidden]{display:none!important}
.upd-card{background:#fff;color:#0f172a;border-radius:10px;max-width:780px;width:100%;max-height:90vh;overflow:auto;padding:20px;font-family:sans-serif;box-shadow:0 12px 32px rgba(0,0,0,.3)}
.upd-card-sm{max-width:480px}
.upd-header{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:8px}
.upd-header h2{margin:0;font-size:18px}
.upd-muted{color:#475569;font-size:13px;margin:4px 0 10px}
.upd-table{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:10px}
.upd-table th,.upd-table td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left}
.upd-badge-warn{color:#9a3412;font-weight:700}
.upd-badge-ok{color:#166534;font-weight:700}
.upd-actions{display:flex;gap:8px;justify-content:flex-end;margin:10px 0}
.upd-btn{padding:7px 12px;border-radius:6px;border:1px solid #94a3b8;background:#f8fafc;color:#0f172a;font-size:13px;cursor:pointer}
.upd-btn-primary{background:#1d4ed8;color:#fff;border-color:#1d4ed8}
.upd-btn:disabled{opacity:.5;cursor:not-allowed}
.upd-alert{padding:8px 10px;border-radius:6px;margin:8px 0;font-size:13px;border:1px solid #cbd5e1;background:#f8fafc}
.upd-alert-ok{background:#ecfdf5;border-color:#6ee7b7;color:#065f46}
.upd-alert-err{background:#fef2f2;border-color:#fca5a5;color:#991b1b}
.upd-list{margin:6px 0 12px;padding-left:18px;font-size:13px;line-height:1.45}
.upd-cmd-box{border:1px solid #e2e8f0;border-radius:6px;padding:8px;margin-top:8px;background:#f8fafc}
.upd-cmd-lbl{font-size:12px;font-weight:600;margin-bottom:4px}
.upd-cmd-row{display:flex;gap:8px;align-items:center;justify-content:space-between}
.upd-code{font-family:monospace;font-size:12px;overflow-x:auto;white-space:nowrap;display:block}
.upd-lbl{display:block;font-size:13px;font-weight:600;margin:8px 0}
.upd-input{display:block;width:100%;box-sizing:border-box;margin-top:4px;padding:7px 9px;border:1px solid #cbd5e1;border-radius:6px;font:13px sans-serif}
</style>
"""
    return css + admin_html + ideas_html + f"<script>{admin_js}\n{ideas_js}</script>"
