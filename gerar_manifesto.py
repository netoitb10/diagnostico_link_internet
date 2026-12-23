#!/usr/bin/env python3
"""
Gera manifest.json com SHA-256 e versoes detectadas para publicar no GitHub.
Uso:
  python3 gerar_manifesto.py "Descricao da melhoria publicada"
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BASE_DIR / "manifest.json"
TRACKED = ["medir_link.sh", "painel_link.py", "atualizar_link.py"]

RE_PY = re.compile(
    r'^\s*(?:APP_VERSION|SCRIPT_VERSION|VERSAO|UPDATER_VERSION)\s*=\s*["\']([0-9]+(?:\.[0-9]+){1,3})["\']',
    re.MULTILINE,
)
RE_SH = re.compile(
    r'^\s*(?:readonly\s+)?(?:APP_VERSION|SCRIPT_VERSION|VERSAO)\s*=\s*["\']?([0-9]+(?:\.[0-9]+){1,3})["\']?',
    re.MULTILINE,
)


def read_version(path: Path) -> str:
    txt = path.read_text(encoding="utf-8", errors="replace")
    m = (RE_SH if path.suffix == ".sh" else RE_PY).search(txt)
    if not m:
        raise RuntimeError(f"Versao nao encontrada em {path.name} (defina APP_VERSION/SCRIPT_VERSION).")
    return m.group(1)


def main() -> int:
    summary = " ".join(sys.argv[1:]).strip() or "Atualizacao de manutencao"
    existing = {}
    if MANIFEST_PATH.exists():
        try:
            existing = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    files_out = {}
    for name in TRACKED:
        p = BASE_DIR / name
        if not p.exists():
            continue
        raw = p.read_bytes()
        files_out[name] = {
            "path": name,
            "version": read_version(p),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    today = dt.date.today().isoformat()
    changelog = list(existing.get("changelog") or [])
    changelog.insert(0, {
        "date": today,
        "version": files_out.get("painel_link.py", {}).get("version")
        or files_out.get("medir_link.sh", {}).get("version", "1.0.0"),
        "summary": summary,
    })

    manifest = {
        "schema_version": 1,
        "updated_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "ookla_speedtest": existing.get("ookla_speedtest") or {
            "recommended_version": "",
            "notes": "Preencha opcionalmente a versao oficial atual em https://www.speedtest.net/apps/cli",
        },
        "files": files_out,
        "changelog": changelog[:30],
    }

    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"manifest.json atualizado ({len(files_out)} arquivo(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
