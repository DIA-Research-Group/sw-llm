"""Mitigacao (#18).

* ``active``   – comportamento original: ``deny IP;`` permanente + reload do Nginx;
* ``log_only`` – modo shadow: so registra o IP que *seria* bloqueado; o atacante
  continua gerando trafego, o que permite estudar a sequencia do ataque;
* ``ttl``      – bloqueio real que expira apos ``ttl_s`` segundos.

Salvaguardas (sempre ativas): o IP e validado com ``ipaddress``; IPs/redes de
``allowlist_ips`` nunca sao bloqueados (evita o IPS derrubar o gateway ou a
propria infraestrutura); a configuracao e testada com ``nginx -t`` antes do
reload e, se o teste falhar, a blocklist anterior e restaurada.
"""
from __future__ import annotations

import ipaddress
import subprocess
from typing import Any, Callable

HEADER = "# Volatile blocklist - Automated Research Environment\n"


def nginx_reloader(container: str) -> Callable[[], None]:
    """Testa a configuracao (``nginx -t``) e so entao recarrega; erro -> RuntimeError."""

    def run(cmd: list[str]) -> None:
        try:
            import docker

            res = docker.from_env().containers.get(container).exec_run(cmd)
            if res.exit_code != 0:
                raise RuntimeError(f"{' '.join(cmd)}: {res.output.decode(errors='replace')}")
        except ImportError:
            proc = subprocess.run(["docker", "exec", container, *cmd], capture_output=True, text=True)
            if proc.returncode != 0:
                raise RuntimeError(f"{' '.join(cmd)}: {proc.stderr or proc.stdout}")

    def reload() -> None:
        run(["nginx", "-t"])
        run(["nginx", "-s", "reload"])

    return reload


class Enforcer:
    def __init__(self, cfg, recorder, labeler, clock, reload: Callable[[], None] | None):
        self.mode = cfg.enforcement
        self.ttl_s = cfg.ttl_s
        self.path = cfg.blocklist_path
        self.recorder = recorder
        self.labeler = labeler
        self.clock = clock
        self.reload = reload
        self.active: dict[str, float | None] = {}  # ip -> expires_at (None = permanente)
        self.blocked_at: dict[str, float] = {}
        self.flagged: set[str] = set()
        self.allowlist = [ipaddress.ip_network(n, strict=False) for n in getattr(cfg, "allowlist_ips", [])]

    def allowlisted(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.allowlist)

    def reset(self) -> None:
        with open(self.path, "w") as fh:
            fh.write(HEADER)
        self._reload()

    def _reload(self) -> None:
        if self.reload is not None:
            self.reload()

    def _write(self) -> None:
        with open(self.path, "w") as fh:
            fh.write(HEADER)
            for ip in self.active:
                fh.write(f"deny {ip};\n")

    def _apply(self) -> None:
        """Grava a blocklist e recarrega; se o Nginx rejeitar, restaura o arquivo anterior."""
        try:
            with open(self.path) as fh:
                previous = fh.read()
        except FileNotFoundError:
            previous = HEADER
        self._write()
        try:
            self._reload()
        except Exception:
            with open(self.path, "w") as fh:
                fh.write(previous)
            raise

    def _log(self, ip: str, action: str, source: str, window_id: Any, expires: float | None = None) -> None:
        self.recorder.enforcement.write({
            "ts": self.clock.now(), "ip": ip, "label": self.labeler(ip), "action": action,
            "mode": self.mode, "decision_source": source, "window_id": window_id, "expires_at": expires,
        })

    def block(self, ip: str, source: str, window_id: Any, ttl_s: float | None = None) -> str:
        """Bloqueia (ou registra, no modo shadow). ``ttl_s`` forca um bloqueio
        provisorio mesmo no modo active (usado pelo atalho do KG)."""
        try:
            ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            self._log(ip, "invalid_ip", source, window_id)
            return "invalid_ip"
        if self.allowlisted(ip):
            self._log(ip, "allowlisted", source, window_id)
            return "allowlisted"
        if ip in self.active or (self.mode == "log_only" and ip in self.flagged):
            self._log(ip, "duplicate", source, window_id)
            return "duplicate"
        if self.mode == "log_only":
            self.flagged.add(ip)
            self._log(ip, "shadow_block", source, window_id)
            return "shadow_block"
        ttl = ttl_s if ttl_s is not None else (self.ttl_s if self.mode == "ttl" else None)
        expires = self.clock.now() + ttl if ttl is not None else None
        self.active[ip] = expires
        self.blocked_at[ip] = self.clock.now()
        try:
            self._apply()
        except Exception:
            del self.active[ip]
            self.blocked_at.pop(ip, None)
            self._log(ip, "reload_failed", source, window_id)
            return "reload_failed"
        self._log(ip, "block", source, window_id, expires)
        return "block"

    def tick(self) -> None:
        now = self.clock.now()
        expired = [ip for ip, exp in self.active.items() if exp is not None and exp <= now]
        if not expired:
            return
        for ip in expired:
            del self.active[ip]
            self.blocked_at.pop(ip, None)
            self._log(ip, "expire", "ttl", None)
        self._apply()

    def is_blocked(self, ip: str) -> bool:
        return ip in self.active or ip in self.flagged
