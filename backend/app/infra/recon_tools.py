"""Nmap / nuclei / sqlmap / metasploit wrappers (sandbox only)."""

from __future__ import annotations

import shlex
from urllib.parse import urlparse

from app.infra.bridge import sandbox_exec


def _host_from_target(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target.strip()


async def nmap_scan(target: str, *, profile: str = "default") -> dict:
    host = _host_from_target(target)
    if profile == "quick":
        cmd = f"nmap -sV -T4 --top-ports 100 --open {shlex.quote(host)} 2>&1 | tail -100"
    else:
        cmd = (
            f"nmap -sV -sC -T4 --open -oN /tmp/nmap_{host.replace('.', '_')}.txt "
            f"{shlex.quote(host)} 2>&1 | tail -120"
        )
    out = await sandbox_exec(cmd)
    out["tool"] = "nmap"
    out["target"] = host
    out["command"] = cmd
    return out


async def nuclei_scan(url: str) -> dict:
    u = url if "://" in url else f"https://{url}"
    cmd = (
        f"nuclei -u {shlex.quote(u)} -severity critical,high,medium "
        f"-jsonl -silent -timeout 10 2>&1 | head -100"
    )
    out = await sandbox_exec(cmd, timeout=300)
    out["tool"] = "nuclei"
    out["command"] = cmd
    return out


async def sqlmap_probe(url: str, *, batch: bool = True) -> dict:
    """Light sqlmap crawl (sandbox). Full dumps are manual."""
    u = url if "://" in url else f"http://{url}"
    batch_flag = "--batch" if batch else ""
    cmd = (
        f"sqlmap -u {shlex.quote(u)} --crawl=2 --level=2 --risk=1 {batch_flag} "
        f"--answers='quit=N,follow=N' 2>&1 | tail -80"
    )
    out = await sandbox_exec(cmd, timeout=300)
    out["tool"] = "sqlmap"
    out["command"] = cmd
    return out


async def msf_auxiliary_http(host: str) -> dict:
    """Safe Metasploit auxiliary modules (no exploits)."""
    h = _host_from_target(host)
    script = (
        f"use auxiliary/scanner/http/http_version; "
        f"set RHOSTS {h}; run; "
        f"use auxiliary/scanner/http/http_header; "
        f"set RHOSTS {h}; run; exit"
    )
    cmd = f"msfconsole -q -x {shlex.quote(script)} 2>&1 | tail -100"
    out = await sandbox_exec(cmd, timeout=180)
    out["tool"] = "metasploit"
    out["command"] = cmd
    return out


async def crackmapexec_smb(host: str) -> dict:
    """AD/SMB quick enum (crackmapexec / netexec / nxc in sandbox)."""
    h = _host_from_target(host)
    cmd = (
        f"(crackmapexec smb {shlex.quote(h)} 2>/dev/null || "
        f"netexec smb {shlex.quote(h)} 2>/dev/null || "
        f"nxc smb {shlex.quote(h)} 2>/dev/null || "
        f"echo 'SMB tools not installed') | head -40"
    )
    out = await sandbox_exec(cmd)
    out["tool"] = "crackmapexec"
    out["command"] = cmd
    return out
