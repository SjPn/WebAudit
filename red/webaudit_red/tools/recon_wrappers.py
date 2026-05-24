"""High-level recon tools wrapping sandbox_exec."""

from __future__ import annotations

from urllib.parse import urlparse

from webaudit_red.tools.sandbox import sandbox_exec


async def nmap_scan(target: str) -> dict:
    host = target
    if "://" in target:
        host = urlparse(target).hostname or target
    cmd = f"nmap -sV -sC -T4 --open -oN /tmp/nmap_{host}.txt {host} 2>&1 | tail -80"
    result = await sandbox_exec(cmd)
    result["tool"] = "nmap"
    return result


async def nuclei_scan(url: str) -> dict:
    cmd = f"nuclei -u {url!r} -severity critical,high,medium -silent 2>&1 | head -50"
    result = await sandbox_exec(cmd)
    result["tool"] = "nuclei"
    return result


async def ffuf_dirs(url: str) -> dict:
    base = url.rstrip("/")
    cmd = (
        f"ffuf -u {base}/FUZZ -w /usr/share/wordlists/dirb/common.txt "
        f"-mc 200,301,302,403 -t 20 -timeout 10 -s 2>&1 | head -40"
    )
    result = await sandbox_exec(cmd)
    result["tool"] = "ffuf"
    return result
