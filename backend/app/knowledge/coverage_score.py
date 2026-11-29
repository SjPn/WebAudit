"""Scan coverage honesty score from scan.config (+ optional runtime hints)."""

from __future__ import annotations

from typing import Any

ASSURANCE_MIN_SCORE = 75


def assurance_stamp(
    coverage: dict[str, Any] | None,
    *,
    deep_audit_ready: bool | None = None,
) -> dict[str, Any]:
    """Stamp for reports: incomplete coverage → not a clean bill of health."""
    cov = coverage or {}
    score = int(cov.get("score") or 0)
    gaps = cov.get("gaps") or []
    deep = (
        deep_audit_ready
        if deep_audit_ready is not None
        else score >= ASSURANCE_MIN_SCORE and not gaps
    )
    return {
        "score": score,
        "gaps_count": len(gaps),
        "clean_bill_of_health": False,  # DAST never issues this alone
        "deep_audit_ready": deep,
        "stamp_ru": (
            f"Coverage {score}/100. Это DAST-прогон, не гарантия отсутствия уязвимостей."
            + (
                f" Gaps: {len(gaps)} — не интерпретируйте пустой/зелёный отчёт как «безопасно»."
                if gaps or score < ASSURANCE_MIN_SCORE
                else " Крупных gaps по выбранным модулям нет; всё равно нужен threat-model / retest."
            )
        ),
    }


def _truthy(cfg: dict[str, Any], *keys: str, default: bool = False) -> bool:
    for key in keys:
        if key in cfg and cfg[key] is not None:
            return bool(cfg[key])
    return default


def _roles_count(cfg: dict[str, Any]) -> int:
    roles = cfg.get("auth_roles") or []
    if isinstance(roles, list):
        return len(roles)
    return 0


def build_coverage_report(
    config: dict[str, Any] | None,
    *,
    phases: dict[str, Any] | None = None,
    findings_hint: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return {score 0-100, gaps[], checked[], hints{}} for operator honesty."""
    cfg = dict(config or {})
    phases = phases or {}
    findings_hint = findings_hint or []

    checked: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    points = 0
    max_points = 0

    def award(key: str, ok: bool, pts: int, label: str, gap_hint: str | None = None) -> None:
        nonlocal points, max_points
        max_points += pts
        entry = {"id": key, "label": label, "ok": ok, "weight": pts}
        if ok:
            points += pts
            checked.append(entry)
        else:
            gaps.append({**entry, "hint": gap_hint or label})

    roles_count = _roles_count(cfg)
    browser_enabled = _truthy(cfg, "enable_browser", "browser")
    oob_enabled = _truthy(cfg, "enable_oob", "oob")
    safe_mode = _truthy(cfg, "safe_mode", default=True)
    credential_brute = _truthy(cfg, "enable_credential_brute", "credential_brute")
    nuclei = _truthy(cfg, "enable_nuclei", "nuclei")
    threats = [str(t).lower() for t in (cfg.get("threat_types") or [])]
    logic = [str(t).lower() for t in (cfg.get("logic_threats") or [])]
    idor_wanted = "idor" in threats or "idor" in logic or "auth_bypass" in threats
    idor_ready = roles_count >= 2

    # Runtime / phase hints
    stored_phase = phases.get("stored_xss") or phases.get("active_exploit") or {}
    stored_xss_ran = bool(
        cfg.get("stored_xss_ran")
        or (isinstance(stored_phase, dict) and stored_phase.get("status") == "completed")
        or any(
            str((f.get("evidence") or {}).get("attack_type") or "").lower() == "stored_xss"
            for f in findings_hint
        )
    )
    browser_phase = phases.get("browser") or {}
    browser_ran = bool(
        browser_enabled
        and (
            (isinstance(browser_phase, dict) and browser_phase.get("status") == "completed")
            or any(
                str((f.get("evidence") or {}).get("attack_type") or "").lower() == "dom_xss"
                for f in findings_hint
            )
        )
    )

    award(
        "roles_count",
        roles_count >= 1,
        10,
        f"Authenticated roles configured ({roles_count})",
        "Add auth / auth_roles for authenticated coverage",
    )
    award(
        "idor_ready",
        idor_ready if idor_wanted else True,
        20,
        f"IDOR/AuthZ ready ({roles_count} roles)" if idor_wanted else "IDOR not selected",
        "IDOR selected but <2 auth_roles — cross-role AuthZ skipped",
    )
    award(
        "browser_enabled",
        browser_enabled,
        15,
        "Browser / DOM XSS module enabled",
        "Enable browser module for DOM XSS / SPA sinks",
    )
    award(
        "oob_enabled",
        oob_enabled,
        10,
        "OOB (SSR/XXE callback) enabled",
        "enable_oob=false — blind SSRF/XXE less covered",
    )
    award(
        "nuclei",
        nuclei,
        10,
        "Nuclei templates enabled",
        "enable_nuclei=false — template corpus skipped",
    )
    award(
        "credential_brute",
        credential_brute,
        10,
        "Credential spray module enabled",
        "credential_brute off — login spray not run",
    )
    award(
        "safe_mode_depth",
        not safe_mode,
        10,
        "Full (non-safe) payload depth" if not safe_mode else "safe_mode limits heavy probes",
        "safe_mode=true — SSRF metadata / heavy payloads limited",
    )
    award(
        "stored_xss_ran",
        stored_xss_ran or ("xss" not in threats and "xss" not in logic),
        15,
        "Stored XSS phase ran / not applicable",
        "XSS selected but stored XSS did not run (active/browser gap)",
    )

    score = int(round(100 * points / max_points)) if max_points else 0
    hints = {
        "roles_count": roles_count,
        "browser_enabled": browser_enabled,
        "browser_ran": browser_ran,
        "oob_enabled": oob_enabled,
        "safe_mode": safe_mode,
        "credential_brute": credential_brute,
        "nuclei": nuclei,
        "idor_ready": idor_ready,
        "idor_wanted": idor_wanted,
        "stored_xss_ran": stored_xss_ran,
    }
    summary = (
        f"Coverage {score}/100 — {len(checked)} checked, {len(gaps)} gap(s)"
        if gaps
        else f"Coverage {score}/100 — no major gaps for selected modules"
    )
    stamp = assurance_stamp(
        {"score": score, "gaps": gaps, "summary": summary},
        deep_audit_ready=score >= ASSURANCE_MIN_SCORE and not gaps and roles_count >= 1,
    )
    return {
        "score": score,
        "gaps": gaps,
        "checked": checked,
        "hints": hints,
        "summary": summary,
        "assurance": stamp,
        "client_sleep_ok": False,
    }
