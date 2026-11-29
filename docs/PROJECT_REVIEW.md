# WEBAUDIT — обзор и сравнение с конкурентами

> Краткая оценка на 2026-05-23. Детальная матрица: [COMPARISON_CYBERSTRIKE_CAI.md](COMPARISON_CYBERSTRIKE_CAI.md).

---

## Что это

**WEBAUDIT** — локальный DAST для **авторизованного** тестирования web/API: детерминированный движок (crawl, fuzz, secrets, policy) + dashboard + опциональный LLM (Ollama) для объяснений и отчётов. Встроен **Red**-модуль (автономный цикл, sandbox). Знания из **Vault/SecLists** (wordlists, RAG, checklist).

**Сильная сторона:** один стек «скан → Live → findings → PDF → ручной checklist», без произвольного shell на цели.

**Слабая сторона:** не заменяет Burp Pro, Nuclei-as-a-platform, nor полноценный autonomous red-team с MCP/shell.

---

## Сравнение (ёмко)

| Продукт / класс | Фокус | WEBAUDIT vs они |
|-----------------|-------|-----------------|
| **[Burp Suite](https://portswigger.net/burp)** | Ручной proxy, плагины, зрелый DAST | Burp гибче в ручной работе; WEBAUDIT автоматизирует pipeline и AI/RAG из своей KB |
| **[OWASP ZAP](https://www.zaproxy.org/)** | Open proxy + automation | ZAP старше в экосистеме; WEBAUDIT — современный UI, methodology phases, Vault RAG |
| **[Nuclei](https://github.com/projectdiscovery/nuclei)** | Шаблоны CVE/misconfig | WEBAUDIT может дергать Nuclei опционально; ядро — свой fuzz + verify |
| **[CyberStrike](https://github.com/CyberStrikeus/CyberStrike)** | AI agent + HackBrowser + MCP | CyberStrike шире (skills, bolt); WEBAUDIT безопаснее (no arbitrary shell), проще деплой |
| **[CAI](https://github.com/SjPn/cai)** | Agent framework + tools | CAI для кастомных агентов; WEBAUDIT — готовый продукт сканирования |
| **Pentest-Tools / Detectify / Invicti** | SaaS DAST | Облако «из коробки»; WEBAUDIT — self-hosted, свои wordlists, Ollama локально |
| **sqlmap / ffuf** | Point tools | WEBAUDIT оркестрирует и логирует; подсказки playbooks из HTB |

---

## Оценка по критериям (1–5)

| Критерий | Оценка | Комментарий |
|----------|--------|-------------|
| Автоматизация web DAST | **4** | Много фаз, fuzz, verify, secrets |
| Ручной контроль / proxy | **2** | HAR import есть; нет полноценного live proxy |
| AI / объяснения | **4** | RAG + Explain + vuln agent; зависит от Ollama |
| Отчёты | **4** | PDF + journal; управление delete/hide |
| Enterprise readiness | **2** | Нет multi-tenant auth, SSO |
| Self-hosted / privacy | **5** | Локально, свои wordlists |
| Extensibility | **3** | Wordlists, phases; не plugin marketplace |

---

## Уникальные фишки WEBAUDIT

1. **Vault RAG** — объяснения из вашей Obsidian-базы, не generic ChatGPT.
2. **Live + vault_playbook** — видно *зачем* идёт fuzz, не только %.
3. **Finding → METHODOLOGY checklist** — мост авто → ручные проверки; **manual playbooks** — payload/curl/sqlmap по категории (2026-08-28).
4. **Red embedded** — Phase A autonomous без второго порта.
5. **File-first wordlists** — `sqli_core` + SecLists без пересборки кода.

---

## Куда развивать

- Auth на UI для Hetzner.
- Очередь сканов (Redis/Celery) для prod.
- Burp/ZAP plugin export.
- Легковесная Ollama по умолчанию на VPS.

---

## Вердикт

**Для личного/командного authorized web pentest с локальной KB и Ollama — сильный fit.**  
**Для замены Burp в ручном тесте или enterprise SaaS — нет.**

Репозиторий: [github.com/SjPn/WebAudit](https://github.com/SjPn/WebAudit)
