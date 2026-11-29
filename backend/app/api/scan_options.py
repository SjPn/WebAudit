"""Scan module and threat type definitions."""

from app.payloads.catalog import PayloadType

SCAN_MODULES = {
    "recon": "Reconnaissance (crt.sh subdomains, tech fingerprint)",
    "dir_discovery": "Directory & sensitive path brute-force",
    "waf_detect": "WAF/CDN detection (reduces false positives)",
    "crawl": "Web crawler (forms, APIs, robots, sitemap)",
    "secrets": "Secret & sensitive file discovery",
    "cache_audit": "Safe cache/CDN behavior audit",
    "security": "Security headers, cookies, clickjacking",
    "policy": "CSRF, CORS, open redirect, rate limiting",
    "api_checks": "JWT, GraphQL, IDOR / BOLA",
    "extended": "SSRF extended, PII, subdomain hints",
    "active": "Active attacks: SQLi proof, file upload, DB panels (no login spray)",
    "credential_brute": "Login spray: топ-500 или полный ~10k паролей (выбор при старте скана)",
    "infra": "Kali sandbox: nmap, nuclei, sqlmap, Metasploit aux, crackmapexec (Docker required)",
    "fuzz": "Input fuzzing (selected threat types)",
    "browser": "Playwright DOM XSS & SPA interaction",
}

LOGIC_THREAT_TYPES: dict[str, str] = {
    "csrf": "Cross-Site Request Forgery (missing token / Origin)",
    "idor": "IDOR / BOLA (ID substitution)",
    "cors": "CORS misconfiguration",
    "jwt": "JWT / API token issues",
    "graphql_abuse": "GraphQL introspection, batching, depth",
    "auth_bypass": "Vertical authorization bypass (admin paths)",
    "open_redirect": "Open redirect (policy checks)",
}

FUZZ_THREAT_TYPES: dict[str, str] = {
    PayloadType.XSS.value: "Cross-Site Scripting (XSS)",
    PayloadType.SQLI.value: "SQL Injection",
    PayloadType.SSTI.value: "Server-Side Template Injection",
    PayloadType.SSRF.value: "Server-Side Request Forgery",
    PayloadType.PATH_TRAVERSAL.value: "Path Traversal",
    PayloadType.LFI.value: "Local File Inclusion",
    PayloadType.OPEN_REDIRECT.value: "Open Redirect (fuzz payloads)",
    PayloadType.COMMAND_INJECTION.value: "Command Injection",
    PayloadType.HEADER_INJECTION.value: "Header Injection",
    PayloadType.PROTOTYPE_POLLUTION.value: "Prototype Pollution",
    PayloadType.XXE.value: "XML External Entity (XXE)",
    PayloadType.NOSQL_INJECTION.value: "NoSQL Injection (Mongo-style)",
    PayloadType.INSECURE_DESERIALIZATION.value: "Insecure deserialization (expert)",
    PayloadType.HTTP_SMUGGLING.value: "HTTP request smuggling (expert)",
}

THREAT_TYPES: dict[str, str] = {**FUZZ_THREAT_TYPES, **LOGIC_THREAT_TYPES}

# Short hover descriptions for UI tooltips (RU)
THREAT_TOOLTIPS: dict[str, str] = {
    "xss": "Внедрение скрипта в страницу: отражённый, хранимый или DOM-based XSS.",
    "sqli": "Подмена SQL в параметрах. Ошибки БД, boolean/time-based, доказуемые инъекции.",
    "ssti": "Инъекция в шаблонизатор (Jinja, Twig) — часто RCE на сервере.",
    "ssrf": "Сервер запрашивает внутренние URL/metadata; при Red-скане — OOB-корреляция.",
    "path_traversal": "Обход пути (../) — чтение файлов вне web-root.",
    "lfi": "Локальное подключение файлов (include) — утечка исходников и конфигов.",
    "open_redirect": "Редирект на внешний URL через redirect/next — фишинг.",
    "command_injection": "Выполнение shell через уязвимый параметр.",
    "header_injection": "CRLF в заголовках — подмена Location/Cookie.",
    "prototype_pollution": "Загрязнение Object.prototype в JSON — обход логики, XSS.",
    "xxe": "Внешние сущности в XML — чтение файлов, SSRF.",
    "nosql_injection": "Операторы Mongo ($gt, $ne) в API — обход auth, утечки.",
    "insecure_deserialization": "Небезопасная десериализация — RCE (эксперт).",
    "http_smuggling": "CL.TE / TE.CL — обход WAF, cache poisoning (эксперт).",
    "csrf": "Действие от имени пользователя без CSRF-токена.",
    "idor": "Доступ к чужим объектам по ID (BOLA); нужны 2 роли → авто IDOR+AuthZ; иначе coverage gap.",
    "cors": "Слишком открытый CORS — кража ответов с другого origin.",
    "jwt": "Слабый секрет, alg=none, подмена claims.",
    "graphql_abuse": "Introspection, batching, глубина — DoS и утечка схемы.",
    "auth_bypass": "Доступ к admin/привилегированным путям без нужной роли.",
}

DEFAULT_THREAT_TYPES = [
    "xss",
    "sqli",
    "ssti",
    "ssrf",
    "path_traversal",
    "lfi",
    "open_redirect",
    "csrf",
    "cors",
    "idor",
]

FUZZ_PAYLOAD_KEYS = frozenset(FUZZ_THREAT_TYPES.keys())
LOGIC_THREAT_KEYS = frozenset(LOGIC_THREAT_TYPES.keys())
