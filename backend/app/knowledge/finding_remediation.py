"""Client-friendly remediation: caring tone, practical fixes, verify commands."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from app.knowledge.finding_guidance import _resolve_key, guidance_for_category
from app.knowledge.manual_playbooks import PlaybookCtx, _inject_url, _request_line


def _ctx(finding: dict[str, Any]) -> PlaybookCtx:
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}
    return PlaybookCtx(
        finding=finding,
        ev=ev,
        url=str(ev.get("request_url") or ev.get("url") or ""),
        method=str(ev.get("method") or "GET"),
        param=str(ev.get("parameter") or ev.get("param") or "id"),
        payload=str(ev.get("payload") or ev.get("payload_used") or "1"),
        path=str(ev.get("path") or ""),
        status=ev.get("status"),
        timing_ms=ev.get("timing_ms"),
        confirmed=ev.get("confirmed"),
        anomalies=ev.get("anomalies") if isinstance(ev.get("anomalies"), list) else [],
        anomaly_types=set(),
    )


_CARING_DEFAULT = (
    "Мы сообщаем об этой находке не для «накрутки» отчёта, а чтобы вы могли "
    "закрыть риск до того, как им воспользуется злоумышленник. Ниже — понятные шаги "
    "для разработки и проверки после исправления."
)

_WHY_DEFAULT = (
    "Автоматический скан заметил отклонение от безопасной практики. "
    "Даже если эксплуатация пока не подтверждена на 100%, исправление снижает "
    "вероятность инцидента и упрощает compliance/аудит."
)


def _fix(
    title: str,
    description: str,
    use_case: str,
    commands: list[str],
    *,
    effort: str = "medium",
    owner_role: str = "Разработка",
    quick_win: bool = False,
) -> dict[str, Any]:
    return {
        "title": title,
        "description": description,
        "use_case": use_case,
        "commands": [c for c in commands if c],
        "effort": effort,
        "owner_role": owner_role,
        "quick_win": quick_win,
    }


def _sqli_fixes(ctx: PlaybookCtx) -> list[dict]:
    url, param = ctx.url, ctx.param
    safe = _inject_url(url, param, "1", ctx.method) if url and param else ""
    bad_payload = "1' OR '1'='1"
    bad = _inject_url(url, param, bad_payload, ctx.method) if url and param else ""
    return [
        _fix(
            "Параметризованные запросы (рекомендуется)",
            "Никогда не склеивайте SQL со строкой из HTTP-параметра — только placeholders.",
            "REST API с query/body параметром, ORM (Django/SQLAlchemy/Prisma).",
            [
                "# Python + SQLAlchemy",
                'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                "",
                "# Node + pg",
                'await pool.query("SELECT * FROM users WHERE id = $1", [userId])',
            ],
            effort="medium",
        ),
        _fix(
            "Проверка после фикса (staging)",
            "Тот же endpoint: безобидное значение → 200, injection payload → без SQL-ошибки и без лишних данных.",
            "Регрессия перед выкладкой в prod.",
            [
                f"# Должно работать нормально:\n{_request_line(ctx.method, url, param, '1')}" if safe else "",
                (
                    f"# После фикса не должно отдавать чужие строки / SQL error:\n"
                    f"{_request_line(ctx.method, url, param, bad_payload)}"
                )
                if bad
                else "",
                "# sqlmap только на staging с разрешением:",
                f"sqlmap -u \"{url}\" -p {param} --batch --level=1 --risk=1" if url and param else "",
            ],
            effort="low",
        ),
    ]


def _xss_fixes(ctx: PlaybookCtx) -> list[dict]:
    url, param = ctx.url, ctx.param
    probe = quote("<script>alert(1)</script>")
    return [
        _fix(
            "Контекстное экранирование + CSP",
            "Вывод пользовательских данных только через escape; inline-script убрать или CSP nonce.",
            "Формы поиска, комментарии, отображение имени в шапке.",
            [
                "# Django template — auto-escape по умолчанию",
                "{{ user_input }}  {# не |safe без крайней нужды #}",
                "",
                "# CSP (nginx)",
                "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'nonce-RANDOM';\" always;",
            ],
            effort="medium",
        ),
        _fix(
            "Проверка отражения",
            "Payload не должен выполняться в браузере; в HTML — entities или удаление.",
            "После деплоя на staging.",
            [
                _request_line(ctx.method, url, param, "<script>alert(1)</script>") if url and param else "",
                f"curl -sS \"{url}?{param}={probe}\" | grep -i script || echo 'OK: no raw script'",
            ],
            effort="low",
        ),
    ]


def _cors_fixes(ctx: PlaybookCtx) -> list[dict]:
    url = ctx.url or "https://your-api.example.com/api/user"
    return [
        _fix(
            "Явный whitelist Origin",
            "Не отражайте произвольный Origin; для публичных API — без credentials + строгий список.",
            "SPA на другом домене легитимно вызывает API.",
            [
                f"curl -sSI -H \"Origin: https://evil.example\" \"{url}\" | grep -i access-control",
                "# Ожидание: нет Access-Control-Allow-Origin: https://evil.example",
                "",
                "# Express (пример)",
                "const allowed = ['https://app.example.com'];",
                "if (allowed.includes(req.headers.origin)) res.setHeader('Access-Control-Allow-Origin', req.headers.origin);",
            ],
            effort="low",
        ),
    ]


def _idor_fixes(ctx: PlaybookCtx) -> list[dict]:
    return [
        _fix(
            "Проверка владельца на сервере",
            "Каждый запрос с object id — сверка session.user_id == resource.owner_id.",
            "GET /api/orders/123 — пользователь A не видит заказ пользователя B.",
            [
                "# Псевдокод",
                "order = db.get_order(id)",
                "if order.user_id != current_user.id: raise 403",
                "",
                "# Тест: два аккаунта, подставить чужой UUID в URL",
            ],
            effort="medium",
        ),
    ]


def _env_fixes(ctx: PlaybookCtx) -> list[dict]:
    path = ctx.path or "/.env"
    base = ctx.url.rsplit("/", 1)[0] if ctx.url else "https://example.com"
    return [
        _fix(
            "Закрыть доступ к конфигам",
            "Секреты только в vault/env на сервере; веб-сервер не отдаёт dotfiles.",
            "Утечка .env → компрометация БД, API keys, payment.",
            [
                f"curl -sSI \"{base}{path}\"  # ожидаем 404/403, не 200",
                "",
                "# nginx",
                "location ~ /\\. { deny all; }",
                "",
                "# После ротации ключей — проверить логи на использование старых",
            ],
            effort="low",
        ),
    ]


def _weak_cred_fixes(ctx: PlaybookCtx) -> list[dict]:
    return [
        _fix(
            "MFA + lockout + сильная политика паролей",
            "Блокировка после N неудачных попыток; запрет admin/admin на prod.",
            "Внутренние панели, VPN, админки.",
            [
                "# Политика: min 12 символов, проверка breached passwords (HIBP API)",
                "# Включить MFA для admin roles",
                "# WAF/rate limit на /login",
            ],
            effort="medium",
            owner_role="IAM / Security",
        ),
    ]


def _lfi_fixes(ctx: PlaybookCtx) -> list[dict]:
    url, param = ctx.url, ctx.param or "file"
    probe = "../../../etc/passwd"
    bad = _inject_url(url, param, probe, ctx.method) if url else ""
    return [
        _fix(
            "Белый список файлов вместо пути от пользователя",
            "Пользователь передаёт ID документа, сервер мапит на путь внутри разрешённой папки.",
            "Скачивание PDF/аватаров, include шаблонов, static file API.",
            [
                "# Python — только basename + join внутри ALLOWED_DIR",
                "from pathlib import Path",
                'safe = (ALLOWED_DIR / Path(user_input).name).resolve()',
                "if not str(safe).startswith(str(ALLOWED_DIR)): raise 403",
            ],
            effort="medium",
            owner_role="Backend разработчик",
        ),
        _fix(
            "Проверка после фикса",
            "Traversal payload не должен отдавать /etc/passwd или исходники.",
            "Staging перед релизом.",
            [
                _request_line(ctx.method, url, param, probe) if bad else "",
                f"curl -sS \"{bad}\" | head -3  # не должно быть root:x:",
                "# ffuf только с разрешением:",
                f"ffuf -u \"{url.replace('=', '=%FUZZ%')}\" -w /path/to/lfi-payloads.txt -fs 0" if url else "",
            ],
            effort="low",
            owner_role="QA / пентест",
            quick_win=True,
        ),
    ]


def _graphql_fixes(ctx: PlaybookCtx) -> list[dict]:
    url = ctx.url or "https://api.example.com/graphql"
    return [
        _fix(
            "Отключить introspection в production",
            "Схема не должна быть публично доступна; introspection только для dev/staging.",
            "Публичный GraphQL endpoint на prod.",
            [
                f"curl -sS -X POST \"{url}\" -H 'Content-Type: application/json' \\",
                '  -d \'{"query":"{ __schema { types { name } } }"}\' | jq .',
                "# Ожидание: ошибка или пустая схема на prod",
                "",
                "# Apollo Server (пример)",
                "introspection: process.env.NODE_ENV !== 'production'",
            ],
            effort="low",
            owner_role="Backend / API",
            quick_win=True,
        ),
        _fix(
            "Лимиты глубины и сложности запросов",
            "Защита от batch/alias DoS и «глубоких» nested queries.",
            "B2B API с тяжёлыми резолверами.",
            [
                "# graphql-depth-limit, query cost analysis",
                "# max depth 7–10, max aliases 5",
                f"curl -sS -X POST \"{url}\" -H 'Content-Type: application/json' \\",
                '  -d \'{"query":"query { a1: user { posts { comments { author { posts { id } } } } } } }"}\'',
            ],
            effort="medium",
            owner_role="Backend / API",
        ),
        _fix(
            "Авторизация на уровне резолверов",
            "Проверка прав в каждом field resolver, не только на HTTP gateway.",
            "IDOR через nested поля (user → orders → payments).",
            [
                "# Псевдокод",
                "def resolve_order(parent, info, id):",
                "    if not can_view(info.context.user, id): raise Forbidden",
            ],
            effort="medium",
            owner_role="Backend разработчик",
        ),
    ]


def _security_headers_fixes(ctx: PlaybookCtx) -> list[dict]:
    url = ctx.url or "https://example.com"
    title = str(ctx.finding.get("title") or "").lower()
    fixes: list[dict] = []
    if "hsts" in title or "strict-transport" in title:
        fixes.append(
            _fix(
                "Включить HSTS",
                "Браузер всегда использует HTTPS; защита от downgrade.",
                "Публичный сайт с TLS.",
                [
                    "# nginx",
                    'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                    "",
                    f"curl -sSI \"{url}\" | grep -i strict-transport",
                ],
                effort="low",
                owner_role="DevOps / SRE",
                quick_win=True,
            )
        )
    if "csp" in title or "content-security" in title:
        fixes.append(
            _fix(
                "Content-Security-Policy",
                "Ограничить источники script/style; снизить impact XSS.",
                "SPA, сайты с пользовательским контентом.",
                [
                    "# Стартовый CSP (ужесточайте постепенно)",
                    "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none';\" always;",
                    "# Report-Only для теста:",
                    "add_header Content-Security-Policy-Report-Only \"...\" always;",
                ],
                effort="medium",
                owner_role="Frontend + DevOps",
            )
        )
    if "x-content-type" in title or "nosniff" in title:
        fixes.append(
            _fix(
                "X-Content-Type-Options: nosniff",
                "Браузер не угадывает MIME — меньше XSS через upload.",
                "Любой сайт с загрузкой файлов.",
                [
                    "add_header X-Content-Type-Options nosniff always;",
                    f"curl -sSI \"{url}\" | grep -i x-content-type",
                ],
                effort="low",
                owner_role="DevOps",
                quick_win=True,
            )
        )
    if not fixes:
        fixes.append(
            _fix(
                "Базовый набор security headers",
                "HSTS, CSP, X-Frame-Options, Referrer-Policy — стандарт hardening.",
                "Любой production веб-сайт.",
                [
                    "# nginx (минимум)",
                    'add_header Strict-Transport-Security "max-age=31536000" always;',
                    "add_header X-Content-Type-Options nosniff always;",
                    "add_header X-Frame-Options SAMEORIGIN always;",
                    "add_header Referrer-Policy strict-origin-when-cross-origin always;",
                    "",
                    f"curl -sSI \"{url}\"",
                ],
                effort="low",
                owner_role="DevOps",
                quick_win=True,
            )
        )
    return fixes


def _cache_fixes(ctx: PlaybookCtx) -> list[dict]:
    url = ctx.url or "https://app.example.com/account"
    return [
        _fix(
            "Cache-Control: private / no-store для персональных данных",
            "CDN и браузер не должны кэшировать ответы с сессией или PII.",
            "Профиль, корзина, админка за CDN (Cloudflare, Akamai).",
            [
                "# Ответ с Set-Cookie или персональными данными:",
                "Cache-Control: private, no-store, must-revalidate",
                "Vary: Cookie",
                "",
                "# nginx location для /account",
                "add_header Cache-Control \"private, no-store\" always;",
                "",
                f"curl -sSI \"{url}\" | grep -i cache",
            ],
            effort="low",
            owner_role="Backend + DevOps",
            quick_win=True,
        ),
        _fix(
            "Проверка cache poisoning / cache deception",
            "Убедитесь, что query-параметры не меняют кэшируемый ответ для других.",
            "Публичные страницы с CDN и UTM-параметрами.",
            [
                f"curl -sS \"{url}?cb={quote('probe1')}\" -H 'Cookie: session=test' -D - -o /dev/null",
                "# Сравните Cache-Control и тело с запросом без cookie",
            ],
            effort="medium",
            owner_role="Security / DevOps",
        ),
    ]


def _open_redirect_fixes(ctx: PlaybookCtx) -> list[dict]:
    url, param = ctx.url, ctx.param or "redirect"
    evil = "https://evil.example/phish"
    return [
        _fix(
            "Whitelist разрешённых redirect URL",
            "Только относительные пути или фиксированный список доменов.",
            "OAuth callback, logout redirect, email links.",
            [
                "# Разрешить только same-origin relative",
                "if not url.startswith('/') or url.startswith('//'): raise 400",
                "",
                _request_line(ctx.method, url, param, evil) if url else "",
                "# Ожидание: 400 или redirect только на свой домен",
            ],
            effort="low",
            owner_role="Backend разработчик",
            quick_win=True,
        ),
    ]


def _secrets_fixes(ctx: PlaybookCtx) -> list[dict]:
    return [
        _fix(
            "Ротация секрета + удаление из репозитория",
            "Секрет в коде/JS — считать скомпрометированным; ротировать немедленно.",
            "API keys в frontend bundle, .env в git, токены в комментариях.",
            [
                "# 1. Отозвать ключ в консоли провайдера",
                "# 2. git filter-repo / BFG для истории",
                "git log -p -S 'AKIA' -- .",
                "# 3. pre-commit: detect-secrets, gitleaks",
                "gitleaks detect --source . -v",
            ],
            effort="medium",
            owner_role="Security + DevOps",
        ),
    ]


def _csrf_fixes(ctx: PlaybookCtx) -> list[dict]:
    return [
        _fix(
            "CSRF-токен + SameSite cookies",
            "State-changing POST требует токен; cookie SameSite=Lax/Strict.",
            "Формы смены пароля, переводы, настройки аккаунта.",
            [
                "# Django: {% csrf_token %}",
                "# Express: csurf / double-submit cookie",
                "# Проверка: запрос без токена → 403",
            ],
            effort="medium",
            owner_role="Backend разработчик",
        ),
    ]


def _cmd_injection_fixes(ctx: PlaybookCtx) -> list[dict]:
    return [
        _fix(
            "Никакого shell с пользовательским вводом",
            "Используйте API библиотек; аргументы — только из allowlist.",
            "ping/traceroute utilities, image converters, backup scripts.",
            [
                "# ПЛОХО: os.system(f'convert {user_file} out.png')",
                "# ХОРОШО: subprocess.run(['convert', safe_path, 'out.png'], check=True)",
                "# safe_path — только basename внутри UPLOAD_DIR",
            ],
            effort="high",
            owner_role="Backend разработчик",
        ),
    ]


# «Как сейчас» + типичный кривой фрагмент (антипаттерн) — контраст к fix_options.
_CURRENT_PATTERN: dict[str, dict[str, Any]] = {
    "sqli": {
        "current_state_ru": (
            "Ввод из HTTP (логин, id, поиск) попадает в SQL через склейку строк. "
            "Инъекция меняет смысл запроса — обход логина или чтение чужих строк."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн: склейка SQL",
            'query = f"SELECT * FROM users WHERE name = \'{username}\' AND pass = \'{password}\'"',
            "cursor.execute(query)",
        ],
    },
    "xss": {
        "current_state_ru": (
            "Пользовательский текст попадает в HTML/JS без экранирования — браузер "
            "исполняет чужой скрипт в контексте вашего сайта."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн: сырой вывод",
            "res.send(`<div>Hello, ${req.query.name}</div>`)",
            "# или template с |safe / v-html без санитизации",
        ],
    },
    "cors": {
        "current_state_ru": (
            "Сервер отражает произвольный Origin или ставит * вместе с credentials — "
            "чужой сайт может читать ответы API от имени пользователя."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "res.setHeader('Access-Control-Allow-Origin', req.headers.origin)",
            "res.setHeader('Access-Control-Allow-Credentials', 'true')",
        ],
    },
    "idor": {
        "current_state_ru": (
            "Доступ к объекту завязан только на id в URL/теле — без проверки, "
            "что объект принадлежит текущему пользователю."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "order = db.get_order(request.args['id'])",
            "return order  # нет: order.owner_id == current_user.id",
        ],
    },
    "csrf": {
        "current_state_ru": (
            "Состояние меняется по cookie-сессии без CSRF-токена / SameSite — "
            "запрос с чужого сайта выполняется от имени залогиненного пользователя."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн: state-changing POST без токена",
            "@app.post('/transfer')",
            "def transfer(to, amount): ...  # только cookie, без csrf_token",
        ],
    },
    "path_traversal": {
        "current_state_ru": (
            "Путь к файлу берётся из параметра без нормализации — через ../ "
            "можно уйти за пределы разрешённой директории."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "path = os.path.join(UPLOAD_DIR, request.args['file'])",
            "return open(path).read()  # file=../../etc/passwd",
        ],
    },
    "ssrf": {
        "current_state_ru": (
            "Сервер сам ходит по URL из пользовательского ввода — можно целиться "
            "во внутреннюю сеть или cloud metadata."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "url = request.args['url']",
            "return requests.get(url).text  # url=http://169.254.169.254/",
        ],
    },
    "open_redirect": {
        "current_state_ru": (
            "Редирект после логина/логаута берёт URL из параметра без whitelist — "
            "ссылка с вашего домена уводит на фишинг."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "return redirect(request.args.get('next'))  # next=https://evil.example",
        ],
    },
    "jwt": {
        "current_state_ru": (
            "Токен принимается со слабой проверкой alg/подписи/срока — "
            "можно подделать роль или обойти auth."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "payload = jwt.decode(token, options={'verify_signature': False})",
            "# или accept alg=none / HS256 с публичным ключом",
        ],
    },
    "command_injection": {
        "current_state_ru": (
            "Пользовательский ввод попадает в shell-команду — возможны произвольные "
            "команды на сервере."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "os.system(f'ping -c 1 {host}')  # host=; cat /etc/passwd",
        ],
    },
    "hardcoded-secret": {
        "current_state_ru": (
            "Ключ/пароль/токен зашит в код, бандл или ответ — любой, кто видит артефакт, "
            "может им воспользоваться."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "API_KEY = 'sk-live-...'",
            "const token = 'ghp_xxxx'  // в frontend bundle",
        ],
    },
    "security-headers": {
        "current_state_ru": (
            "В ответе нет (или слабые) заголовки вроде CSP/HSTS/X-Frame-Options — "
            "браузер не включает встроенные защиты."
        ),
        "vulnerable_snippet": [
            "# Сейчас: ответ без защитных заголовков",
            "# (нет Content-Security-Policy / Strict-Transport-Security / ...)",
            "HTTP/1.1 200 OK",
            "Content-Type: text/html",
        ],
    },
    "cache-misconfiguration": {
        "current_state_ru": (
            "Личный/чувствительный ответ может кэшироваться CDN или браузером "
            "как публичный."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн",
            "Cache-Control: public, max-age=3600",
            "# на /account или ответе с Set-Cookie",
        ],
    },
    "graphql_abuse": {
        "current_state_ru": (
            "Introspection/слишком широкая схема открыты снаружи — атакующему проще "
            "найти скрытые поля и мутации."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн (prod)",
            "app = GraphQL(schema, introspection=True)",
            "# без depth/complexity limits",
        ],
    },
    "env-exposure": {
        "current_state_ru": (
            "Служебные файлы (.env, бэкапы, phpinfo) отдаются по HTTP — "
            "в них часто секреты и внутренние URL."
        ),
        "vulnerable_snippet": [
            "# Сейчас доступно извне, например:",
            "GET /.env → DB_PASSWORD=...",
            "GET /backup.sql → дамп",
        ],
    },
    "weak-credentials": {
        "current_state_ru": (
            "Вход принимает слабые/дефолтные пары или не режет перебор — "
            "учётка угадывается за короткое время."
        ),
        "vulnerable_snippet": [
            "# Антипаттерн: без lockout / MFA",
            "if user.password == request.form['password']: login(user)",
            "# admin/password, admin/admin и т.п. проходят",
        ],
    },
}


def _current_pattern_for(key: str, ctx: PlaybookCtx) -> dict[str, Any] | None:
    base = _CURRENT_PATTERN.get(key)
    if not base:
        return None
    snippet = list(base.get("vulnerable_snippet") or [])
    # Привязка к наблюдаемому запросу — чтобы «как сейчас» было не абстрактным.
    if ctx.url and ctx.param:
        observed = _request_line(ctx.method, ctx.url, ctx.param, ctx.payload or "…")
        if observed:
            snippet = snippet + ["", "# Наблюдение скана", observed]
    return {
        "current_state_ru": base["current_state_ru"],
        "vulnerable_snippet": snippet,
    }


_CATEGORY_BUILDERS: dict[str, Any] = {
    "sqli": _sqli_fixes,
    "xss": _xss_fixes,
    "cors": _cors_fixes,
    "idor": _idor_fixes,
    "env-exposure": _env_fixes,
    "weak-credentials": _weak_cred_fixes,
    "credential-test": _weak_cred_fixes,
    "path_traversal": _lfi_fixes,
    "graphql_abuse": _graphql_fixes,
    "security-headers": _security_headers_fixes,
    "cache-misconfiguration": _cache_fixes,
    "open_redirect": _open_redirect_fixes,
    "hardcoded-secret": _secrets_fixes,
    "csrf": _csrf_fixes,
    "command_injection": _cmd_injection_fixes,
    "ssrf": lambda ctx: [
        _fix(
            "Whitelist исходящих URL",
            "Блок private IP, metadata, file://; resolve DNS и проверять IP после резолва.",
            "Webhook, preview URL, import from URL.",
            [
                "# Блок: 127.0.0.0/8, 10.0.0.0/8, 169.254.169.254",
                "curl -sS \"https://your-app/import?url=http://169.254.169.254/\"  # должен 400",
            ],
            effort="medium",
        ),
    ],
    "jwt": lambda ctx: [
        _fix(
            "Валидация alg + короткий TTL",
            "Запрет none/HS256 с публичным secret; ротация ключей.",
            "API с Bearer token.",
            [
                "jwt_tool <token> -X a  # аудит алгоритма",
                "# Сервер: reject alg=none, enforce RS256 + JWKS",
            ],
            effort="medium",
        ),
    ],
}


_SLA_BY_ENV: dict[tuple[str, str], str] = {
    ("production", "critical"): "SLA: исправить в течение 72 часов (prod).",
    ("production", "high"): "SLA: 7 рабочих дней (prod).",
    ("production", "medium"): "SLA: 30 дней или ближайший релиз (prod).",
    ("prod", "critical"): "SLA: исправить в течение 72 часов (prod).",
    ("prod", "high"): "SLA: 7 рабочих дней (prod).",
    ("staging", "critical"): "SLA: текущий спринт (staging).",
    ("staging", "high"): "SLA: 2 спринта (staging).",
    ("development", "critical"): "SLA: до выкладки в staging.",
    ("dev", "critical"): "SLA: до выкладки в staging.",
}


def _sla_hint(environment: str | None, severity: str) -> str:
    env = (environment or "production").lower().strip()
    sev = severity.lower()
    return _SLA_BY_ENV.get((env, sev), _SLA_BY_ENV.get(("production", sev), ""))


def _executive_summary_ru(
    finding: dict[str, Any],
    guidance: dict[str, Any],
    severity: str,
    target_context: dict[str, Any] | None,
) -> str:
    title = str(finding.get("title") or "находка")
    impact = str(guidance.get("impact_ru") or "Это может повлиять на безопасность сервиса.")
    biz = (target_context or {}).get("business_context")
    env = (target_context or {}).get("environment") or "production"
    biz_line = (
        f" Учитывая контекст («{biz}»), мы рекомендуем не откладывать."
        if biz
        else ""
    )
    sev_ru = {
        "critical": "критический",
        "high": "высокий",
        "medium": "средний",
        "low": "низкий",
        "info": "информационный",
    }.get(severity.lower(), severity)
    return (
        f"Мы обнаружили {sev_ru} риск: «{title}». "
        f"{impact.split('.')[0]}.{biz_line} "
        f"Среда: {env}. Ниже — понятный план, как закрыть проблему без паники "
        f"и лишних тикетов."
    )


def _priority_with_context(
    severity: str,
    target_context: dict[str, Any] | None,
    base_priority: str,
) -> str:
    parts = [base_priority]
    biz = (target_context or {}).get("business_context")
    if biz:
        parts.append(f"Контекст бизнеса: {biz}.")
    sla = _sla_hint((target_context or {}).get("environment"), severity)
    if sla:
        parts.append(sla)
    return " ".join(parts)


def _suggested_assignee(fix_options: list[dict]) -> str:
    for opt in fix_options:
        role = opt.get("owner_role")
        if role:
            return str(role)
    return "Разработка"


def remediation_for_finding(
    finding: dict[str, Any],
    *,
    target_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return client-care remediation bundle for UI, PDF, export."""
    category = str(finding.get("category") or "")
    title = str(finding.get("title") or "")
    severity = str(finding.get("severity") or "medium").lower()
    key = _resolve_key(category, title)
    guidance = guidance_for_category(category, title) or {}
    ctx = _ctx(finding)

    builder = _CATEGORY_BUILDERS.get(key)
    fix_options = builder(ctx) if builder else []

    if not fix_options and guidance.get("remediation_steps"):
        fix_options = [
            _fix(
                "Рекомендуемые шаги",
                "Следуйте проверенным практикам OWASP для данного класса уязвимости.",
                "Универсальный план для команды разработки.",
                [f"- {s}" for s in (guidance.get("remediation_steps") or [])[:6]],
                effort="medium",
            )
        ]

    priority_map = {
        "critical": "Исправить в первую очередь (1–3 рабочих дня), затем retest.",
        "high": "Запланировать в текущем спринте; retest после деплоя на staging.",
        "medium": "В бэклог с приоритетом; согласовать срок с владельцем продукта.",
        "low": "Улучшение hardening; можно вместе с релизом смежных задач.",
        "info": "Информационно — полезно для зрелости процессов, срочность низкая.",
    }

    client_line = (
        f"Мы зафиксировали «{title}» и подготовили понятный план исправления — "
        f"цель помочь команде закрыть риск без лишнего стресса."
    )

    quick_wins = [o.get("title") for o in fix_options if o.get("quick_win")][:2]
    next_steps: list[str] = []
    if quick_wins:
        next_steps.append(f"Быстрый старт: {quick_wins[0]}" + (f" или {quick_wins[1]}" if len(quick_wins) > 1 else ""))
    next_steps.extend(
        [
            "Назначьте ответственного из owner_role в каждом варианте ниже.",
            "Исправьте на staging → проверьте командами из блока → retest сканом.",
            "Если риск принят осознанно — зафиксируйте в triage с комментарием и сроком пересмотра.",
        ]
    )

    current = _current_pattern_for(key, ctx)

    return {
        "caring_intro": _CARING_DEFAULT,
        "why_we_report": _WHY_DEFAULT,
        "client_message": client_line,
        "priority_ru": _priority_with_context(
            severity,
            target_context,
            priority_map.get(severity, priority_map["medium"]),
        ),
        "sla_ru": _sla_hint((target_context or {}).get("environment"), severity),
        "executive_summary_ru": _executive_summary_ru(finding, guidance, severity, target_context),
        "suggested_assignee": _suggested_assignee(fix_options),
        "current_state_ru": (current or {}).get("current_state_ru"),
        "vulnerable_snippet": (current or {}).get("vulnerable_snippet") or [],
        "fix_options": fix_options[:4],
        "guidance_title": guidance.get("title_ru"),
        "retest_hint": (
            "После исправления запустите повторный скан (Retest) по этому URL или "
            "попросите пентестера подтвердить закрытие finding."
        ),
        "next_steps_for_client": next_steps,
    }


def remediation_markdown(
    finding: dict[str, Any],
    *,
    target_context: dict[str, Any] | None = None,
) -> str:
    """Markdown block for Jira/GitLab/client report."""
    r = remediation_for_finding(finding, target_context=target_context)
    lines = [
        "## Рекомендации по устранению",
        "",
        r["caring_intro"],
        "",
        f"**Приоритет:** {r['priority_ru']}",
        "",
    ]
    if r.get("sla_ru"):
        lines.extend([f"**{r['sla_ru']}**", ""])
    if r.get("suggested_assignee"):
        lines.extend([f"**Suggested assignee:** {r['suggested_assignee']}", ""])
    if r.get("current_state_ru"):
        lines.extend(["### Как сейчас", "", r["current_state_ru"], ""])
        snip = r.get("vulnerable_snippet") or []
        if snip:
            lines.append("```")
            lines.extend(snip)
            lines.extend(["```", ""])
    for i, opt in enumerate(r.get("fix_options") or [], 1):
        role = opt.get("owner_role")
        qw = " *(быстрый win)*" if opt.get("quick_win") else ""
        lines.extend(
            [
                f"### Вариант {i}: {opt.get('title')}{qw}",
                "",
                opt.get("description", ""),
                "",
                f"*Когда применять:* {opt.get('use_case', '')}",
            ]
        )
        if role:
            lines.append(f"*Кто делает:* {role}")
        lines.append("")
        for cmd in opt.get("commands") or []:
            if cmd.strip().startswith("#") or cmd.strip().startswith("//"):
                lines.append(cmd)
            else:
                lines.append(f"```\n{cmd}\n```")
        lines.append("")
    if r.get("next_steps_for_client"):
        lines.extend(["**Следующие шаги для команды:**", ""])
        for step in r["next_steps_for_client"]:
            lines.append(f"- {step}")
        lines.append("")
    lines.append(f"*{r.get('retest_hint', '')}*")
    return "\n".join(lines)
