"""Owner-facing remediation (RU) — SMB language, not Burp/curl."""

from __future__ import annotations

from typing import Any

# category / attack_type hint → owner steps
_OWNER: dict[str, dict[str, Any]] = {
    "security-headers": {
        "title_ru": "Усилить заголовки безопасности",
        "why_ru": "Браузер не получает инструкций против XSS/кликджекинга/перехвата.",
        "steps_ru": [
            "В панели хостинга / Cloudflare → SSL/TLS → включите Always Use HTTPS и HSTS.",
            "Добавьте заголовки: Content-Security-Policy (базовый), X-Frame-Options: DENY, X-Content-Type-Options: nosniff.",
            "Если сайт на WordPress — плагин типа «HTTP Headers» или правка nginx/Apache у хостера.",
            "После правок перезапустите скан WEBAUDIT (вкладка «Для бизнеса»).",
        ],
    },
    "cms": {
        "title_ru": "Обновить CMS и плагины",
        "why_ru": "Устаревшие WordPress/Joomla и плагины — главная причина взломов малого бизнеса.",
        "steps_ru": [
            "Сделайте бэкап сайта (хостинг → Backup).",
            "Админка → Обновления: ядро, темы, все плагины.",
            "Удалите неиспользуемые плагины и темы.",
            "Смените пароль администратора на длинный уникальный; включите 2FA (плагин).",
        ],
    },
    "auth-bypass": {
        "title_ru": "Сменить слабые пароли входа",
        "why_ru": "Подобрали распространённый логин/пароль или обошли форму.",
        "steps_ru": [
            "Немедленно смените пароль admin и всех привилегированных учёток.",
            "Запретите вход по «admin/admin»; используйте уникальный логин.",
            "Включите ограничение попыток входа / CAPTCHA (WordPress: Limit Login Attempts).",
            "Если сайт на shared-хостинге — попросите поддержку проверить на backdoor.",
        ],
    },
    "auth-lockout": {
        "title_ru": "Включить защиту от перебора паролей",
        "why_ru": "Без блокировки после ошибок злоумышленник может подбирать пароли сутками.",
        "steps_ru": [
            "Включите lockout после 5–10 неудачных попыток (плагин или WAF).",
            "Или Cloudflare / хостинг WAF → Bot Fight / rate limit на /wp-login.php и /login.",
        ],
    },
    "xss": {
        "title_ru": "Закрыть XSS (скрипты в формах/URL)",
        "why_ru": "Через форму или ссылку можно выполнить чужой код в браузере посетителя.",
        "steps_ru": [
            "Передайте разработчику finding: нужно экранировать вывод (HTML escape) и CSP.",
            "Временно отключите публичные гостевые книги/комментарии без модерации.",
            "Обновите формы обратной связи и плагины чата до последних версий.",
        ],
    },
    "sqli": {
        "title_ru": "Закрыть SQL-инъекцию",
        "why_ru": "Через параметр можно читать или менять базу (клиенты, пароли).",
        "steps_ru": [
            "Срочно: покажите разработчику URL/параметр из отчёта — нужны prepared statements.",
            "Не публикуйте phpMyAdmin и debug-ошибки SQL на проде.",
            "Смените пароли БД и админов после подтверждённой SQLi.",
        ],
    },
    "sensitive-data": {
        "title_ru": "Убрать утечку данных со страниц",
        "why_ru": "На сайте видны email/карты/секреты, которые не должны быть публичными.",
        "steps_ru": [
            "Удалите тестовые страницы, бэкапы (.sql, .zip), phpinfo.",
            "Закройте индексирование служебных каталогов (robots + права на сервере).",
        ],
    },
    "malware": {
        "title_ru": "Очистить сайт от вредоносного кода",
        "why_ru": "Признаки заражения или попадания в чёрные списки — посетители и Google вас режут.",
        "steps_ru": [
            "Немедленно сделайте офлайн-бэкап чистой копии, если есть.",
            "Проверьте файлы через хостинг antivirus / Sucuri-подобную чистку.",
            "Смените все пароли (админка, FTP, БД, хостинг).",
            "Попросите хостера проверить crontab и неизвестные PHP в uploads.",
        ],
    },
    "blacklist": {
        "title_ru": "Вывести сайт из чёрных списков",
        "why_ru": "Браузеры и антивирусы показывают предупреждение — теряете клиентов.",
        "steps_ru": [
            "Сначала устраните причину (malware / фишинг).",
            "Запросите пересмотр в Google Search Console → Security issues.",
            "Проверьте статус снова через 24–72 часа и пересканируйте в WEBAUDIT.",
        ],
    },
    "jwt": {
        "title_ru": "Укрепить токены входа (JWT)",
        "why_ru": "Слабый или вечный токен = чужой может остаться «залогиненным».",
        "steps_ru": [
            "Передайте разработчику: запретить alg=none, короткий TTL, сильный секрет / RS256.",
            "Разлогиньте всех пользователей (ротация секрета) после исправления.",
        ],
    },
    "business-logic": {
        "title_ru": "Проверить оплату и цены на сервере",
        "why_ru": "Клиент мог менять цену/роль в запросе — риск бесплатных заказов.",
        "steps_ru": [
            "Проверьте тестовый заказ: цена должна считаться только на сервере.",
            "Отключите тестовые/dev-эндпоинты checkout на проде.",
            "Попросите разработчика закрыть mass-assignment (role/is_admin в JSON).",
        ],
    },
    "crypto": {
        "title_ru": "Убрать слабую криптографию из кода",
        "why_ru": "В доступных файлах найдены MD5/свой «шифр»/ключи — это бомба замедленного действия.",
        "steps_ru": [
            "Не выкладывайте .map и исходники на прод (отключите source maps в сборке).",
            "Пароли — только Argon2id/bcrypt; ключи — в секретах хостинга, не в JS.",
        ],
    },
    "lfi": {
        "title_ru": "Закрыть чтение файлов сервера (LFI)",
        "why_ru": "Через параметр можно читать системные файлы (пароли, конфиги).",
        "steps_ru": [
            "Запретите передавать пути к файлам из URL; используйте белый список имён.",
            "На хостинге отключите опасные PHP-обёртки (allow_url_include=Off).",
            "Передайте разработчику URL/параметр из отчёта WEBAUDIT.",
        ],
    },
    "path_traversal": {
        "title_ru": "Закрыть path traversal",
        "why_ru": "Символы ../ позволяют выйти из каталога сайта.",
        "steps_ru": [
            "Нормализуйте и проверяйте пути на сервере до открытия файла.",
            "Не отдавайте произвольные файлы по query-параметру.",
        ],
    },
    "file-upload": {
        "title_ru": "Ограничить загрузку файлов",
        "why_ru": "Можно загрузить скрипт вместо картинки и выполнить код на сервере.",
        "steps_ru": [
            "Разрешите только нужные типы (jpg/png/pdf); проверяйте содержимое, не только расширение.",
            "Храните uploads вне web-root или отключите выполнение PHP в uploads.",
            "Переименуйте файлы на сервере; не сохраняйте оригинальное имя пользователя.",
        ],
    },
    "idor": {
        "title_ru": "Проверить доступ к чужим данным (IDOR)",
        "why_ru": "Меняя id в ссылке, можно увидеть чужой заказ/профиль.",
        "steps_ru": [
            "На сервере сверяйте, что объект принадлежит текущему пользователю.",
            "Не полагайтесь только на «секретный» URL без проверки сессии.",
        ],
    },
    "csrf": {
        "title_ru": "Добавить защиту форм (CSRF)",
        "why_ru": "Чужой сайт может отправить форму от имени залогиненного пользователя.",
        "steps_ru": [
            "Добавьте CSRF-токен во все state-changing формы (POST).",
            "Для API используйте SameSite cookies или double-submit token.",
        ],
    },
    "open_redirect": {
        "title_ru": "Закрыть открытый редирект",
        "why_ru": "Ссылку можно подменить на фишинговый сайт под вашим доменом.",
        "steps_ru": [
            "Разрешите редирект только на свой домен (белый список).",
            "Не принимайте полный URL из параметра redirect/next/url без проверки.",
        ],
    },
    "rate-limit": {
        "title_ru": "Включить ограничение частоты запросов",
        "why_ru": "Без лимита проще перебирать пароли и долбить API.",
        "steps_ru": [
            "Включите rate limit на login/API в Cloudflare, nginx или приложении.",
            "Логируйте всплески 4xx/401 с одного IP.",
        ],
    },
    "default": {
        "title_ru": "Исправить находку с помощью разработчика",
        "why_ru": "Автопроверка нашла проблему безопасности на вашем сайте.",
        "steps_ru": [
            "Откройте карточку finding в WEBAUDIT и скачайте Client pack.",
            "Передайте разработчику/фрилансеру ссылку на скан и приоритет (critical/high сначала).",
            "После правок нажмите Retest на вкладке «Для бизнеса».",
        ],
    },
}


def owner_remediation_for_finding(finding: dict[str, Any]) -> dict[str, Any]:
    cat = str(finding.get("category") or "").lower()
    ev = finding.get("evidence") or {}
    at = str(ev.get("attack_type") or "").lower()
    key = "default"
    for candidate in (cat, at.split("_")[0] if at else ""):
        if candidate in _OWNER:
            key = candidate
            break
    if "malware" in cat or "malware" in at:
        key = "malware"
    if "blacklist" in cat or "blacklist" in at:
        key = "blacklist"
    if "header" in cat or "clickjack" in cat:
        key = "security-headers"
    if "lockout" in cat:
        key = "auth-lockout"
    if "auth" in cat and "lockout" not in cat:
        key = "auth-bypass"
    base = dict(_OWNER.get(key) or _OWNER["default"])
    base["category"] = cat
    base["severity"] = finding.get("severity")
    base["finding_title"] = finding.get("title")
    return base


def top_owner_actions(findings: list[dict[str, Any]], *, limit: int = 5) -> list[dict[str, Any]]:
    """Deduped prioritized owner actions from open findings."""
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    open_f = [
        f
        for f in findings
        if f.get("triage_status") not in ("false_positive",)
        and str(f.get("severity", "info")).lower() in ("critical", "high", "medium")
    ]
    open_f.sort(key=lambda f: sev_order.get(str(f.get("severity", "info")).lower(), 9))
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for f in open_f:
        rem = owner_remediation_for_finding(f)
        sig = rem.get("title_ru") or ""
        if sig in seen:
            continue
        seen.add(sig)
        out.append(rem)
        if len(out) >= limit:
            break
    if not out:
        out.append(
            {
                "title_ru": "Критичных проблем не видно — закрепите результат",
                "why_ru": "Разовый зелёный скан не заменяет обновления и мониторинг.",
                "steps_ru": [
                    "Включите еженедельный мониторинг на вкладке «Для бизнеса».",
                    "Обновляйте CMS/плагины раз в месяц.",
                    "Храните офлайн-бэкап.",
                ],
                "category": "hygiene",
                "severity": "info",
            }
        )
    return out
