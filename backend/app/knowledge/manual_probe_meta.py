"""Why / if-not-confirmed text for manual verification probes."""

from __future__ import annotations

# category -> step title -> (why, if_not_confirmed)
PROBE_META: dict[str, dict[str, tuple[str, str]]] = {
    "sqli": {
        "Error-based: сломать кавычку": (
            "Проверяем, попадает ли ввод в SQL без экранирования.",
            "Ответ как baseline → error-based маловероятен; time/boolean или другой параметр.",
        ),
        "Time-based: SLEEP(5)": (
            "Подтверждаем выполнение SQL на сервере воспроизводимой задержкой.",
            "Нет ~5 с задержки → WAF/сеть/FP; не ставьте critical по одному timing из скана.",
        ),
        "Boolean true": (
            "Blind SQLi: сервер по-разному обрабатывает true/false в SQL.",
            "Нет различия с false → blind SQLi не подтверждён.",
        ),
        "Boolean false": (
            "Парный шаг к boolean true — различие ответов доказывает blind SQLi.",
            "Ответы одинаковы → снижайте severity.",
        ),
        "Union: версия СУБД (staging)": (
            "Доказываем чтение данных БД через UNION.",
            "Ошибка UNION → подберите число колонок (ORDER BY) или другую СУБД.",
        ),
        "MySQL: time-based": (
            "MySQL/MariaDB: классический SLEEP в инъекции.",
            "Не работает → попробуйте PostgreSQL или MSSQL варианты ниже.",
        ),
        "PostgreSQL: time-based": (
            "PostgreSQL: pg_sleep — аналог SLEEP.",
            "Не работает → возможно MySQL или параметр не в SQL.",
        ),
        "MSSQL: time-based": (
            "Microsoft SQL Server: WAITFOR DELAY.",
            "Не работает → стек не MSSQL или нет stacked queries.",
        ),
        "SQLite: тяжёлый запрос": (
            "SQLite без SLEEP — нагрузка через randomblob (медленный ответ).",
            "Нет задержки → SQLite маловероятен.",
        ),
        "sqlmap (staging / с разрешением)": (
            "Автоматизирует техники SQLi и извлечение схемы после ручного сигнала.",
            "sqlmap пустой результат → FP или WAF; задокументируйте и закройте.",
        ),
    },
    "xss": {
        "Reflected: script tag": (
            "Классический reflected XSS в HTML-контексте.",
            "Экранирован → onerror/SVG или другой контекст (атрибут, JS, JSON).",
        ),
        "Reflected: img onerror": (
            "Обход фильтра <script> через событие onerror.",
            "Не срабатывает → проверьте CSP и контекст отражения.",
        ),
        "Reflected: svg onload": (
            "Альтернатива script при фильтрации тегов.",
            "Не срабатывает → DOM XSS или stored XSS.",
        ),
        "DOM: hash/fragment": (
            "DOM XSS без серверного отражения — hash попадает в sink.",
            "Нет sink в JS → только server-side reflected.",
        ),
        "dalfox (staging)": (
            "Автопоиск reflected/DOM XSS и вариаций encoding.",
            "Пустой отчёт → ручная проверка контекста в DevTools.",
        ),
    },
    "lfi": {
        "Unix passwd": (
            "Чтение системного файла через обход пути.",
            "404/ошибка → encoding, null byte или путь не передаётся в include.",
        ),
        "Windows win.ini": (
            "Windows path traversal к win.ini.",
            "Не работает на Linux-стеке — используйте /etc/passwd.",
        ),
        "PHP filter (исходник)": (
            "PHP wrapper читает исходник как base64.",
            "Пусто → не PHP или allow_url_include выключен.",
        ),
        "Double encoding": (
            "Обход фильтра ../ через двойное кодирование.",
            "Не работает → жёсткая канонизация пути на сервере.",
        ),
    },
    "path_traversal": {
        "Классический ../": (
            "Базовый traversal к /etc/passwd.",
            "Нет содержимого → encoding или chroot.",
        ),
        "URL-encoded": (
            "Обход фильтра без декодирования %2f.",
            "Не работает → сервер декодирует дважды.",
        ),
        "Null byte (legacy)": (
            "Legacy обрезание расширения через %00.",
            "Не работает на современных стеках — ожидаемо.",
        ),
    },
    "command_injection": {
        "Semicolon": (
            "Конкатенация команд через ; в shell.",
            "Нет uid= в ответе → blind RCE или фильтр ;.",
        ),
        "Pipe": (
            "Передача вывода через | whoami.",
            "Пусто → не shell или whitelist аргументов.",
        ),
        "Backticks": (
            "Subshell через обратные кавычки.",
            "Не работает → попробуйте $() или ;.",
        ),
        "Subshell": (
            "Альтернативный синтаксис $(cmd).",
            "Пусто → команды не выполняются на сервере.",
        ),
    },
    "ssrf": {
        "Localhost": (
            "Сервер запрашивает себя — доступ к внутренним сервисам.",
            "Как внешний URL → SSRF не подтверждён или блок localhost.",
        ),
        "AWS metadata": (
            "IMDS в AWS — критично в облаке.",
            "Пусто → не AWS или IMDSv2 с токеном.",
        ),
        "Internal Redis": (
            "Проверка внутреннего Redis без auth.",
            "Connection refused → порт закрыт или не SSRF.",
        ),
        "DNS rebinding hint": (
            "Blind SSRF через OOB/DNS callback.",
            "Нет callback → blind SSRF не доказан.",
        ),
    },
    "ssti": {
        "Jinja2/Twig": (
            "Шаблон вычисляет {{7*7}} → 49.",
            "49 не появляется → другой движок или нет SSTI.",
        ),
        "EL expression": (
            "Java EL / Freemarker ${7*7}.",
            "Нет 49 → не EL-контекст.",
        ),
        "ERB": (
            "Ruby ERB #{7*7}.",
            "Нет 49 → не Ruby шаблон.",
        ),
        "RCE probe (staging)": (
            "Подтверждение RCE через шаблон (только staging).",
            "Ошибка sandbox → SSTI есть, RCE может быть заблокирован.",
        ),
    },
    "open_redirect": {
        "Absolute URL": (
            "Редирект на внешний домен — фишинг с вашего бренда.",
            "Location внутренний → whitelist или относительный путь.",
        ),
        "Protocol-relative": (
            "//evil — частый обход проверок URL.",
            "Не редиректит → строгая валидация схемы.",
        ),
        "Encoded": (
            "Обход фильтра через URL-encoding.",
            "Декодируется безопасно → FP.",
        ),
    },
    "nosql_injection": {
        "Mongo $gt": (
            "MongoDB: оператор $gt обходит сравнение пароля.",
            "401 как раньше → NoSQLi не подтверждён.",
        ),
        "Mongo $ne": (
            "Обход через $ne null.",
            "Нет входа → другой формат body (JSON vs form).",
        ),
        "$where (staging)": (
            "Опасный $where — только staging.",
            "Ошибка/отказ → $where отключён (хорошо).",
        ),
    },
    "xxe": {
        "External entity": (
            "Классический XXE — чтение file:/// через entity.",
            "Пустой XML → парсер без внешних entity.",
        ),
        "Parameter entity": (
            "Blind/ошибка через parameter entity.",
            "Нет ошибки с путём → XXE закрыт.",
        ),
    },
    "header_injection": {
        "CRLF injection": (
            "Внедрение заголовка через \\r\\n в параметре.",
            "Нет X-Injected → CRLF фильтруется.",
        ),
        "Host override": (
            "Подмена Host / X-Forwarded-Host в ссылках.",
            "Host не отражается → низкий impact.",
        ),
    },
    "prototype_pollution": {
        "JSON __proto__": (
            "Загрязнение Object.prototype через JSON.",
            "polluted не true → сервер не мержит proto.",
        ),
        "constructor": (
            "Альтернативный gadget через constructor.prototype.",
            "Нет эффекта → нет PP в merge логике.",
        ),
    },
    "env-exposure": {
        "Подтвердить утечку содержимого": (
            "Доказать, что ответ — реальный файл, а не SPA 404.",
            "HTML главной → FP; проверьте content-type и fingerprint.",
        ),
        "Поиск секретов в ответе": (
            "Найти ключи/пароли для оценки impact и ротации.",
            "Нет секретов → возможно пустой .env или decoy.",
        ),
    },
    "cors": {
        "Запрос с чужим Origin": (
            "Проверяем, отражает ли API чужой Origin с credentials.",
            "ACAO нет или null → CORS misconfig не эксплуатируется.",
        ),
        "PoC в браузере (staging)": (
            "Доказать кражу JSON залогиненной жертвой с evil-сайта.",
            "CORS error в консоли → защита работает.",
        ),
    },
    "csrf": {
        "Отправить без CSRF-токена": (
            "State-changing запрос без synchronizer token.",
            "403/reject → CSRF защита есть.",
        ),
        "HTML PoC (staging)": (
            "Авто-submit формы от имени жертвы.",
            "Действие не выполнено → SameSite/token защищает.",
        ),
    },
    "jwt": {
        "Декодировать JWT": (
            "Понять alg, exp, роли — alg=none критичен.",
            "Невалидный формат → не JWT.",
        ),
        "jwt_tool: брут secret (offline)": (
            "Слабый HMAC secret → подделка токена offline.",
            "Не найден → secret сильный или не HS.",
        ),
        "jwt_tool: alg none": (
            "Проверка принятия неподписанного токена.",
            "401 → none отклонён.",
        ),
    },
    "idor": {
        "Два аккаунта: свой vs чужой ID": (
            "BOLA/IDOR: доступ к чужому объекту по ID.",
            "403 → контроль доступа работает.",
        ),
        "Подставить соседний ID": (
            "Перебор предсказуемых integer ID.",
            "Тот же ответ → UUID или нет утечки.",
        ),
    },
    "graphql_abuse": {
        "Introspection": (
            "Раскрытие схемы API в production.",
            "errors → introspection отключена.",
        ),
        "Batching": (
            "Обход rate limit массивом запросов.",
            "400 → batching запрещён.",
        ),
    },
    "weak-credentials": {
        "Повторить успешный вход": (
            "Доказать дефолт/слабый пароль воспроизводимо.",
            "401 → пароль сменён или FP скана.",
        ),
        "hydra (staging, с разрешением)": (
            "Массовый перебор только на staging с разрешением.",
            "Не запускайте на prod без scope.",
        ),
    },
    "file-upload": {
        "Двойное расширение": (
            "Обход фильтра shell.php.jpg.",
            "Не исполняется → whitelist MIME работает.",
        ),
        "MIME mismatch": (
            "Сервер доверяет Content-Type, не magic bytes.",
            "Отклонено → проверка содержимого есть.",
        ),
    },
    "cache-misconfiguration": {
        "Два разных аккаунта": (
            "Персональный ответ не должен отдаваться из CDN другому user.",
            "Одинаковый персональный контент → critical cache poisoning риск.",
        ),
    },
    "security-headers": {
        "Проверить заголовок: Strict-Transport-Security": (
            "HSTS защищает от downgrade HTTPS.",
            "Нет HSTS → риск MITM на первом визите.",
        ),
    },
    "insecure-cookie": {
        "Атрибуты session cookie": (
            "HttpOnly/Secure/SameSite снижают XSS и CSRF theft.",
            "Все флаги есть → informational.",
        ),
    },
    "clickjacking": {
        "iframe PoC": (
            "Страница в frame без X-Frame-Options/CSP.",
            "Не грузится в frame → защита есть.",
        ),
    },
    "path-discovery": {
        "Проверить путь": (
            "Подтвердить, что путь не generic 404.",
            "Soft 404 → FP dir discovery.",
        ),
    },
}

DEFAULT_PROBE_WHY = "Проверка гипотезы сканера вручную — зафиксируйте ответ для отчёта."
DEFAULT_PROBE_IF_NOT = "Сигнал не воспроизводится → вероятно false positive или другой payload."
