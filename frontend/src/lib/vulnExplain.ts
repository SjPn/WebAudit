/** Plain-language RU labels for severity, categories, and what a check means. */

export const SEVERITY_RU: Record<string, string> = {
  critical: "Критично",
  high: "Высокий",
  medium: "Средний",
  low: "Низкий",
  info: "Инфо",
};

export const SEVERITY_HINT_RU: Record<string, string> = {
  critical: "Нужно чинить сразу — возможен полный компромисс или утечка данных.",
  high: "Серьёзный риск: злоумышленник может получить доступ или данные.",
  medium: "Стоит исправить в ближайшем релизе.",
  low: "Усиливает защиту, но прямой «взлом» маловероятен.",
  info: "Замечание для hardening, не уязвимость как таковая.",
};

type CatMeta = { label: string; meaning: string; test: string };

const CATEGORY_META: Record<string, CatMeta> = {
  xss: {
    label: "XSS (скрипт на странице)",
    meaning: "Чужой код может выполниться в браузере посетителя — кража сессии, подмена интерфейса.",
    test: "В поля и параметры подставлялись маркеры; смотрели, отражается ли они без экранирования.",
  },
  reflected_xss: {
    label: "Отражённый XSS",
    meaning: "Вредоносный код в ссылке может сработать у того, кто её откроет.",
    test: "Параметры URL проверялись на отражение без экранирования.",
  },
  stored_xss: {
    label: "Хранимый XSS",
    meaning: "Вредонос сохраняется на сайте и бьёт следующих посетителей.",
    test: "Проверяли сохранение и повторный показ маркера в ответах.",
  },
  sqli: {
    label: "SQL-инъекция",
    meaning: "Через поле формы/параметр можно влиять на базу: данные, логин, иногда команды.",
    test: "В параметры уходили безопасные маркеры/ошибки БД; искали подтверждение в ответе.",
  },
  sql_injection: {
    label: "SQL-инъекция",
    meaning: "Через поле формы/параметр можно влиять на базу: данные, логин, иногда команды.",
    test: "В параметры уходили безопасные маркеры/ошибки БД; искали подтверждение в ответе.",
  },
  lfi: {
    label: "Чтение файлов сервера (LFI)",
    meaning: "Можно прочитать служебные файлы сервера (пароли, конфиги).",
    test: "Пробовали пути вроде /etc/passwd и смотрели характерные фрагменты.",
  },
  rce: {
    label: "Выполнение команд",
    meaning: "Возможен запуск команд на сервере — полный контроль.",
    test: "Безопасные маркеры команды; искали их отражение в ответе (без разрушительных payload).",
  },
  ssrf: {
    label: "SSRF (запросы «от имени» сервера)",
    meaning: "Сервер может сходить во внутреннюю сеть или облачные метаданные по вашей указке.",
    test: "Подставляли внутренние URL и смотрели аномальную реакцию.",
  },
  open_redirect: {
    label: "Открытый редирект",
    meaning: "Ссылка с вашего домена может увести на фишинговый сайт.",
    test: "Параметры редиректа проверялись на уход на внешний домен.",
  },
  csrf: {
    label: "CSRF",
    meaning: "Действие от имени залогиненного пользователя без его ведома.",
    test: "Смотрели наличие и проверку CSRF-токенов на формах.",
  },
  cors: {
    label: "CORS",
    meaning: "Чужой сайт может читать ваши API-ответы из браузера пользователя.",
    test: "Проверяли заголовки Access-Control на слишком широкие значения.",
  },
  "security-headers": {
    label: "Заголовки безопасности",
    meaning: "Нет «ремней безопасности» браузера (CSP, HSTS и т.п.) — выше риск XSS/подмены.",
    test: "Сверяли ответ сервера с рекомендуемым набором заголовков.",
  },
  clickjacking: {
    label: "Clickjacking",
    meaning: "Сайт можно встроить в чужую рамку и подставить клики пользователя.",
    test: "Проверяли X-Frame-Options / CSP frame-ancestors.",
  },
  jwt: {
    label: "JWT / токены",
    meaning: "Слабая проверка токена — чужой может выдать себя за вас.",
    test: "Проверяли алгоритм, срок, подпись и типичные слабости JWT.",
  },
  idor: {
    label: "IDOR / чужие объекты",
    meaning: "Меняя id в запросе, можно увидеть чужие данные.",
    test: "Сравнивали доступ к объектам под разными ролями/идентификаторами.",
  },
  authz: {
    label: "Права доступа",
    meaning: "Пользователь видит или меняет то, что ему нельзя.",
    test: "Проверяли эндпоинты под второй ролью / без прав.",
  },
  secrets: {
    label: "Утечка секретов",
    meaning: "В коде или ответах торчат ключи, токены, пароли.",
    test: "Искали типичные паттерны ключей в HTML/JS/ответах.",
  },
  "admin-panel": {
    label: "Открытая админка",
    meaning: "Панель управления доступна извне — цель для подбора пароля.",
    test: "Искали типичные пути админок и панели CMS.",
  },
  "path-discovery": {
    label: "Открытые пути",
    meaning: "Служебные или забытые URL доступны без нужды.",
    test: "Перебирали словарь путей и смотрели необычные ответы.",
  },
  graphql: {
    label: "GraphQL",
    meaning: "Слишком открытая схема/introspection упрощает атаку на API.",
    test: "Проверяли introspection и типичные GraphQL-слабости.",
  },
  cache: {
    label: "Кэш",
    meaning: "Чувствительные ответы могут попасть в общий кэш.",
    test: "Смотрели Cache-Control и смешение публичного/личного контента.",
  },
  malware: {
    label: "Вредонос / IOC",
    meaning: "Признаки заражения или известные вредоносные маркеры.",
    test: "Сверяли контент с IOC/правилами вредоноса.",
  },
  cms: {
    label: "CMS / плагины",
    meaning: "Устаревшая CMS или плагин с известными дырами.",
    test: "Определяли версии и сверяли с известными CVE.",
  },
  "info-leak": {
    label: "Утечка сведений",
    meaning: "Сервер или приложение выдаёт лишние технические детали.",
    test: "Смотрели ошибки, заголовки версий, debug-страницы.",
  },
  fuzz: {
    label: "Аномалия fuzz",
    meaning: "Параметр повёл себя необычно — нужна ручная проверка.",
    test: "Автоматический перебор значений; сигнал, не всегда подтверждённая уязвимость.",
  },
};

function normalizeCat(category: string): string {
  return category.toLowerCase().replace(/\s+/g, "_").replace(/-/g, "-");
}

export function categoryLabelRu(category: string): string {
  const key = normalizeCat(category);
  const alt = key.replace(/_/g, "-");
  return CATEGORY_META[key]?.label || CATEGORY_META[alt]?.label || category;
}

export function categoryMeaningRu(category: string): string | null {
  const key = normalizeCat(category);
  const alt = key.replace(/_/g, "-");
  return CATEGORY_META[key]?.meaning || CATEGORY_META[alt]?.meaning || null;
}

export function categoryTestRu(category: string): string | null {
  const key = normalizeCat(category);
  const alt = key.replace(/_/g, "-");
  return CATEGORY_META[key]?.test || CATEGORY_META[alt]?.test || null;
}

export function severityLabelRu(severity: string): string {
  return SEVERITY_RU[severity.toLowerCase()] || severity;
}

export function severityHintRu(severity: string): string | null {
  return SEVERITY_HINT_RU[severity.toLowerCase()] || null;
}
