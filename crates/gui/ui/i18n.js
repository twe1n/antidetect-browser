// Interface localisation (English / Russian).
// English is the source language: the dictionary maps English UI text -> Russian.
// Static markup and dynamic render code both write English strings; this script
// translates text nodes and title/placeholder/aria-label attributes in place, and
// a MutationObserver keeps translating nodes rendered later. Switching language
// walks the DOM again using the reverse map.
(function () {
  "use strict";
  const RU = {
    /* shell */
    "Profiles": "Профили",
    "Proxies": "Прокси",
    "Activity": "Активность",
    "System": "Система",
    "Settings": "Настройки",
    "Theme": "Тема",
    "Language": "Язык",
    "Auto (system)": "Авто (система)",
    "Light": "Светлая",
    "Dark": "Тёмная",
    "Engine…": "Движок…",
    "Update": "Обновить",
    "Up to date": "Актуально",
    /* app updates */
    "Updates": "Обновления",
    "Later": "Позже",
    "Check now": "Проверить",
    "Installed": "Установлено",
    "Installed version": "Установленная версия",
    "Update to": "Обновить до",
    "Update available": "Доступно обновление",
    "Check failed": "Ошибка проверки",
    "Installing…": "Установка…",
    "Downloading…": "Загрузка…",
    "You are already on the latest version": "У вас уже последняя версия",
    "Update and restart": "Обновить и перезапустить",
    "Asking GitHub for the latest release…": "Запрос последнего релиза на GitHub…",
    "Downloading and verifying the update…": "Загрузка и проверка обновления…",
    "Installing and restarting…": "Установка и перезапуск…",
    "New Rustyfox Anty builds are published on GitHub Releases and checked when the app starts. Installing replaces only the app; profiles, proxies, settings and the browser engine stay in place.": "Новые сборки Rustyfox Anty публикуются в GitHub Releases и проверяются при запуске приложения. Установка заменяет только приложение; профили, прокси, настройки и движок браузера остаются на месте.",
    "Check for a newer Chrome for Testing build": "Проверить новую сборку Chrome for Testing",
    "Collapse sidebar": "Свернуть панель",
    "Expand sidebar": "Развернуть панель",
    "Minimize": "Свернуть",
    "Maximize": "Развернуть",
    "Close": "Закрыть",
    /* profiles page */
    "Isolated browser identities with deterministic fingerprints": "Изолированные браузерные профили с детерминированными отпечатками",
    "Search name, tag, group, proxy…": "Поиск по имени, тегу, группе, прокси…",
    "Search profiles": "Поиск профилей",
    "More actions": "Дополнительные действия",
    "New profile": "Новый профиль",
    "Reload": "Обновить",
    "Reload from disk": "Перечитать с диска",
    "Stop all": "Остановить все",
    "Close every running browser": "Закрыть все запущенные браузеры",
    "Tile": "Плиткой",
    "Arrange running windows in a grid": "Расположить запущенные окна сеткой",
    "Cascade": "Каскадом",
    "Cascade running windows (overlapping, every title bar reachable)": "Расположить окна каскадом (с перекрытием, все заголовки доступны)",
    "Launch": "Запустить",
    "Stop": "Остановить",
    "Proxy by geo…": "Прокси по гео…",
    "Assign a checked proxy whose exit is in a country, and align clock/locale to it": "Назначить проверенный прокси с выходом из страны и выровнять часы/локаль под неё",
    "Delete": "Удалить",
    "Clear": "Сбросить",
    "Select all visible profiles": "Выбрать все видимые профили",
    "Profile": "Профиль",
    "Group": "Группа",
    "Tags": "Теги",
    "Proxy": "Прокси",
    "Status": "Статус",
    "Actions": "Действия",
    "All": "Все",
    "Live": "В сети",
    "Ready": "Готов",
    "Notes": "Заметки",
    "Running now": "Сейчас запущено",
    "Groups": "Группы",
    "Proxied": "С прокси",
    "Nothing matches": "Ничего не найдено",
    "No profiles yet": "Профилей пока нет",
    "Try another search or filter.": "Попробуйте другой запрос или фильтр.",
    "Create your first isolated browser profile.": "Создайте первый изолированный профиль браузера.",
    "Starting": "Запуск",
    "Stop this browser": "Остановить этот браузер",
    "Fingerprint for this profile": "Отпечаток профиля",
    "missing proxy": "прокси отсутствует",
    "Direct": "Напрямую",
    "Direct connection": "Прямое подключение",
    "— the folder is intact, only its profile.json is unreadable. Fix or remove it under": "— папка цела, читается только profile.json. Исправьте или удалите её в",
    "Click to sort": "Нажмите для сортировки",
    /* proxies page */
    "Exit nodes and geo checks for every profile": "Точки выхода и проверка геолокации для каждого профиля",
    "Check all": "Проверить все",
    "Add proxy": "Добавить прокси",
    "Label": "Метка",
    "Address": "Адрес",
    "Latency": "Задержка",
    "Exit / status": "Выход / статус",
    "unchecked": "не проверен",
    "ok": "ок",
    "fail": "ошибка",
    "not checked": "не проверен",
    "auth": "с авторизацией",
    "no auth": "без авторизации",
    "Check exit IP": "Проверить выходной IP",
    "Edit": "Изменить",
    "No proxies yet": "Прокси пока нет",
    "Add one and it is checked against its real exit IP.": "Добавьте прокси — он сразу проверится по реальному IP выхода.",
    "Total proxies": "Всего прокси",
    "Healthy": "Рабочие",
    "Failing": "Неисправные",
    "Unchecked": "Непроверенные",
    "Delete proxy?": "Удалить прокси?",
    "Proxy deleted": "Прокси удалён",
    "check failed": "проверка не удалась",
    /* activity */
    "Every launch, check and save in one audit trail": "Все запуски, проверки и сохранения в одном журнале",
    "Filter by profile, detail…": "Фильтр по профилю, деталям…",
    "Filter activity": "Фильтр активности",
    "All kinds": "Все типы",
    "Event kind": "Тип события",
    "Any": "Любые",
    "OK": "ОК",
    "Failed": "Ошибка",
    "Event status": "Статус события",
    "No events match the filter": "Нет событий под фильтр",
    "Nothing logged yet": "Журнал пока пуст",
    /* settings */
    "Interface": "Интерфейс",
    "app-wide": "для всего приложения",
    "Interface language for the whole app. Applies immediately.": "Язык интерфейса всего приложения. Применяется сразу.",
    "Defaults for launches, security and portability": "Настройки запуска, безопасности и переносимости по умолчанию",
    "Save settings": "Сохранить настройки",
    "defaults": "по умолчанию",
    "Headless is faster but detectable. Prefer headed launches for real accounts.": "Headless быстрее, но его легче обнаружить. Для реальных аккаунтов предпочтительнее запуск с окном.",
    "Launch headless by default": "Запускать headless по умолчанию",
    "New launches start without a window unless turned off here.": "Новые запуски идут без окна, если не отключить здесь.",
    "Keep browser logs": "Сохранять логи браузера",
    "Writes profiles/<id>/chrome.log for diagnosing crashes.": "Пишет profiles/<id>/chrome.log для диагностики падений.",
    "Max profiles running at once": "Максимум одновременно запущенных профилей",
    "A launch past this limit is refused. 0 means no limit; each live profile costs ~300-600 MB RAM.": "Запуск сверх лимита отклоняется. 0 — без лимита; каждый профиль занимает ~300–600 МБ ОЗУ.",
    "Max profiles running at once preset": "Пресет максимума профилей",
    "Auto (25)": "Авто (25)",
    "Unlimited (0)": "Без лимита (0)",
    "Custom": "Свой",
    "Encrypt profile data at rest": "Шифровать данные профиля на диске",
    "Seals cookies, logins and storage with Windows DPAPI whenever a browser closes; unlocked on launch. Same account only.": "Шифрует cookies, логины и хранилище через Windows DPAPI при закрытии браузера; расшифровывается при запуске. Только в рамках одной учётной записи.",
    "Security": "Безопасность",
    "Off — DPAPI only.": "Выкл. — только DPAPI.",
    "On — locked. Enter the master password at the prompt to open profiles in this run.": "Вкл. — заблокировано. Введите мастер-пароль в запросе, чтобы открыть профили в этом запуске.",
    "On — the vault key is wrapped with Argon2id. After restarting the app you will be asked for the password; CLI runs need ANTIDETECT_MASTER_PASSWORD.": "Вкл. — ключ хранилища шифруется Argon2id. После перезапуска приложения оно запросит пароль; для CLI нужен ANTIDETECT_MASTER_PASSWORD.",
    "No browser found": "Браузер не найден",
    "master password": "мастер-пароль",
    "Headers": "Заголовки",
    "Stealth surfaces": "Поверхности стелса",
    "Off — DPAPI only. On: the vault key is wrapped with Argon2id from a password, so another process in the same Windows account cannot open profiles without it.": "Выкл. — только DPAPI. Вкл.: ключ хранилища шифруется Argon2id из пароля, поэтому другой процесс под той же учётной записью Windows не откроет профили без него.",
    "Master password": "Мастер-пароль",
    "password": "пароль",
    "Enable…": "Включить…",
    "Disable…": "Отключить…",
    "Confirm": "Подтвердить",
    "Automation API": "API автоматизации",
    "off": "выкл.",
    "on boot": "при старте",
    "A localhost HTTP API for scripts. It is off until you start it; the token below authorises every request.": "HTTP API на localhost для скриптов. Выключен, пока вы его не запустите; токен ниже авторизует каждый запрос.",
    "Enable on boot": "Включать при старте",
    "Port": "Порт",
    "Token": "Токен",
    "Copy": "Копировать",
    "Rotate": "Перевыпустить",
    "Server": "Сервер",
    "not started": "не запущен",
    "Start API": "Запустить API",
    "Scheduler": "Планировщик",
    "Launch or stop profiles at a set time. Repeats shorter than 60 s are clamped; missed slots after downtime are skipped, not burst.": "Запуск или остановка профилей по времени. Повтор чаще 60 с ограничивается; пропущенные за время простоя слоты пропускаются, без всплеска.",
    "repeat s (0=once)": "повтор, с (0 = один раз)",
    "Add task": "Добавить задачу",
    "Run due": "Выполнить созревшие",
    "No scheduled tasks.": "Запланированных задач нет.",
    "Remove": "Убрать",
    "DUE": "ПОРА",
    "every": "каждые",
    "Engine": "Движок",
    "The browser binary every profile is launched from.": "Исполняемый файл браузера, из которого запускаются профили.",
    "Path": "Путь",
    "Data root": "Папка данных",
    "Backup & portability": "Резервные копии и переносимость",
    "only when needed": "по необходимости",
    "A bundle holds profiles and proxies, never cookies or browser data. A backup also carries templates, schedule and settings.": "Пакет содержит профили и прокси, но не cookies и не данные браузера. Резервная копия также включает шаблоны, расписание и настройки.",
    "Export bundle…": "Экспорт пакета…",
    "Import bundle…": "Импорт пакета…",
    "Import CSV/JSON…": "Импорт CSV/JSON…",
    "Backup all data…": "Копия всех данных…",
    "Restore backup…": "Восстановить копию…",
    "Automatic backups to keep": "Сколько автокопий хранить",
    "How many backup-*.json files stay in exports/. 0 = keep all.": "Сколько файлов backup-*.json хранить в exports/. 0 — хранить все.",
    "Auto (10)": "Авто (10)",
    "Keep all (0)": "Хранить все (0)",
    "Automatic backups to keep preset": "Пресет числа автокопий",
    /* drawer */
    "Profile details": "Детали профиля",
    "Overview": "Обзор",
    "Fingerprint": "Отпечаток",
    "Privacy": "Приватность",
    "Data": "Данные",
    "Running": "Работает",
    "Idle": "Простаивает",
    "Timezone": "Часовой пояс",
    "Screen": "Экран",
    "CPU / RAM": "CPU / ОЗУ",
    "Manage": "Управлять",
    "Sync timezone to proxy": "Часовой пояс под прокси",
    "assign a proxy first": "сначала назначьте прокси",
    "Start URL": "Стартовый URL",
    "Extra tabs (one per line)": "Доп. вкладки (по одной в строке)",
    "Identity": "Идентификация",
    "name · group · tags · note": "имя · группа · теги · заметка",
    "Name": "Имя",
    "Profile name": "Имя профиля",
    "Tags (comma separated)": "Теги (через запятую)",
    "Note": "Заметка",
    "Account notes": "Заметки по аккаунту",
    "Fingerprint noise": "Шум отпечатка",
    "Fingerprint noise preset": "Пресет шума отпечатка",
    "Auto (all on)": "Авто (всё включено)",
    "Canvas + audio": "Canvas + аудио",
    "Off": "Выкл.",
    "Random noise": "Случайный шум",
    "Pick a random noise combination": "Случайная комбинация шума",
    "Canvas": "Canvas",
    "Audio": "Аудио",
    "WebGL": "WebGL",
    "Font metrics": "Метрики шрифтов",
    "2FA authenticator (TOTP)": "2FA-аутентификатор (TOTP)",
    "set": "задан",
    "none": "нет",
    "Secret is set and encrypted on disk.": "Секрет задан и зашифрован на диске.",
    "No secret set. Paste a base32 secret or an otpauth:// URI.": "Секрет не задан. Вставьте base32-секрет или otpauth:// URI.",
    "Show code": "Показать код",
    "leave empty to keep · 'none' to clear": "пусто — оставить · 'none' — очистить",
    "Set TOTP": "Задать TOTP",
    "Advanced": "Дополнительно",
    "tools": "инструменты",
    "Duplicate": "Дублировать",
    "Clone fingerprint and settings into a new profile": "Клонировать отпечаток и настройки в новый профиль",
    "Save as template": "Сохранить как шаблон",
    "Save this profile's group, tags, note, URL and proxy as a template": "Сохранить группу, теги, заметку, URL и прокси профиля как шаблон",
    "Copy JSON": "Копировать JSON",
    "Copy this profile's JSON with proxy credentials masked": "Копировать JSON профиля со скрытыми данными прокси",
    "Show full fingerprint details": "Показать полные детали отпечатка",
    "Hide full fingerprint details": "Скрыть полные детали отпечатка",
    "User agent": "User-Agent",
    "Platform": "Платформа",
    "Fonts": "Шрифты",
    "declared": "заявлено",
    "Created": "Создан",
    "Save changes": "Сохранить изменения",
    /* fingerprint tab */
    "Read live fingerprint": "Считать живой отпечаток",
    "Verify": "Проверить",
    "Reload and compare": "Перезагрузить и сравнить",
    "Device overrides": "Переопределения устройства",
    "advanced": "расширенно",
    "Leave a field on “Keep current” to leave it as is.": "Оставьте поле на «Оставить текущее», чтобы не менять его.",
    "Random device": "Случайное устройство",
    "Pick a random device and timezone preset": "Выбрать случайное устройство и часовой пояс",
    "Screen (e.g. 1920x1080@1)": "Экран (напр. 1920x1080@1)",
    "CPU threads": "Потоки CPU",
    "Device memory (GB)": "Память устройства (ГБ)",
    "Apply overrides": "Применить переопределения",
    "Reset to seed": "Сбросить к сиду",
    "Drop every pinned device surface": "Сбросить все закреплённые параметры устройства",
    "Performance benchmark": "Замер производительности",
    "10 samples": "10 замеров",
    "Run benchmark": "Запустить замер",
    "Read from a live headless session — engine flags and JS overrides exactly as on launch.": "Считывается из живого headless-сеанса — флаги движка и JS-переопределения точно как при запуске.",
    "Keep current": "Оставить текущее",
    "Auto (from seed)": "Авто (из сида)",
    "Custom…": "Свой…",
    "Memory": "Память",
    "auto (from seed)": "авто (из сида)",
    "Auto": "Авто",
    "Run privacy check": "Запустить проверку приватности",
    "Open a URL in this browser": "Открыть URL в этом браузере",
    "running": "запущен",
    "not running": "не запущен",
    "needs a running browser": "нужен запущенный браузер",
    "Open": "Открыть",
    "Cookies are the account itself — treat exports as secrets. Import expects Chrome DevTools cookie JSON.": "Cookies — это сам аккаунт: относитесь к экспорту как к секрету. Импорт ожидает JSON cookies из Chrome DevTools.",
    "Export to file": "Экспорт в файл",
    "Import from file": "Импорт из файла",
    "Extensions": "Расширения",
    "loaded on next launch": "загрузятся при следующем запуске",
    "Unpacked extensions live inside this profile folder, so they move and delete with it.": "Распакованные расширения лежат в папке профиля и переносятся/удаляются вместе с ним.",
    "Add from folder…": "Добавить из папки…",
    "Apply to group…": "Применить к группе…",
    "Install an unpacked extension into every profile in this group": "Установить распакованное расширение во все профили группы",
    "Remove from group…": "Убрать из группы…",
    "Remove an extension from every profile in this group": "Убрать расширение из всех профилей группы",
    "Loading…": "Загрузка…",
    "Launch log": "Журнал запуска",
    "Engine, command (proxy credentials elided), spawn pid, CDP timing and failures.": "Движок, команда (данные прокси скрыты), pid, тайминги CDP и ошибки.",
    "Show last 60 lines": "Показать последние 60 строк",
    "Danger zone": "Опасная зона",
    "Deleting removes the profile, its cookies and its browser data.": "Удаление стирает профиль, его cookies и данные браузера.",
    "Delete this profile": "Удалить этот профиль",
    "Ctrl/Shift-click to pick several": "Ctrl/Shift+клик — выбрать несколько",
    "Delete selected template": "Удалить выбранный шаблон",
    "Once": "Один раз",
    "Every 5 min": "Каждые 5 мин",
    "Every 15 min": "Каждые 15 мин",
    "Every 30 min": "Каждые 30 мин",
    "Every hour": "Каждый час",
    "Every 6 hours": "Каждые 6 часов",
    "Every day": "Каждый день",
    "No extensions installed.": "Расширения не установлены.",
    "Enter a URL": "Введите URL",
    /* actions / toasts / dialogs */
    "Starting browser…": "Запуск браузера…",
    "Launching…": "Запускается…",
    "Proxy is not answering": "Прокси не отвечает",
    "Launch anyway?": "Запустить всё равно?",
    "Launch anyway": "Всё равно запустить",
    "Stopped": "Остановлено",
    "Reading fingerprint from a headless session…": "Считывание отпечатка из headless-сеанса…",
    "Fingerprint read successfully.": "Отпечаток успешно считан.",
    "Reloading and comparing…": "Перезагрузка и сравнение…",
    "Stable across reload.": "Стабилен после перезагрузки.",
    "Fingerprint changed after reload!": "Отпечаток изменился после перезагрузки!",
    "Benchmarking cold and warm launch…": "Замер холодного и тёплого запуска…",
    "Cold start": "Холодный старт",
    "Warm start": "Тёплый старт",
    "CDP round-trip": "Задержка CDP",
    "New tab": "Новая вкладка",
    "Browser memory (tree)": "Память браузера (дерево)",
    "Launching an isolated session and probing it…": "Запуск изолированного сеанса и проверка…",
    "Passed": "Пройдено",
    "Warnings": "Предупреждения",
    "Failed": "Ошибка",
    "Checks": "Проверки",
    "All privacy checks passed": "Все проверки приватности пройдены",
    "Locale": "Локаль",
    "Canvas hash": "Хэш Canvas",
    "Audio hash": "Хэш аудио",
    "Cores / RAM": "Ядра / ОЗУ",
    "Cancel": "Отмена",
    "Delete this profile?": "Удалить этот профиль?",
    "Cookies and browser data are removed with it. This cannot be undone.": "Cookies и данные браузера будут удалены вместе с ним. Это необратимо.",
    "No template": "Без шаблона",
    "Template": "Шаблон",
    "Delete template?": "Удалить шаблон?",
    "Template deleted": "Шаблон удалён",
    "Name is required": "Требуется имя",
    "Profile created": "Профиль создан",
    "Paste a proxy": "Вставьте прокси",
    "Proxy updated — checking…": "Прокси обновлён — проверка…",
    "Checking…": "Проверка…",
    "Reloaded": "Обновлено",
    "Settings have unsaved edits": "Есть несохранённые изменения настроек",
    "Updating…": "Обновление…",
    "Engine is up to date": "Движок актуален",
    "Profile JSON copied": "JSON профиля скопирован",
    "Clipboard unavailable": "Буфер обмена недоступен",
    "Assign proxies by exit country": "Назначить прокси по стране выхода",
    "2-letter country code (US, DE…). Leave empty for any checked exit.": "Код страны из 2 букв (US, DE…). Пусто — любой проверенный выход.",
    "Assign": "Назначить",
    "Nothing was running": "Ничего не запущено",
    "Copy ID": "Копировать ID",
    "Is the backend responding?": "Бэкенд отвечает?",
    "Template saved": "Шаблон сохранён",
    "Saved": "Сохранено",
    "Save template": "Сохранить шаблон",
    "Reusable defaults for new profiles.": "Переиспользуемые настройки для новых профилей.",
    "Enter a secret or 'none'": "Введите секрет или 'none'",
    "TOTP updated": "TOTP обновлён",
    "Duplicated": "Дублировано",
    "Overrides applied": "Переопределения применены",
    "Nothing to apply": "Нечего применять",
    "Device surfaces back to seed": "Параметры устройства возвращены к сиду",
    "Removed": "Убрано",
    "Opened": "Открыто",
    "This profile has no group — set one first": "У профиля нет группы — сначала задайте её",
    "Name or slug of the extension to remove from every profile in this group.": "Имя или slug расширения, удаляемого из всех профилей группы.",
    "Pick a date and time": "Выберите дату и время",
    "Pick at least one profile": "Выберите хотя бы один профиль",
    "Task added": "Задача добавлена",
    "Enter the master password": "Введите мастер-пароль",
    "Settings saved": "Настройки сохранены",
    "Token copied": "Токен скопирован",
    "Press Ctrl+C to copy": "Нажмите Ctrl+C, чтобы скопировать",
    "Token rotated — applies immediately on the running API": "Токен перевыпущен — сразу применён на работающем API",
    "Vault unlocked": "Хранилище разблокировано",
    "Export bundle": "Экспорт пакета",
    "Include proxy passwords? A full backup contains credentials — keep it private. Safe export blanks passwords.": "Включить пароли прокси? Полная копия содержит учётные данные — держите её приватной. Безопасный экспорт скрывает пароли.",
    "Full backup": "Полная копия",
    "Safe export": "Безопасный экспорт",
    "Import bundle": "Импорт пакета",
    "Bundle JSON": "JSON пакета",
    "Backup all data": "Копия всех данных",
    "Restore backup": "Восстановление копии",
    "Replace matching profiles and config files? Keep existing adds only missing entries.": "Заменять совпадающие профили и файлы настроек? «Оставить существующие» добавит только отсутствующее.",
    "Replace matching": "Заменять совпадающие",
    "Keep existing": "Оставить существующие",
    "Import profiles/proxies": "Импорт профилей/прокси",
    "CSV or JSON": "CSV или JSON",
    "Cookie JSON": "JSON cookies",
    "Export cookies": "Экспорт cookies",
    "Import cookies": "Импорт cookies",
    "Choose an unpacked extension folder": "Выберите папку распакованного расширения",
    "Choose an extension for group": "Выберите расширение для группы",
    "Vault locked": "Хранилище заблокировано",
    "This catalog is encrypted with a master password. Enter it to unlock profiles for this run.": "Каталог зашифрован мастер-паролем. Введите его, чтобы разблокировать профили на этот сеанс.",
    "Unlock": "Разблокировать",
    "One per line:": "По одному в строке:",
    "or a full URL.": "или полный URL.",
    "Type": "Тип",
    "Auto (from address)": "Авто (по адресу)",
    "SOCKS5 (remote DNS)": "SOCKS5 (удалённый DNS)",
    "Address(es)": "Адрес(а)",
    "Label & group": "Метка и группа",
    "optional": "необязательно",
    "auto from host:port": "авто из host:port",
    "US residential": "US резидентные",
    "Add & check": "Добавить и проверить",
    "optional · empty = auto from name": "необязательно · пусто = авто по имени",
    "Device preset": "Пресет устройства",
    "Random": "Случайно",
    "Random device, timezone and noise": "Случайные устройство, часовой пояс и шум",
    "Auto (from name)": "Авто (из имени)",
    "Screen (WxH@dpr)": "Экран (ШxВ@dpr)",
    "Screen preset": "Пресет экрана",
    "Screen override": "Переопределение экрана",
    "Timezone preset": "Пресет часового пояса",
    "Timezone override": "Переопределение пояса",
    "e.g. Europe/Berlin": "напр. Europe/Berlin",
    "e.g. 1920x1080": "напр. 1920x1080",
    "e.g. 8": "напр. 8",
    "e.g. Google Inc. (Intel)|ANGLE (Intel, ...)": "напр. Google Inc. (Intel)|ANGLE (Intel, ...)",
    "Custom mix": "Своя комбинация",
    "CPU threads preset": "Пресет потоков CPU",
    "CPU threads override": "Переопределение потоков",
    "Memory preset": "Пресет памяти",
    "Memory override": "Переопределение памяти",
    "WebGL (vendor|renderer)": "WebGL (vendor|renderer)",
    "WebGL preset": "Пресет WebGL",
    "WebGL override": "Переопределение WebGL",
    "Auto (all surfaces)": "Авто (все поверхности)",
    "All surfaces": "Все поверхности",
    "Canvas + audio + WebGL": "Canvas + аудио + WebGL",
    "The whole fingerprint is derived from the name, so it is stable forever. Overrides below pin individual surfaces.": "Весь отпечаток выводится из имени и потому стабилен навсегда. Переопределения ниже закрепляют отдельные параметры.",
    "e.g. Facebook account 1": "напр. Facebook аккаунт 1",
    "How many": "Сколько",
    "1 profile": "1 профиль",
    "5 profiles": "5 профилей",
    "10 profiles": "10 профилей",
    "25 profiles": "25 профилей",
    "50 profiles": "50 профилей",
    "More than one makes “Name 1…N” in a batch; the proxy list rotates round-robin.": "Больше одного создаёт пакет «Имя 1…N»; список прокси назначается по кругу.",
    "Direct means the platform sees your real IP. A template prefills the fields below; explicit values here win.": "«Прямое» — платформа видит ваш реальный IP. Шаблон заполняет поля ниже; явные значения здесь приоритетнее.",
    "Marketing": "Маркетинг",
    "facebook, cold": "facebook, холодный",
    "login, 2FA backup codes…": "логин, резервные коды 2FA…",
    "Secret or otpauth:// URI": "Секрет или otpauth:// URI",
    "leave empty for none": "пусто — без 2FA",
    "Create profile": "Создать профиль",
    "Fingerprint overrides": "Переопределения отпечатка",
    "Delete": "Удалить",
    "Value": "Значение",
    "Error": "Ошибка",
    "New profile": "Новый профиль",
    "General": "Основные",
    "Advanced": "Дополнительно",
    "Profile": "Профиль",
    "Profile name": "Имя профиля",
    "Tags": "Теги",
    "Folder": "Папка",
    "Profile type": "Тип профиля",
    "None": "Нет",
    "Crypto": "Крипто",
    "OnlyFans · Soon": "OnlyFans · Скоро",
    "Start pages": "Стартовые страницы",
    "Proxy": "Прокси",
    "No proxy": "Без прокси",
    "New proxy": "Новый прокси",
    "Saved proxy": "Сохранённый прокси",
    "Select a saved proxy…": "Выберите сохранённый прокси…",
    "Open proxy manager": "Открыть менеджер прокси",
    "Selected proxy": "Выбранный прокси",
    "Copy proxy": "Копировать прокси",
    "Cookies": "Cookies",
    "Paste cookies JSON here or drop a file (array or {\"cookies\": [...]})": "Вставьте сюда JSON cookies или перетащите файл (массив или {\"cookies\": [...]})",
    "Seeded into the profile on first launch. Stored encrypted on disk and never shown back.": "Загружаются в профиль при первом запуске. Хранятся зашифрованными и больше не показываются.",
    "Operating system": "Операционная система",
    "Operating system & User-Agent": "ОС и User-Agent",
    "Always up to date": "Всегда актуальный",
    "Manual": "Вручную",
    "Auto": "Авто",
    "Real": "Реальный",
    "Noise": "Шум",
    "Disable UDP": "Отключить UDP",
    "Altered": "Изменённый",
    "On": "Вкл",
    "Protect": "Защита",
    "Default": "По умолчанию",
    "Main hardware parameters": "Основные параметры железа",
    "General parameters": "Общие параметры",
    "Additional hardware parameters": "Дополнительные параметры железа",
    "Screen and media settings": "Экран и медиаустройства",
    "Extra parameters": "Дополнительные параметры",
    "Vendor": "Производитель",
    "Renderer": "Рендерер",
    "Latitude": "Широта",
    "Longitude": "Долгота",
    "Audio inputs": "Аудиовходы",
    "Audio outputs": "Аудиовыходы",
    "Video inputs": "Видеовходы",
    "Note color:": "Цвет заметки:",
    "Do not track": "Не отслеживать",
    "Command line switches": "Ключи командной строки",
    "Hide profile name in browser": "Скрыть имя профиля в браузере",
    "Client Rects": "Client Rects",
    "Video stream & cookie spoofing": "Подмена видеопотока и cookie",
    "Substitute BP name and icon": "Подмена имени и иконки BP",
    "SUMMARY": "СВОДКА",
    "NEW FINGERPRINT": "НОВЫЙ ОТПЕЧАТОК",
    "Synchronize to cloud": "Синхронизация с облаком",
    "Save": "Сохранить",
    "Cancel": "Отмена",
    "Edit settings": "Настройки",
    "Copy Dolphin JSON": "Копировать Dolphin JSON",
    "Open full editor": "Полный редактор",
    "Dolphin JSON copied": "Dolphin JSON скопирован",
    "Fingerprint randomised": "Отпечаток обновлён",
    "Proxy copied": "Прокси скопирован",
    "Remove page": "Убрать страницу",
    "Leave empty to keep it, or paste a new secret / otpauth:// URI.": "Оставьте пустым, чтобы сохранить, или вставьте новый секрет / otpauth:// URI.",
    "Select a saved proxy or choose No proxy": "Выберите сохранённый прокси или «Без прокси»",
    "Enter a proxy URL or choose No proxy": "Введите URL прокси или выберите «Без прокси»",
    "Manual geolocation needs latitude and longitude": "Для ручной геолокации нужны широта и долгота",
    "Manual User-Agent cannot be empty": "Ручной User-Agent не может быть пустым",
    "CPU Architecture": "Архитектура CPU",
    /* privacy check labels (from core) */
    "User-Agent": "User-Agent",
    "navigator.webdriver": "navigator.webdriver",
    "navigator.platform": "navigator.platform",
    "Client Hints": "Client Hints",
    "Time zone": "Часовой пояс",
    "Locale / languages": "Локаль и языки",
    "window.chrome / plugins": "window.chrome / плагины",
    "Canvas (stability)": "Canvas (стабильность)",
    "WebRTC candidates": "WebRTC-кандидаты",
    "Injection active": "Инъекция активна",
    "Egress IP": "Выходной IP",
    "Accept-Language header": "Заголовок Accept-Language",
    "mediaDevices / voices": "mediaDevices / голоса",
  };

  // Interpolated strings. [enRegex, enReplacement, ruRegex, ruReplacement]
  const R = [
    [/^(\d+) selected$/, "$1 selected", /^Выбрано: (\d+)$/, "Выбрано: $1"],
    [/^Moved to (.+)$/, "Moved to $1", /^Перемещено в (.+)$/, "Перемещено в $1"],
    [/^Refresh \((\d+)s\)$/, "Refresh ($1s)", /^Обновить \((\d+) ?с\)$/, "Обновить ($1 с)"],
    [/^(\d+)\/5 on$/, "$1/5 on", /^вкл\. (\d+)\/5$/, "вкл. $1/5"],
    [/^Timezone (.+)$/, "Timezone $1", /^Часовой пояс (.+)$/, "Часовой пояс $1"],
    [/^Exit (.+) · (\d+) ms$/, "Exit $1 · $2 ms", /^Выход (.+) · (\d+) мс$/, "Выход $1 · $2 мс"],
    [/^(\d+) proxy added — checking…$/, "$1 proxy added — checking…", /^Прокси добавлен: (\d+) — проверка…$/, "Прокси добавлен: $1 — проверка…"],
    [/^(\d+)\/(\d+) proxies reachable$/, "$1/$2 proxies reachable", /^Доступно прокси: (\d+)\/(\d+)$/, "Доступно прокси: $1/$2"],
    [/^(\d+) profiles created$/, "$1 profiles created", /^Профилей создано: (\d+)$/, "Профилей создано: $1"],
    [/^(\d+) profiles created, (\d+) skipped$/, "$1 profiles created, $2 skipped", /^Профилей создано: (\d+), пропущено: (\d+)$/, "Профилей создано: $1, пропущено: $2"],
    [/^(\d+) profiles created, (\d+) failed: (.*)$/, "$1 profiles created, $2 failed: $3", /^Профилей создано: (\d+), ошибок: (\d+): (.*)$/, "Профилей создано: $1, ошибок: $2: $3"],
    [/^(\d+) profiles created, (\d+) skipped, (\d+) failed: (.*)$/, "$1 profiles created, $2 skipped, $3 failed: $4", /^Профилей создано: (\d+), пропущено: (\d+), ошибок: (\d+): (.*)$/, "Профилей создано: $1, пропущено: $2, ошибок: $3: $4"],
    [/^1 profile deleted$/, "1 profile deleted", /^Удалено профилей: 1$/, "Удалён 1 профиль"],
    [/^(\d+) profiles deleted$/, "$1 profiles deleted", /^Удалено профилей: (\d+)$/, "Удалено профилей: $1"],
    [/^Delete (\d+) profiles\?$/, "Delete $1 profiles?", /^Удалить профилей: (\d+)\?$/, "Удалить профилей: $1?"],
    [/^Started (\d+) profiles$/, "Started $1 profiles", /^Запущено профилей: (\d+)$/, "Запущено профилей: $1"],
    [/^Started (\d+), failed (\d+): (.*)$/, "Started $1, failed $2: $3", /^Запущено: (\d+), ошибок: (\d+): (.*)$/, "Запущено: $1, ошибок: $2: $3"],
    [/^Started (\d+), failed (\d+)$/, "Started $1, failed $2", /^Запущено: (\d+), ошибок: (\d+)$/, "Запущено: $1, ошибок: $2"],
    [/^Launching (\d+)…$/, "Launching $1…", /^Запуск профилей: (\d+)…$/, "Запуск профилей: $1…"],
    [/^Stopped (\d+)$/, "Stopped $1", /^Остановлено: (\d+)$/, "Остановлено: $1"],
    [/^Stopped (\d+) browsers$/, "Stopped $1 browsers", /^Остановлено браузеров: (\d+)$/, "Остановлено браузеров: $1"],
    [/^Tiled (\d+) windows$/, "Tiled $1 windows", /^Уложено плиткой: (\d+) окон$/, "Уложено плиткой: $1 окон"],
    [/^Tiled (\d+), (\d+) failed$/, "Tiled $1, $2 failed", /^Уложено плиткой: (\d+), ошибок: (\d+)$/, "Уложено плиткой: $1, ошибок: $2"],
    [/^Cascaded (\d+) windows$/, "Cascaded $1 windows", /^Каскадом: (\d+) окон$/, "Каскадом: $1 окон"],
    [/^Cascaded (\d+), (\d+) failed$/, "Cascaded $1, $2 failed", /^Каскадом: (\d+), ошибок: (\d+)$/, "Каскадом: $1, ошибок: $2"],
    [/^(\d+) failed: (.*)$/, "$1 failed: $2", /^Ошибок: (\d+): (.*)$/, "Ошибок: $1: $2"],
    [/^Assigned proxies to (\d+) profiles? in ([A-Z]{2})$/, "Assigned proxies to $1 profiles in $2", /^Прокси назначены: (\d+) профил\. \(([A-Z]{2})\)$/, "Прокси назначены: $1 профил. ($2)"],
    [/^Assigned proxies to (\d+) profiles?$/, "Assigned proxies to $1 profiles", /^Прокси назначены: (\d+) профил\.$/, "Прокси назначены: $1 профил."],
    [/^Imported (\d+), skipped (\d+)$/, "Imported $1, skipped $2", /^Импортировано: (\d+), пропущено: (\d+)$/, "Импортировано: $1, пропущено: $2"],
    [/^Bundle: (.*) \(with secrets\)$/, "Bundle: $1 (with secrets)", /^Пакет: (.*) \(с паролями\)$/, "Пакет: $1 (с паролями)"],
    [/^Bundle: (.*) \(passwords blanked\)$/, "Bundle: $1 (passwords blanked)", /^Пакет: (.*) \(пароли скрыты\)$/, "Пакет: $1 (пароли скрыты)"],
    [/^Backup: (\d+) profiles, (\d+) config files → (.*)$/, "Backup: $1 profiles, $2 config files → $3", /^Копия: профилей (\d+), файлов настроек (\d+) → (.*)$/, "Копия: профилей $1, файлов настроек $2 → $3"],
    [/^Restored: \+(\d+) added, (\d+) replaced, (\d+) skipped, (\d+) config files$/, "Restored: +$1 added, $2 replaced, $3 skipped, $4 config files", /^Восстановлено: \+(\d+) добавлено, (\d+) заменено, (\d+) пропущено, файлов настроек (\d+)$/, "Восстановлено: +$1 добавлено, $2 заменено, $3 пропущено, файлов настроек $4"],
    [/^Profiles \+(\d+)\/(\d+) skipped · proxies \+(\d+)\/(\d+) skipped$/, "Profiles +$1/$2 skipped · proxies +$3/$4 skipped", /^Профили: \+(\d+), пропущено (\d+) · прокси: \+(\d+), пропущено (\d+)$/, "Профили: +$1, пропущено $2 · прокси: +$3, пропущено $4"],
    [/^Profiles \+(\d+)\/(\d+) skipped · proxies \+(\d+)\/(\d+) skipped · (\d+) errors: (.*)$/, "Profiles +$1/$2 skipped · proxies +$3/$4 skipped · $5 errors: $6", /^Профили: \+(\d+), пропущено (\d+) · прокси: \+(\d+), пропущено (\d+) · ошибок (\d+): (.*)$/, "Профили: +$1, пропущено $2 · прокси: +$3, пропущено $4 · ошибок $5: $6"],
    [/^Master password enabled — (\d+) file\(s\) converted$/, "Master password enabled — $1 file(s) converted", /^Мастер-пароль включён — файлов преобразовано: (\d+)$/, "Мастер-пароль включён — файлов преобразовано: $1"],
    [/^Master password disabled — (\d+) file\(s\) converted$/, "Master password disabled — $1 file(s) converted", /^Мастер-пароль отключён — файлов преобразовано: (\d+)$/, "Мастер-пароль отключён — файлов преобразовано: $1"],
    [/^API on 127\.0\.0\.1:(\d+)$/, "API on 127.0.0.1:$1", /^API на 127\.0\.0\.1:(\d+)$/, "API на 127.0.0.1:$1"],
    [/^Fired (\d+) task\(s\)$/, "Fired $1 task(s)", /^Выполнено задач: (\d+)$/, "Выполнено задач: $1"],
    [/^(\d+) check\(s\) failed$/, "$1 check(s) failed", /^Проверок не пройдено: (\d+)$/, "Проверок не пройдено: $1"],
    [/^(\d+) warning\(s\)$/, "$1 warning(s)", /^Предупреждений: (\d+)$/, "Предупреждений: $1"],
    [/^Engine (.+) installed — next launch uses it$/, "Engine $1 installed — next launch uses it", /^Движок (.+) установлен — применится при следующем запуске$/, "Движок $1 установлен — применится при следующем запуске"],
    [/^Engine (.+) available but not installed$/, "Engine $1 available but not installed", /^Доступен движок (.+), но не установлен$/, "Доступен движок $1, но не установлен"],
    [/^v(.+) available$/, "v$1 available", /^Доступна версия (.+)$/, "Доступна версия $1"],
    [/^v(.+) is installed\. The new version starts in a moment…$/, "v$1 is installed. The new version starts in a moment…", /^Версия (.+) установлена\. Новая версия запустится через мгновение…$/, "Версия $1 установлена. Новая версия запустится через мгновение…"],
    [/^v(.+) is the latest version on GitHub\.$/, "v$1 is the latest version on GitHub.", /^v(.+) — последняя версия на GitHub\.$/, "v$1 — последняя версия на GitHub."],
    [/^What's new in v(.+) · (.+):$/, "What's new in v$1 · $2:", /^Что нового в v(.+) · (.+):$/, "Что нового в v$1 · $2:"],
    [/^What's new in v(.+):$/, "What's new in v$1:", /^Что нового в v(.+):$/, "Что нового в v$1:"],
    [/^Version (.+) is available$/, "Version $1 is available", /^Доступна версия (.+)$/, "Доступна версия $1"],
    [/^You are on the latest version \((.+)\)$/, "You are on the latest version ($1)", /^У вас последняя версия \((.+)\)$/, "У вас последняя версия ($1)"],
    [/^Version (.+) installed — restarting…$/, "Version $1 installed — restarting…", /^Версия (.+) установлена — перезапуск…$/, "Версия $1 установлена — перезапуск…"],
    [/^Update failed: (.+)$/, "Update failed: $1", /^Ошибка обновления: (.+)$/, "Ошибка обновления: $1"],
    [/^Check failed: (.+)$/, "Check failed: $1", /^Ошибка проверки: (.+)$/, "Ошибка проверки: $1"],
    [/^Update to v(.+)\?$/, "Update to v$1?", /^Обновить до v(.+)\?$/, "Обновить до v$1?"],
    [/^(\d+) running browser\(s\) will be closed to finish the update\. Profiles and settings are kept\.$/, "$1 running browser(s) will be closed to finish the update. Profiles and settings are kept.", /^Запущенных браузеров будет закрыто для завершения обновления: (\d+)\. Профили и настройки сохранятся\.$/, "Запущенных браузеров будет закрыто для завершения обновления: $1. Профили и настройки сохранятся."],
    [/^Copied (.+)$/, "Copied $1", /^Скопировано: (.+)$/, "Скопировано: $1"],
    [/^Saved (.+)$/, "Saved $1", /^Сохранено: (.+)$/, "Сохранено: $1"],
    [/^Imported (\d+) cookies$/, "Imported $1 cookies", /^Импортировано cookies: (\d+)$/, "Импортировано cookies: $1"],
    [/^Added (.+)$/, "Added $1", /^Добавлено: (.+)$/, "Добавлено: $1"],
    [/^(\d+) threads · ([\d.]+) GB$/, "$1 threads · $2 GB", /^(\d+) потоков · ([\d.]+) ГБ$/, "$1 потоков · $2 ГБ"],
    [/^⚠ (\d+) damaged profiles?:$/, "⚠ $1 damaged profiles:", /^⚠ Повреждённых профилей: (\d+):$/, "⚠ Повреждённых профилей: $1:"],
    [/^Select (.+)$/, "Select $1", /^Выбрать (.+)$/, "Выбрать $1"],
    [/^Choose an extension for group (.+)$/, "Choose an extension for group $1", /^Выберите расширение для группы (.+)$/, "Выберите расширение для группы $1"],
    [/^Remove extension from (.+)$/, "Remove extension from $1", /^Убрать расширение из (.+)$/, "Убрать расширение из $1"],
    [/^Applied to (\d+)\/(\d+) profiles in (.*)$/, "Applied to $1/$2 profiles in $3", /^Применено к (\d+)\/(\d+) профилям в (.*)$/, "Применено к $1/$2 профилям в $3"],
    [/^Removed from (\d+)\/(\d+) profiles in (.*)$/, "Removed from $1/$2 profiles in $3", /^Убрано из (\d+)\/(\d+) профилей в (.*)$/, "Убрано из $1/$2 профилей в $3"],
    [/^Removed from (\d+)\/(\d+) — (\d+) did not have it$/, "Removed from $1/$2 — $3 did not have it", /^Убрано из (\d+)\/(\d+) — у (\d+) не было$/, "Убрано из $1/$2 — у $3 не было"],
    [/^Running on :(\d+) · up (.+) · since (.+) · ready in (\d+) ms$/, "Running on :$1 · up $2 · since $3 · ready in $4 ms", /^Работает на :(\d+) · аптайм (.+) · с (.+) · готово за (\d+) мс$/, "Работает на :$1 · аптайм $2 · с $3 · готово за $4 мс"],
    [/^(.*) · live on :(\d+) · ready (.*) ms$/, "$1 · live on :$2 · ready $3 ms", /^(.*) · в эфире на :(\d+) · готово (.*) мс$/, "$1 · работает на :$2 · готово $3 мс"],
    [/^(\d+)x(\d+) @([\d.]+)x · (\d+) cores · (\d+) GB · (.+)$/, "$1x$2 @$3x · $4 cores · $5 GB · $6", /^(\d+)x(\d+) @([\d.]+)x · (\d+) яд\. · (\d+) ГБ · (.+)$/, "$1x$2 @$3x · $4 яд. · $5 ГБ · $6"],
    [/^on :(\d+)$/, "on :$1", /^вкл\. :(\d+)$/, "вкл. :$1"],
    [/^listening on 127\.0\.0\.1:(\d+) \(stop with the toggle\)$/, "listening on 127.0.0.1:$1 (stop with the toggle)", /^слушает на 127\.0\.0\.1:(\d+) \(остановка переключателем\)$/, "слушает на 127.0.0.1:$1 (остановка переключателем)"],
  ];

  const ATTRS = ["title", "placeholder", "aria-label"];
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "CODE"]);
  let lang = "en";
  // Original English values, remembered per node/attribute so switching back
  // to English restores them exactly instead of reverse-translating Russian.
  const origText = new WeakMap();
  const lastText = new WeakMap();
  const origAttr = new WeakMap();

  function toRu(text) {
    if (Object.prototype.hasOwnProperty.call(RU, text)) return RU[text];
    if (text.indexOf("\u00a0") >= 0) {
      const norm = text.replace(/\u00a0/g, " ");
      if (Object.prototype.hasOwnProperty.call(RU, norm)) return RU[norm];
    }
    for (let i = 0; i < R.length; i++) {
      if (R[i][0].test(text)) return text.replace(R[i][0], R[i][3]);
    }
    return null;
  }
  function translateText(node) {
    const raw = node.nodeValue;
    if (!raw || !raw.trim()) return;
    if (lang === "en") {
      // Restore the original English only when the current value is the one we
      // translated; a fresh app-written value becomes the new base.
      if (lastText.has(node) && raw === lastText.get(node) && origText.has(node)) {
        node.nodeValue = origText.get(node);
      } else {
        origText.set(node, raw);
      }
      lastText.delete(node);
      return;
    }
    const m = raw.match(/^(\s*)([\s\S]*?)(\s*)$/);
    if (!m) return;
    // If the app wrote a new English value since our last write, it is the new base.
    let base;
    if (lastText.has(node) && raw === lastText.get(node)) base = origText.get(node);
    else { base = raw; origText.set(node, raw); }
    const bm = base.match(/^(\s*)([\s\S]*?)(\s*)$/);
    const core = bm ? bm[2] : base;
    const out = toRu(core);
    if (out !== null) {
      const next = (m[1] || "") + out + (m[3] || "");
      if (next !== raw) node.nodeValue = next;
      lastText.set(node, next);
    }
  }
  function translateAttr(el, a) {
    if (!el.getAttribute) return;
    const v = el.getAttribute(a);
    if (!v) return;
    let store = origAttr.get(el);
    if (!store) { store = {}; origAttr.set(el, store); }
    if (lang === "en") {
      if (store[a + ":last"] !== undefined && v === store[a + ":last"] && store[a] !== undefined) {
        el.setAttribute(a, store[a]);
      } else {
        store[a] = v;
      }
      store[a + ":last"] = undefined;
      return;
    }
    // A value different from what we last wrote is a fresh app-set English value.
    const last = store[a + ":last"];
    let base;
    if (store[a] !== undefined && v === last) base = store[a];
    else { base = v; store[a] = v; }
    const out = toRu(base.trim());
    if (out !== null) {
      const next = base.replace(base.trim(), out);
      if (next !== v) el.setAttribute(a, next);
      store[a + ":last"] = next;
    } else {
      store[a + ":last"] = v;
    }
  }
  function translateTree(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateText(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 9 && root.nodeType !== 11) return;
    if (root.nodeType === 1) {
      if (SKIP.has(root.tagName)) return;
      for (const a of ATTRS) translateAttr(root, a);
    }
    for (let c = root.firstChild; c; c = c.nextSibling) {
      if (c.nodeType === 3) translateText(c);
      else if (c.nodeType === 1) translateTree(c);
    }
  }
  function setLang(l) {
    if (l !== "ru" && l !== "en") l = "en";
    lang = l;
    document.documentElement.lang = l;
  }
  function tr(s) {
    if (lang !== "ru") return String(s);
    const out = toRu(String(s));
    return out === null ? String(s) : out;
  }
  function init() {
    let saved = null;
    try { saved = localStorage.getItem("ad_lang"); } catch {}
    if (saved !== "ru" && saved !== "en") saved = (navigator.language || "en").toLowerCase().startsWith("ru") ? "ru" : "en";
    setLang(saved);
    translateTree(document.body);
    new MutationObserver((muts) => {
      for (const m of muts) {
        if (m.type === "childList") {
          for (const n of m.addedNodes) {
            if (n.nodeType === 3) translateText(n);
            else if (n.nodeType === 1) translateTree(n);
          }
        } else if (m.type === "attributes") {
          translateAttr(m.target, m.attributeName);
        }
      }
    }).observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ATTRS });
  }
  window.I18N = {
    tr, setLang, getLang: () => lang,
    choose(l) {
      if (l !== "ru" && l !== "en") return;
      setLang(l);
      try { localStorage.setItem("ad_lang", l); } catch {}
      translateTree(document.body);
    },
    init,
  };
  init();
})();
