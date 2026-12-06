# Отчёт по безопасности: Bank Microservice

**Документ:** Оценка угроз и рисков микросервиса переводов между счетами
**Роль:** In-house security specialist
**Автор:** Pavel Shcherbakov m25-545
**Дата:** 06.12.2026
**Версия:** 1.0

---

## 1. Введение и краткое описание системы

**Bank Microservice** — учебный микросервис, реализующий:
- перевод средств между счетами (`POST /transfer`);
- просмотр истории транзакций (`GET /transactions`).

**Стек:**
- **Backend:** Python 3.x, FastAPI 0.115, Uvicorn;
- **БД:** PostgreSQL 16 (asyncpg, пул соединений 1–5);
- **Кеш:** Redis 7 (хранение результатов `list_transactions`);
- **Оркестрация:** Docker Compose (сервисы `api`, `postgres`, `redis`).

**Аутентификация:** учебная заглушка — идентификатор пользователя берётся из HTTP-заголовка `X-User-Id` (`app/security.py`). В production-системе такой подход недопустим и является корневой причиной большинства критичных угроз в данной модели.

**Границы анализа:** анализируется код сервиса, конфигурация `docker-compose.yml` и модель данных. Внешние системы (банковский процессинг, IdP, WAF) не рассматриваются.

---

## 2. Архитектура и предположения

### 2.1. Компоненты системы

| ID | Тип | Название | Реализация |
|:--|:--|:--|:--|
| EE1 | Внешняя сущность | Клиент | HTTP-клиент (Postman/curl/браузер). Передаёт `X-User-Id` + JSON/query. |
| P1 | Процесс | FastAPI Router | `app/main.py`: эндпоинты `/transfer`, `/transactions`. |
| P2 | Процесс | Auth Layer | `app/security.py`: извлекает `user_id` из `X-User-Id`. |
| P3 | Процесс | CRUD / Business Logic | `app/crud.py`: `transfer`, `list_transactions`, `_must_own_account`. |
| DS1 | Хранилище | PostgreSQL | Таблицы `accounts`, `transactions` (`app/db.py`). |
| DS2 | Хранилище | Redis | Ключи `tx:{user_id}:{limit}:{search}`. |

**Границы доверия:**
- **TB1** — между клиентом и API (Internet → Backend).
- **TB2** — между API и хранилищами (Backend → Data layer).

### 2.2. Предположения

1. Внешний reverse-proxy / TLS-терминатор отсутствует — API доступен по HTTP.
2. Аутентификация реализована только на уровне приложения через `X-User-Id`; периметровой аутентификации (mTLS, API-gateway) нет.
3. `docker-compose.yml` описывает production-подобное окружение; порты 5432/6379 публикуются наружу (что является находкой, см. T7/T8/T10/T11).
4. Объём данных в `accounts` и `transactions` не ограничен; rate-limiting на уровне API отсутствует.

### 2.3. Data Flow Diagram

DFD построена в OWASP Threat Dragon; отчёт приложен отдельным файлом `threat-dragon-report.pdf` (Приложение А). Исходная модель — `bank-microservice-dfd.json` (Приложение В).

Краткое текстовое описание потоков данных:

| ID | Откуда → Куда | Что передаётся |
|:--|:--|:--|
| DF1 | EE1 → P1 | HTTP-запрос: `X-User-Id`, JSON (transfer) / query (list) |
| DF2 | P1 → EE1 | HTTP-ответ JSON |
| DF3 | P1 → P2 | Значение `X-User-Id` |
| DF4 | P2 → P1 | `user_id: int` / 401 / 400 |
| DF5 | P1 → P3 | `user_id` + бизнес-параметры |
| DF6 | P3 → DS1 | Параметризованные SQL-запросы |
| DF7 | DS1 → P3 | Строки результата |
| DF8 | P3 → DS2 | `GET`/`DELETE` по ключу кеша |
| DF9 | DS2 → P3 | Значение из кеша / null |
| DF10 | P3 → P1 | Результат бизнес-операции |

> Внутренние потоки DF2–DF10 не содержат отдельных STRIDE-угроз: специфические риски для них описаны на уровне взаимодействующих элементов DFD (процессов P1–P3 и хранилищ DS1–DS2). Это сделано для предотвращения дублирования угроз и сохранения фокуса на критических точках.

---

## 3. Модель угроз

### 3.1. Методология

Использована **STRIDE** (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege). Угрозы привязаны к элементам DFD и к конкретным строкам кода / конфигурации.

### 3.2. STRIDE-анализ

Выявлено **18 угроз**, покрывающих все 6 категорий STRIDE. Для каждого компонента (процессы P1–P3 и хранилища DS1–DS2) выявлено **минимум по 3 угрозы**, что соответствует требованиям чек-листа.

Сводка по категориям:

| Категория STRIDE | Кол-во угроз | Ключевые элементы DFD |
|:--|:--|:--|
| Spoofing | 2 (T1, T13) | P2, EE1→P1 |
| Tampering | 5 (T4, T7, T11, T12, T15) | P3, DS1, DS2, DF1/DF3, P2 |
| Repudiation | 2 (T6, T14) | P3, P1 |
| Information Disclosure | 5 (T2, T8, T9, T10, T16) | P3, DS1, P1, DS2, P2 |
| Denial of Service | 3 (T5, T17, T18) | P1, DS1, DS2 |
| Elevation of Privilege | 1 (T3) | P3 |

### 3.3. Таблица угроз

| # | Элемент DFD | Категория STRIDE | Угроза | Описание | CWE |
|:--|:--|:--|:--|:--|:--|
| T1 | P2: Auth | Spoofing | Идентичность из клиентского заголовка | `X-User-Id` принимается от клиента без подписи/JWT. Любой клиент выставляет `X-User-Id: 2` и действует от имени пользователя 2. | CWE-287 |
| T2 | P3: CRUD | Information Disclosure | IDOR: чтение истории любого пользователя | С подделанным `X-User-Id` клиент читает историю транзакций чужого пользователя через `GET /transactions`. | CWE-639 |
| T3 | P3: CRUD | Elevation of Privilege | Перевод с чужого счёта | С подделанным `X-User-Id` и известным `from_account_id` проверка `_must_own_account` пропускает операцию → перевод средств с чужого счёта. | CWE-639 |
| T4 | P3: CRUD | Tampering | Латентный SQL Injection | SQL собирается через `sql += f"..."`. В текущем коде интерполируется только целочисленный `{i}`, но паттерн хрупок. | CWE-89 |
| T5 | P1: FastAPI Router | Denial of Service | Отсутствие rate-limiting | На `/transfer` и `/transactions` нет throttling. Спам-запросы перегружают API и БД. | CWE-770 |
| T6 | P3: CRUD | Repudiation | Нет audit-trail инициатора | В таблице `transactions` нет `initiator_user_id`, IP, user-agent, request-id. Доказать авторство перевода невозможно. | CWE-778 |
| T7 | DS1: PostgreSQL | Tampering | Открытый порт + default creds | `docker-compose.yml`: порт 5432 наружу + `postgres/postgres`. Прямой доступ к БД снаружи. | CWE-798 |
| T8 | DS1: PostgreSQL | Information Disclosure | Массовая выгрузка БД | Тот же открытый порт 5432 позволяет выгрузить все данные. | CWE-200 |
| T9 | P1: FastAPI Router | Information Disclosure | Enumeration через разные ошибки | Разные сообщения (404 From not found / 403 Forbidden) позволяют перечислять `account_id`. | CWE-209 |
| T10 | DS2: Redis | Information Disclosure | Redis без auth наружу | `docker-compose.yml`: порт 6379 без `requirepass`/ACL. | CWE-306 |
| T11 | DS2: Redis | Tampering | Cache poisoning | Без аутентификации Redis атакующий пишет произвольные значения в ключи `tx:*`. | CWE-345 |
| T12 | DF1 / DF3 | Tampering | Подмена заголовка в транзите | `X-User-Id` передаётся без TLS. MITM может подменить заголовок. | CWE-319 |
| T13 | EE1 → P1 | Spoofing | Нет аутентификации клиента | Нет mTLS/API-key/OAuth2. Любой клиент может обращаться к API. | CWE-306 |
| T14 | P1: FastAPI Router | Repudiation | Отсутствие логирования запросов | API не логирует входящие запросы (IP, user_id, endpoint). Сложно расследовать инциденты. | CWE-778 |
| T15 | P2: Auth | Tampering | Обход парсинга целых чисел | `int()` не проверяет положительное значение. Отрицательный `X-User-Id` может обойти простые проверки в downstream. | CWE-20 |
| T16 | P2: Auth | Information Disclosure | Утечка информации об ошибках Auth | Разные ошибки (400 Invalid vs 401 Missing) раскрывают внутреннюю логику валидации. | CWE-209 |
| T17 | DS1: PostgreSQL | Denial of Service | Истощение пула соединений | `max_size=5` в `asyncpg`. Медленный запрос или утечка соединений вызовет DoS. | CWE-400 |
| T18 | DS2: Redis | Denial of Service | Истощение памяти (OOM) | Redis без `maxmemory` и eviction policy. Запись больших ключей переполнит RAM, уронив Redis. | CWE-400 |

### 3.4. Критичные угрозы и контрмеры

Отобраны три группы наиболее критичных угроз по критериям: импакт (ущерб от реализации), поверхность атаки (сколько эндпоинтов/компонентов затронуто), влияние на бизнес.

#### Группа 1: T1 + T2 + T3 — Broken Authentication / IDOR / Privilege Escalation

**Обоснование критичности:**
- **Импакт:** полный захват любого аккаунта — чтение истории и инициирование переводов.
- **Поверхность атаки:** 100% эндпоинтов (`/transfer`, `/transactions`).
- **Влияние на бизнес:** прямые финансовые потери, утечка ПДн, регуляторные штрафы (152-ФЗ, PCI DSS), репутационный ущерб.

**Контрмеры:**

| Тип | Уровень | Описание | Как снижает |
|:--|:--|:--|:--|
| Техническая | Код (P2) | Заменить `X-User-Id` на JWT с подписью (RS256/HS256) или OAuth2; `user_id` извлекать только из верифицированного токена. | Устраняет T1 → снимает T2 и T3 |
| Архитектурная | Инфраструктура | Вынести аутентификацию в отдельный слой / API-gateway. | Снижает поверхность атаки |
| Процессная | SDLC | Code review с чек-листом «identity never from client»; security-тесты на IDOR в CI. | Предотвращает регресс |

#### Группа 2: T7 + T8 + T10 + T11 — Небезопасная конфигурация хранилищ

**Обоснование критичности:**
- **Импакт:** полная компрометация БД и кеша.
- **Поверхность атаки:** порты 5432 и 6379, доступные из интернета.
- **Влияние на бизнес:** остановка сервиса, утечка всех транзакций, финансовый и репутационный ущерб.

**Контрмеры:**

| Тип | Уровень | Описание |
|:--|:--|:--|
| Архитектурная | Инфраструктура | Убрать `ports` для `postgres` и `redis` в `docker-compose.yml` — доступ только по внутренней сети Docker. |
| Техническая | Инфраструктура | Включить `requirepass`/ACL в Redis; TLS для PostgreSQL и Redis; секреты — через `.env`/Vault, не в compose. |
| Процессная | CI | IaC-сканер (trivy/checkov) на `docker-compose.yml` и манифесты. |

#### Группа 3: T4 + T6 + T9 — Слабые места в коде и наблюдаемости

**Обоснование критичности:**
- **Импакт:** при рефакторинге — реальная SQLi; сейчас — утечка метаданных и невозможность расследования инцидентов.
- **Поверхность атаки:** `crud.py`, `main.py`.
- **Влияние на бизнес:** операционные и комплаенс-риски (отсутствие аудита транзакций — нарушение банковских регламентов).

**Контрмеры:**

| Тип | Уровень | Описание |
|:--|:--|:--|
| Техническая | Код | Запретить f-строки в SQL через lint-правило (semgrep/bandit) в CI; использовать query builder / ORM. |
| Техническая | Код | Добавить audit-log: `initiator_user_id`, `request_id`, IP, user-agent в `transactions`. |
| Техническая | Код | Унифицировать ошибки: для чужих счетов возвращать `403 "Forbidden"` без указания причины; для несуществующих — общий `404 "Not found"`. |
| Процессная | SDLC | Ревью логирования и обработки ошибок в рамках threat modeling на каждом релизе. |

---

## 4. Процесс управления уязвимостями

### 4.1. SAST-сканирование (Semgrep)

#### 4.1.1. Сканирование готовыми правилами (`--config auto`)

**Команда:**

```bash
semgrep scan --config auto --json --output semgrep-results.json .
```

**Результат:** выполнено сканирование 17 файлов, применено 327 правил, найдено **6 находок** (все — Blocking).

| # | Файл | Правило Semgrep | CWE | Severity (сканер) | Триаж |
|:--|:--|:--|:--|:--|:--|
| F1 | `app/crud.py:66` | `python.lang.security.audit.sqli.asyncpg-sqli` | CWE-89 | High | Defense-in-depth |
| F2 | `app/crud.py:66` | `python.lang.security.audit.sqli.asyncpg-sqli` | CWE-89 | High | Defense-in-depth (дубль) |
| F3 | `docker-compose.yml:4` | `yaml.docker-compose.security.no-new-privileges` | CWE-250 | Medium | Подтверждает T7 |
| F4 | `docker-compose.yml:4` | `yaml.docker-compose.security.writable-filesystem-service` | CWE-732 | Medium | Подтверждает T7 |
| F5 | `docker-compose.yml:15` | `yaml.docker-compose.security.no-new-privileges` | CWE-250 | Medium | Подтверждает T10 |
| F6 | `docker-compose.yml:15` | `yaml.docker-compose.security.writable-filesystem-service` | CWE-732 | Medium | Подтверждает T10 |

**Триаж F1–F2 (SQL Injection).** Сканер прав: в `crud.py:66` SQL собирается динамически через f-строку:

```python
sql += f" AND CAST(t.id AS TEXT) ILIKE ${i}"   # {i} — int
params.append(f"%{search}%")                    # search — параметр $N
```

Сканер не различает, что интерполируется именно `int`, поэтому помечает Blocking. Ручной анализ показывает, что **эксплуатируемой SQLi в текущей версии нет** — пользовательский `search` передаётся через параметризованный placeholder `$N`. Однако паттерн **хрупок** и классифицируется как **defense-in-depth (Medium)**: любое изменение кода (подстановка `search` в f-строку) немедленно создаст реальную уязвимость. **Рекомендация:** рефакторинг на query builder/ORM и запрет f-строк в SQL через lint-правило в CI.

**Триаж F3–F6 (docker-compose).** Находки подтверждают угрозы T7 (DS1) и T10/T11 (DS2) из модели STRIDE: сервисы `postgres` и `redis` запущены с writable-файловой системой и без `no-new-privileges`, что расширяет поверхность атаки при компрометации контейнера. Контрмеры — см. §3.4 (Группа 2).

#### 4.1.2. Кастомное правило Semgrep (defense-in-depth)

Помимо готовых правил (`--config auto`), в проект добавлено кастомное правило `semgrep-custom-rules.yaml`, которое ловит сборку SQL через f-строку в asyncpg-запросах. Правило добавлено как **defense-in-depth**: оно страхует от регресса, если разработчик в будущем добавит пользовательский ввод в f-строку.

```yaml
rules:
  - id: sql-injection-fstring
    patterns:
      - pattern: |
          $SQL += f"..."
    message: >
      Potential SQL Injection via f-string. Ensure user input is passed via
      parameterized placeholders ($1, $2, ...), not interpolated.
    languages: [python]
    severity: ERROR
    metadata:
      category: security
      cwe: "CWE-89: SQL Injection"
```

**Команда:**

```bash
semgrep scan --config semgrep-custom-rules.yaml --json --output semgrep-custom-results.json .
```

**Результат:** правило находит `app/crud.py:66` (то же место, что и встроенное правило `asyncpg-sqli`), что подтверждает корректность ручной идентификации паттерна. Рекомендуется добавить это правило в CI, чтобы любое появление f-строк в SQL блокировало merge.

**Триаж:** находка классифицирована как defense-in-depth (Medium) — см. обоснование в §4.1.1 (F1–F2).

#### 4.1.3. Ручная находка IDOR (дополнение к SAST)

Semgrep не выявляет логические уязвимости авторизации. По результатам ручного анализа добавлена находка:

- **Название:** IDOR via client-controlled `X-User-Id`;
- **Файлы:** `app/security.py`, `app/crud.py`;
- **CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-287 (Improper Authentication);
- **Severity:** Critical;
- **Рекомендация:** JWT/OAuth2 + проверка `resource.owner_id == current_user.id` на каждом эндпоинте.

### 4.2. Workflow обработки уязвимости в DefectDojo (опционально)

Процесс управления уязвимостями выстроен на базе DefectDojo. Жизненный цикл уязвимости на примере находки SQL Injection (F1):

1. **Загрузка результатов сканирования.** Semgrep в CI сохраняет `semgrep-results.json`. В DefectDojo создается Engagement (тип: CI/CD, название: `Semgrep-Bank-Microservice`), через `Import Scan` загружается JSON. DefectDojo автоматически парсит находки и создает Findings.

2. **Триаж.** Security Engineer открывает Finding, проверяет контекст (код `crud.py:66`). Сканер присвоил High (Blocking). Специалист подтверждает уязвимость, но с учётом контекста (f-строка с `{i}`) понимает, что прямая эксплуатация затруднена. Severity меняется на **Medium** (Defense-in-depth). IDOR (T2/T3) не находится сканером — создаётся Finding вручную: `Title: IDOR via X-User-Id`, `Severity: Critical`, `CWE: 639`.

3. **Назначение ответственного.** Finding назначается на тимлида backend-разработки (Assignee). SLA: Critical — 24 часа; High — 72 часа; Medium — 7 дней.

4. **Изменение статусов.**
   - `Active` — уязвимость обнаружена и загружена;
   - `Verified` — триаж пройден, уязвимость подтверждена;
   - `In Progress` — разработчик взял задачу в работу;
   - `Resolved` — код исправлен (для SQLi — переход на ORM; для IDOR — внедрение JWT), Pull Request отправлен;
   - `Closed` — уязвимость закрыта (см. условия).

5. **Условия закрытия (Definition of Done).**
   - Код исправлен и смержен в основную ветку (`main`);
   - Проведено повторное сканирование (или ревью кода), которое подтверждает отсутствие уязвимости (Semgrep больше не выдаёт Finding, IDOR не воспроизводится);
   - (Опционально) Добавлен unit-тест, проверяющий авторизацию (например, `test_get_transactions_forbidden_for_other_user`).

---

## 5. Выводы и рекомендации

### 5.1. Общий вывод

Микросервис реализует требуемую бизнес-функциональность, но **не готов к production-эксплуатации** с точки зрения безопасности. Корневая проблема — учебная аутентификация через `X-User-Id` (T1), которая каскадно порождает IDOR (T2) и privilege escalation (T3). Дополнительно критичны небезопасные настройки инфраструктуры (`docker-compose.yml`) и отсутствие audit-trail.

### 5.2. Приоритизированные рекомендации

| Приоритет | Меры | Связанные угрозы |
|:--|:--|:--|
| **P0 (немедленно)** | Заменить `X-User-Id` на JWT/OAuth2; извлекать `user_id` только из верифицированного токена. | T1, T2, T3 |
| **P0** | Убрать публикацию портов `5432`/`6379` в `docker-compose.yml`; вынести секреты в `.env`/Vault. | T7, T8, T10, T11 |
| **P1 (в ближайшем релизе)** | Rate-limiting на `/transfer` и `/transactions`; унифицировать сообщения об ошибках. | T5, T9 |
| **P1** | Audit-log: `initiator_user_id`, `request_id`, IP, user-agent. | T6, T14 |
| **P2 (технический долг)** | Рефакторинг SQL: query builder / ORM; lint-правило «no f-string in SQL». | T4 |
| **P2** | TLS-терминатор (nginx/traefik) перед API. | T12, T13 |
| **P2** | Настроить `maxmemory` для Redis и timeouts для PostgreSQL. | T17, T18 |
| **P2** | SAST (Semgrep) и IaC-сканер (trivy/checkov) в CI. | Все |

### 5.3. Дополнительные (не-security) находки

Выявлены дефекты, влияющие на корректность и поддерживаемость:

1. **Рассогласование имён в `main.py`:** импорты `from app.security import user_id`, `from app.schemas import TransferIn, TxOut` не соответствуют определениям в `security.py` (`get_current_user_id`) и `schemas.py` (`TransferRequest`, `TransactionOut`). Сервис не запустится без правок.
2. **Баг кеша в `list_transactions`:** `if cached: return []` — при попадании в кеш возвращается пустой список вместо данных.
3. **Неверная инвалидация кеша в `transfer`:** `await r.delete(f"tx:{user_id}")` не совпадает с фактическим ключом `tx:{user_id}:{limit}:{search}` — кеш не инвалидируется.
4. **`list_transactions` не показывает входящие переводы:** JOIN только по `from_account_id`.

Рекомендуется зафиксировать эти дефекты отдельными тикетами (не в рамках security-оценки) и покрыть unit-тестами.

---

## Приложения

- **Приложение А.** Отчёт OWASP Threat Dragon: `threat-dragon-report.pdf`
- **Приложение Б.** Результаты Semgrep (`--config auto`, JSON): `semgrep-results.json`
- **Приложение В.** Исходная модель Threat Dragon: `bank-microservice-dfd.json`
- **Приложение Г.** Кастомное правило Semgrep для детекции SQLi-паттернов: `custom-rules.yaml`
- **Приложение Д.** Результаты сканирования кастомным правилом (JSON): `semgrep-custom-results.json`