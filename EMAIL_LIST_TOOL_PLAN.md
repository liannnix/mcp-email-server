# План разработки: Утилита для получения списка писем с метаданными

## Требования

### Цель

Создать новую MCP-утилиту, которая возвращает список писем с базовыми метаданными без содержимого тела письма, чтобы уменьшить использование контекста в агентах при работе с большими объемами писем.

### Функциональные требования

1. **Поиск по фильтрам**: поддержка всех существующих фильтров как в `page_email`
2. **Папки**: возможность указать конкретную папку для поиска
3. **Метаданные**: возвращать только базовые метаданные без тела письма
4. **Пагинация**: поддержка пагинации как в существующей функции
5. **Сортировка**: поддержка сортировки по дате

### Метаданные для возврата

- UID письма
- Тема (subject)
- Отправитель (from)
- Получатель (to, cc, bcc - если доступно)
- Дата отправки
- Флаги (flags)
- Статусы: прочитано, отмечено, отвечено
- Наличие вложений
- Размер письма (если доступно)

## Технический план

### 1. Новая модель данных

Создать новую Pydantic модель для метаданных письма:

```python
class EmailMetadata(BaseModel):
    uid: str
    subject: str
    sender: str
    recipients: list[str]  # to, cc, bcc если доступно
    date: datetime
    flags: list[str]
    is_read: bool
    is_flagged: bool
    is_answered: bool
    has_attachments: bool
    size: int | None = None  # размер в байтах
```

### 2. Новый метод в EmailClient

Добавить метод в `EmailClient` для получения только метаданных:

```python
async def get_emails_metadata_stream(
    self,
    page: int = 1,
    page_size: int = 10,
    before: datetime | None = None,
    since: datetime | None = None,
    subject: str | None = None,
    from_address: str | None = None,
    to_address: str | None = None,
    order: str = "desc",
    unread_only: bool = False,
    flagged_only: bool = False,
    folder: str | None = None,
) -> AsyncGenerator[EmailMetadata, None]:
```

### 3. Новый метод в ClassicEmailHandler

Добавить соответствующий метод в обработчик:

```python
async def get_emails_metadata(
    self,
    page: int = 1,
    page_size: int = 10,
    before: datetime | None = None,
    since: datetime | None = None,
    subject: str | None = None,
    from_address: str | None = None,
    to_address: str | None = None,
    order: str = "desc",
    unread_only: bool = False,
    flagged_only: bool = False,
    folder: str | None = None,
) -> EmailMetadataPageResponse:
```

### 4. Новая модель ответа для пагинации

Создать модель для ответа с метаданными:

```python
class EmailMetadataPageResponse(BaseModel):
    page: int
    page_size: int
    before: datetime | None
    since: datetime | None
    subject: str | None
    from_address: str | None
    to_address: str | None
    emails: list[EmailMetadata]
    total: int
```

### 5. Новая MCP-утилита

Добавить новую утилиту в `app.py`:

```python
@mcp.tool(description="Получить список писем с метаданными без содержимого тела")
async def list_emails_metadata(
    account_name: Annotated[str, Field(description="Название email аккаунта")],
    page: Annotated[int, Field(default=1, description="Номер страницы (начинается с 1)")] = 1,
    page_size: Annotated[int, Field(default=10, description="Количество писем на странице")] = 10,
    before: Annotated[datetime | None, Field(default=None, description="Письма до этой даты (UTC)")] = None,
    since: Annotated[datetime | None, Field(default=None, description="Письма после этой даты (UTC)")] = None,
    subject: Annotated[str | None, Field(default=None, description="Фильтр по теме письма")] = None,
    from_address: Annotated[str | None, Field(default=None, description="Фильтр по отправителю")] = None,
    to_address: Annotated[str | None, Field(default=None, description="Фильтр по получателю")] = None,
    order: Annotated[Literal["asc", "desc"], Field(default="desc", description="Сортировка по дате")] = "desc",
    unread_only: Annotated[bool, Field(default=False, description="Только непрочитанные письма")] = False,
    flagged_only: Annotated[bool, Field(default=False, description="Только отмеченные письма")] = False,
    folder: Annotated[str | None, Field(default=None, description="Папка для поиска")] = None,
) -> EmailMetadataPageResponse:
```

## Пошаговый план реализации

### Шаг 1: Создание моделей данных

1. Добавить `EmailMetadata` в `models.py`
2. Добавить `EmailMetadataPageResponse` в `models.py`

### Шаг 2: Реализация в EmailClient

1. Добавить метод `get_emails_metadata_stream` в `EmailClient`
2. Реализовать эффективное получение только заголовков писем
3. Добавить парсинг получателей (to, cc, bcc)
4. Добавить получение размера письма если доступно

### Шаг 3: Реализация в ClassicEmailHandler

1. Добавить метод `get_emails_metadata`
2. Реализовать пагинацию и подсчет общего количества

### Шаг 4: Добавление MCP-утилиты

1. Добавить новую утилиту в `app.py`
2. Настроить аннотации и документацию

### Шаг 5: Тестирование

1. Создать unit-тесты для новой функциональности
2. Протестировать все варианты фильтрации
3. Проверить работу с папками
4. Убедиться в корректности метаданных

### Шаг 6: Документация

1. Обновить документацию по новому инструменту
2. Добавить примеры использования

## Технические детали реализации

### Оптимизация получения метаданных

Использовать IMAP команды для получения только заголовков:

- `BODY.PEEK[HEADER]` для получения заголовков
- `RFC822.SIZE` для получения размера
- `FLAGS` для получения флагов

### Парсинг получателей

Из заголовков письма извлекать:

- `To:` - основные получатели
- `Cc:` - копии
- `Bcc:` - скрытые копии (обычно не доступны)

### Обработка ошибок

- Обработка отсутствия определенных заголовков
- Fallback на значения по умолчанию
- Логирование проблем с парсингом

## Тестирование

### Unit-тесты

1. Тестирование парсинга заголовков
2. Тестирование фильтрации
3. Тестирование пагинации
4. Тестирование работы с папками

### Интеграционные тесты

1. Тестирование с реальным IMAP сервером
2. Проверка всех вариантов фильтров
3. Проверка корректности возвращаемых данных

### Тестовые сценарии

- Получение списка всех писем
- Фильтрация по отправителю
- Фильтрация по теме
- Работа с непрочитанными письмами
- Работа с отмеченными письмами
- Поиск в конкретной папке
- Пагинация и сортировка

## Ожидаемые преимущества

1. **Уменьшение использования контекста**: на 60-80% меньше данных передается
2. **Быстродействие**: быстрее получение данных без парсинга тела
3. **Масштабируемость**: возможность работать с тысячами писем
4. **Совместимость**: полная совместимость с существующими фильтрами

## Временные оценки

- Разработка: 2-3 дня
- Тестирование: 1-2 дня
- Документация: 0.5 дня

## Риски и mitigation

1. **Проблемы с парсингом заголовков**: добавить robust парсинг с fallback
2. **Несовместимость IMAP серверов**: тестирование на разных серверах
3. **Производительность при больших объемах**: оптимизация запросов

Этот план обеспечит создание эффективной утилиты для работы с метаданными писем, которая значительно уменьшит нагрузку на контекст агентов при работе с большими объемами email данных.
