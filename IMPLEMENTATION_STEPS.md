# Пошаговый план реализации утилиты list_emails_metadata

## Шаг 1: Подготовка моделей данных

### 1.1. Добавить новые модели в models.py

```python
# Добавить в конец файла models.py

class EmailMetadata(BaseModel):
    """Модель метаданных письма без содержимого тела."""
    uid: str
    subject: str
    sender: str
    recipients: list[str] = Field(default_factory=list)
    date: datetime
    flags: list[str] = Field(default_factory=list)
    is_read: bool = False
    is_flagged: bool = False
    is_answered: bool = False
    has_attachments: bool = False
    size: int | None = Field(default=None, description="Размер письма в байтах")

    @classmethod
    def from_email_headers(cls, email_headers: dict[str, Any], uid: str, flags: list[str] = None) -> "EmailMetadata":
        """Создать метаданные из заголовков письма."""
        flags = flags or []

        # Извлечение получателей из заголовков
        recipients = []
        for header in ["To", "Cc", "Bcc"]:
            if header in email_headers:
                recipients.extend(cls._parse_addresses(email_headers[header]))

        return cls(
            uid=uid,
            subject=email_headers.get("Subject", ""),
            sender=email_headers.get("From", ""),
            recipients=recipients,
            date=cls._parse_date(email_headers.get("Date", "")),
            flags=flags,
            is_read="Seen" in flags,
            is_flagged="Flagged" in flags,
            is_answered="Answered" in flags,
            has_attachments=cls._has_attachments(email_headers),
            size=email_headers.get("size")  # Будет установлено позже
        )

    @staticmethod
    def _parse_addresses(address_header: str) -> list[str]:
        """Парсинг адресов из заголовка."""
        # Упрощенный парсинг - можно улучшить
        if not address_header:
            return []
        return [addr.strip() for addr in address_header.split(",") if "@" in addr]

    @staticmethod
    def _parse_date(date_str: str) -> datetime:
        """Парсинг даты из заголовка."""
        try:
            date_tuple = email.utils.parsedate_tz(date_str)
            return datetime.fromtimestamp(email.utils.mktime_tz(date_tuple)) if date_tuple else datetime.now()
        except Exception:
            return datetime.now()

    @staticmethod
    def _has_attachments(headers: dict[str, Any]) -> bool:
        """Проверка наличия вложений по заголовкам."""
        content_type = headers.get("Content-Type", "").lower()
        return "multipart/mixed" in content_type or "attachment" in content_type


class EmailMetadataPageResponse(BaseModel):
    """Ответ с пагинированными метаданными писем."""
    page: int
    page_size: int
    before: datetime | None = None
    since: datetime | None = None
    subject: str | None = None
    from_address: str | None = None
    to_address: str | None = None
    emails: list[EmailMetadata] = Field(default_factory=list)
    total: int
```

## Шаг 2: Реализация в EmailClient

### 2.1. Добавить метод в EmailClient (classic.py)

```python
# Добавить в класс EmailClient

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
    """Получить поток метаданных писем без содержимого тела."""
    effective_folder = folder or "INBOX"

    async with self.imap_connection(select_folder=effective_folder) as imap:
        search_criteria = self._build_search_criteria(
            before, since, subject, None, None, from_address, to_address, unread_only, flagged_only
        )

        # Поиск сообщений
        response, messages = await imap.uid_search(*search_criteria)

        if response and hasattr(response, "result") and response.result != "OK":
            logger.error(f"IMAP search failed: {response.result}")
            return

        if not messages or not messages[0]:
            return

        message_ids = messages[0].split()

        if order == "desc":
            message_ids.reverse()

        start = (page - 1) * page_size
        end = start + page_size

        # Получение метаданных для каждого письма
        for message_id in message_ids[start:end]:
            try:
                message_id_str = message_id.decode("utf-8") if isinstance(message_id, bytes) else str(message_id)
                metadata = await self._get_email_metadata(imap, message_id_str)
                if metadata:
                    yield metadata
            except Exception as e:
                logger.error(f"Error processing email {message_id}: {e!s}")

async def _get_email_metadata(self, imap, uid: str) -> EmailMetadata | None:
    """Получить метаданные письма по UID."""
    try:
        # Получить заголовки и флаги
        response = await imap.uid("fetch", uid, "(BODY.PEEK[HEADER] FLAGS RFC822.SIZE)")

        if response and response.result == "OK" and response.lines:
            headers = {}
            flags = []
            size = None

            # Парсинг ответа IMAP
            for line in response.lines:
                if isinstance(line, bytes):
                    line_str = line.decode("utf-8", errors="ignore")

                    # Парсинг флагов
                    if "FLAGS" in line_str:
                        flags_match = re.search(r"FLAGS\s*\(([^)]*)\)", line_str)
                        if flags_match:
                            flags_str = flags_match.group(1)
                            flags = [flag.strip().replace("\\", "") for flag in flags_str.split() if flag.strip()]

                    # Парсинг размера
                    elif "RFC822.SIZE" in line_str:
                        size_match = re.search(r"RFC822\.SIZE\s+(\d+)", line_str)
                        if size_match:
                            size = int(size_match.group(1))

                    # Парсинг заголовков
                    elif line_str.strip() and ":" in line_str:
                        # Это заголовок
                        if line_str.startswith("*"):
                            continue  # Пропустить служебные строки

                        header_parts = line_str.split(":", 1)
                        if len(header_parts) == 2:
                            header_name = header_parts[0].strip()
                            header_value = header_parts[1].strip()
                            headers[header_name] = header_value

            # Добавить размер в заголовки
            if size is not None:
                headers["size"] = size

            return EmailMetadata.from_email_headers(headers, uid, flags)

    except Exception as e:
        logger.error(f"Error fetching metadata for UID {uid}: {e!s}")

    return None
```

## Шаг 3: Реализация в ClassicEmailHandler

### 3.1. Добавить метод в ClassicEmailHandler

```python
# Добавить в класс ClassicEmailHandler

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
    """Получить метаданные писем с пагинацией."""
    emails = []

    async for email_metadata in self.incoming_client.get_emails_metadata_stream(
        page,
        page_size,
        before,
        since,
        subject,
        from_address,
        to_address,
        order,
        unread_only,
        flagged_only,
        folder,
    ):
        emails.append(email_metadata)

    # Получить общее количество
    total = await self.incoming_client.get_email_count(
        before, since, subject, None, None, from_address, to_address, unread_only, flagged_only, folder
    )

    return EmailMetadataPageResponse(
        page=page,
        page_size=page_size,
        before=before,
        since=since,
        subject=subject,
        from_address=from_address,
        to_address=to_address,
        emails=emails,
        total=total,
    )
```

## Шаг 4: Добавление MCP-утилиты

### 4.1. Добавить утилиту в app.py

```python
# Добавить импорт новых моделей
from mcp_email_server.emails.models import EmailMetadata, EmailMetadataPageResponse

# Добавить новую утилиту
@mcp.tool(description="Получить список писем с метаданными без содержимого тела для уменьшения использования контекста")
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
    """
    Получить список писем с базовыми метаданными без содержимого тела.

    Эта утилита возвращает только метаданные (тема, отправитель, дата, флаги и т.д.)
    без содержимого тела письма, что значительно уменьшает использование контекста
    при работе с большими объемами писем.
    """
    handler = dispatch_handler(account_name)

    return await handler.get_emails_metadata(
        page=page,
        page_size=page_size,
        before=before,
        since=since,
        subject=subject,
        from_address=from_address,
        to_address=to_address,
        order=order,
        unread_only=unread_only,
        flagged_only=flagged_only,
        folder=folder,
    )
```

## Шаг 5: Тестирование

### 5.1. Создать тесты

Создать файл `tests/test_email_metadata.py` с комплексными тестами.

### 5.2. Запустить тесты

```bash
uv run pytest tests/test_email_metadata.py -v
uv run pytest tests/ -v  # Все тесты
```

## Шаг 6: Проверка и документация

### 6.1. Проверить работу утилиты

```bash
uv run python -m mcp_email_server.cli
# Проверить доступность новой утилиты
```

### 6.2. Обновить документацию

Добавить описание новой утилиты в `README.md` и другую документацию.

## Порядок выполнения

1. ✅ Шаг 1: Модели данных
2. ⬜ Шаг 2: EmailClient реализация
3. ⬜ Шаг 3: ClassicEmailHandler
4. ⬜ Шаг 4: MCP-утилита
5. ⬜ Шаг 5: Тестирование
6. ⬜ Шаг 6: Документация

## Важные замечания

- **Импорты**: убедиться, что все импорты корректны
- **Обработка ошибок**: добавить надежную обработку ошибок парсинга
- **Производительность**: оптимизировать запросы к IMAP
- **Совместимость**: протестировать на разных IMAP серверах

Этот план обеспечит поэтапную реализацию утилиты с минимальным риском и максимальным качеством кода.
