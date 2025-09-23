# MCP Email Server - Development Guide

## Project Structure Overview

```
mcp-email-server/
├── mcp_email_server/      # Основной код сервера
│   ├── app.py            # Основное приложение (MCP ресурсы и инструменты)
│   ├── cli.py            # CLI интерфейс (Typer команды)
│   ├── config.py         # Конфигурация (Pydantic модели)
│   ├── log.py            # Логирование
│   ├── ui.py             # UI компоненты
│   ├── emails/           # Модули работы с email
│   │   ├── __init__.py   # Абстрактный класс EmailHandler
│   │   ├── classic.py    # Классический обработчик
│   │   ├── dispatcher.py # Диспетчер
│   │   ├── models.py     # Модели данных
│   │   ├── parallel.py   # Параллельная обработка
│   │   ├── pool/         # Пул соединений
│   │   └── provider/     # Провайдеры
│   ├── utils/            # Утилиты
│   ├── tools/            # MCP инструменты
│   └── config_perf/      # Конфигурация производительности
├── tests/                # Тесты
├── docs/                 # Документация
├── .github/              # GitHub Actions
└── Конфигурационные файлы
```

## Key Components

### Core Modules:

- **app.py** - MCP ресурсы и инструменты для работы с email
- **cli.py** - CLI интерфейс с командами accounts, folders, metadata, emails, search
- **config.py** - Pydantic модели для конфигурации (EmailSettings, ProviderSettings, Settings)

### Email Processing:

- **EmailHandler** (абстрактный класс) - 12 async методов для работы с email
- **EmailClient** - Классическая реализация IMAP клиента
- **IMAPConnectionPool** - Пул соединений для оптимизации
- **ParallelFolderProcessor** - Параллельная обработка папок

### Utilities:

- **html_converter.py** - Конвертация HTML в Markdown и извлечение текста
- **PerformanceConfig** - Конфигурация производительности

## Build/Test/Lint Commands

**Important: All commands should be run using uv**

- `uv run make install` - Install dependencies and pre-commit hooks
- `uv run make check` - Run linting and code quality checks
- `uv run make test` - Run all tests with coverage
- `uv run python -m pytest tests/test_file.py::test_function` - Run specific test
- `uv run ruff check . --fix` - Auto-fix linting issues
- `uv run ruff format .` - Format code

## Performance Optimization

### Folder Listing Optimization

**Problem**: The `folders` command was taking 27+ seconds due to sequential IMAP STATUS requests.

**Solution**: Parallel processing with limited concurrency (10 connections max).

**Performance Results**:

- **Without statistics**: ~1 second (was ~27 seconds) - **27x faster**
- **With statistics**: ~9 seconds (was ~27 seconds) - **3x faster**

**Usage**:

- `mcp-email-server folders -a account_name --no-stats` - Fast folder list without message counts
- `mcp-email-server folders -a account_name --stats` - Full folder list with statistics (default)

### All-Folders Operations Optimization

**Problem**: Functions working across all folders (count, streaming) were using sequential processing.

**Solution**: Parallel processing applied to:

- `get_email_count()` for all folders
- `_stream_emails_from_all_folders()`
- `get_emails_all_folders()` (already optimized)
- `get_emails_metadata_all_folders()` (already optimized)

**Performance Results**:

- **Email count across all folders**: ~7 seconds (was ~35 seconds) - **5x faster**
- **Streaming from all folders**: Significant improvement for large datasets

### Parallel Processing Architecture

**Components**:

- `ParallelFolderProcessor` - Generic parallel processor with concurrency limits
- `IMAPConnectionPool` - Connection pooling for IMAP operations
- `PerformanceConfig` - Configurable performance parameters

**Concurrency Limits**:

- Default: 10 concurrent folder operations
- Configurable via `PerformanceConfig.max_concurrent_folders`
- Prevents server overload while maximizing performance

## Code Style Guidelines

### Naming Conventions

- **snake_case** for variables, functions, methods
- **PascalCase** for classes and types
- **UPPER_SNAKE_CASE** for constants

### Imports Order

1. Standard library imports
2. Third-party imports
3. Local imports
4. Type checking imports in `TYPE_CHECKING` blocks

### Type Annotations

- Use comprehensive type hints throughout
- Prefer Union types over Optional where appropriate
- Use Literal types for string enums
- Annotate async functions with proper return types

### Error Handling

- Use specific exception types in try/except blocks
- Log errors with descriptive context using loguru
- Include proper cleanup in finally blocks
- Use Pydantic for data validation

### Formatting

- Line length: 120 characters
- Use ruff for linting and formatting
- Follow pre-commit hooks configuration

### Async Patterns

- Use async/await for all I/O operations
- Properly type async generators and coroutines
- Handle connection cleanup in context managers

### Testing

- Use pytest with asyncio support
- Follow existing test patterns in tests/ directory
- Include proper fixtures and mocks

### Configuration

- Store config in TOML format
- Use environment variables with sensible defaults
- Follow Pydantic settings patterns

## Function and Class Summary

### Total: 34 functions and 12 classes with methods

**Key Functions:**

- MCP tools: page_email, send_email, list_email_folders, move_emails_to_folder
- CLI commands: accounts, folders, metadata, emails, search, test
- Utilities: html_to_markdown, extract_plain_text_part, get_settings

**Key Classes:**

- EmailHandler (abstract) - Основной интерфейс обработки email
- EmailClient - Классическая IMAP реализация
- ClassicEmailHandler - Конкретная реализация обработчика
- IMAPConnectionPool - Пул IMAP соединений
- ParallelFolderProcessor - Параллельная обработка
- Pydantic models: EmailSettings, ProviderSettings, Settings

## Architecture Features

- **Asynchronous** - Все I/O операции используют async/await
- **Connection Pooling** - Оптимизация IMAP подключений
- **Parallel Processing** - Обработка multiple folders concurrently
- **MCP Protocol** - Интеграция с Model Context Protocol
- **Pydantic Validation** - Строгая валидация конфигурации
- **Type Safety** - Полная типизация всех компонентов
