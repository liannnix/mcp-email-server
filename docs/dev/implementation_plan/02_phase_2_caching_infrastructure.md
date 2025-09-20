# Этап 2: Инфраструктура кэширования (Дни 4-7)

## Цели этапа
- Создание системы кэширования метаданных
- Реализация инкрементальной синхронизации
- Подготовка полнотекстового поиска
- Интеграция с основной системой

## Задачи

### День 4: Проектирование и схемы

#### 4.1. Дизайн базы данных
```bash
# Создать модуль кэширования
mkdir -p mcp_email_server/emails/cache
touch mcp_email_server/emails/cache/__init__.py
touch mcp_email_server/emails/cache/models.py
touch mcp_email_server/emails/cache/schema.sql
```

#### 4.2. Модели данных
- SQLite схема для метаданных
- Таблица состояния синхронизации
- Индексы для быстрого поиска

#### 4.3. Интерфейсы кэша
- CRUD операции для метаданных
- Методы поиска и фильтрации
- Управление состоянием

### День 5: Реализация ядра кэша

#### 5.1. Cache Manager
```bash
# Основной класс кэша
touch mcp_email_server/emails/cache/manager.py
```

#### 5.2. SQLite интеграция
- Подключение к базе данных
- Миграции схемы
- Оптимизация запросов

#### 5.3. Сериализация данных
- JSON для сложных структур
- Эффективное хранение метаданных
- Поддержка обновлений

### День 6: Синхронизация и валидация

#### 6.1. Механизм синхронизации
- Проверка UIDVALIDITY
- Инкрементальные обновления
- Полная пересинхронизация

#### 6.2. Валидация данных
- Проверка целостности кэша
- Восстановление при ошибках
- Мониторинг актуальности

#### 6.3. Фоновые задачи
- Периодическая синхронизация
- Очистка устаревших данных
- Обновление индексов

### День 7: Интеграция и тестирование

#### 7.1. Интеграция с EmailHandler
- Fallback стратегии
- Прозрачное использование кэша
- Конфигурация переключения

#### 7.2. Тестирование кэша
- Unit тесты для всех компонентов
- Интеграционные тесты
- Нагрузочное тестирование

#### 7.3. Мониторинг
- Метрики использования кэша
- Статистика hit/miss
- Логи синхронизации

## Ключевые компоненты

### 1. Схема базы данных
```sql
-- mcp_email_server/emails/cache/schema.sql
CREATE TABLE email_metadata (
    id INTEGER PRIMARY KEY,
    uid TEXT NOT NULL,
    folder TEXT NOT NULL,
    subject TEXT,
    sender TEXT,
    recipients TEXT,
    date TIMESTAMP NOT NULL,
    flags TEXT,
    size INTEGER,
    has_attachments BOOLEAN,
    uidvalidity INTEGER,
    last_updated TIMESTAMP,
    UNIQUE(uid, folder)
);
```

### 2. Cache Manager
```python
# mcp_email_server/emails/cache/manager.py
class EmailCacheManager:
    """Менеджер кэширования метаданных писем"""
    
    def __init__(self, cache_path: Path):
        self.cache_path = cache_path
        self.db_path = cache_path / "metadata.db"
        self._init_database()
    
    async def search_metadata(self, filters: Dict) -> Tuple[List[Dict], int]:
        """Поиск в кэшированных метаданных"""
        # Реализация поиска с фильтрацией
```

### 3. Sync Manager
```python
# mcp_email_server/emails/cache/sync.py
class SyncManager:
    """Управление синхронизацией кэша"""
    
    async def sync_folder(self, handler, folder_name: str) -> bool:
        """Синхронизация отдельной папки"""
        # Проверка UIDVALIDITY
        # Инкрементальное обновление
        # Обработка ошибок
```

## Метрики успеха

- ✅ Работающая система кэширования
- ✅ Инкрементальная синхронизация
- ✅ Подготовка к полнотекстовому поиску
- ✅ Интеграция с основной системой

## Конфигурация

```python
# mcp_email_server/config/cache.py
class CacheConfig(BaseModel):
    enabled: bool = True
    cache_dir: Path = Path(".cache/emails")
    metadata_ttl: int = 300  # 5 минут
    sync_interval: int = 300  # 5 минут
    max_cache_size_mb: int = 1024  # 1GB
```

## Тестирование

### Unit тесты
```python
# tests/test_cache.py
@pytest.mark.asyncio
async def test_cache_search():
    """Тест поиска в кэше"""
    cache_manager = EmailCacheManager(test_cache_dir)
    
    # Добавление тестовых данных
    await cache_manager.add_metadata(test_email)
    
    # Поиск
    results, total = await cache_manager.search_metadata({"subject": "test"})
    assert total == 1
```

### Интеграционные тесты
```python
# tests/test_cache_integration.py
@pytest.mark.integration
async def test_cache_fallback():
    """Тест fallback на IMAP при отсутствии в кэше"""
    # Запрос несуществующих в кэше данных
    # Должен fallback на IMAP
    # Результаты должны быть закэшированы
```

## Риски и mitigation

- **Риск**: Расхождение данных кэша и сервера
  **Mitigation**: Регулярная проверка UIDVALIDITY
  
- **Риск**: Раздувание размера базы данных
  **Mitigation**: Очистка старых данных, лимиты размера
  
- **Риск**: Блокировки БД при параллельном доступе
  **Mitigation**: WAL mode, правильная настройка SQLite

## Деплоймент

### Стратегия внедрения
1. Кэширование в shadow mode (логирование без использования)
2. Постепенное включение для чтения
3. Полное включение после стабилизации

### Мониторинг
- Сравнение результатов кэша и IMAP
- Метрики производительности поиска
- Размер и рост базы данных

## Результаты этапа

К концу этапа будет создана полнофункциональная система кэширования, готовая к использованию в production. Поиск будет работать в разы быстрее за счет локального доступа к данным.