# Этап 3: Полнотекстовый поиск (Дни 8-10)

## Цели этапа
- Интеграция полнотекстового поиска
- Индексация содержимого писем
- Быстрый локальный поиск
- Поддержка сложных запросов

## Задачи

### День 8: Выбор и настройка поискового движка

#### 8.1. Выбор технологии
- Оценка Whoosh, SQLite FTS5, Elasticsearch
- Определение требований к производительности
- Анализ простоты интеграции

#### 8.2. Установка зависимостей
```bash
# Добавление зависимостей в pyproject.toml
# Для Whoosh:
whoosh = "^2.7.4"

# Или для SQLite FTS5 (встроено в Python)
# Дополнительные зависимости не нужны
```

#### 8.3. Конфигурация поиска
```bash
# Создание модуля поиска
mkdir -p mcp_email_server/emails/search
touch mcp_email_server/emails/search/__init__.py
touch mcp_email_server/emails/search/engine.py
touch mcp_email_server/emails/search/schema.py
```

### День 9: Реализация поискового движка

#### 9.1. Индексация метаданных
- Создание индекса для быстрого поиска
- Поддержка обновлений и удалений
- Оптимизация размера индекса

#### 9.2. Поисковые запросы
- Реализация поиска по тексту
- Поддержка фильтров и сортировки
- Пагинация результатов

#### 9.3. Интеграция с кэшем
- Автоматическая индексация новых данных
- Синхронизация индекса с БД
- Обработка конфликтов

### День 10: Тестирование и оптимизация

#### 10.1. Производительность поиска
- Бенчмарки скорости поиска
- Сравнение с IMAP поиском
- Оптимизация запросов

#### 10.2. Качество поиска
- Тестирование релевантности результатов
- Поддержка различных запросов
- Обработка edge cases

#### 10.3. Мониторинг
- Метрики использования поиска
- Статистика запросов
- Логирование ошибок

## Ключевые компоненты

### 1. Search Engine (Whoosh вариант)
```python
# mcp_email_server/emails/search/engine.py
from whoosh import index, fields, qparser
from whoosh.analysis import StemmingAnalyzer

class EmailSearchEngine:
    """Движок полнотекстового поиска на Whoosh"""
    
    def __init__(self, index_path: Path):
        self.index_path = index_path
        self._ensure_index()
    
    def _ensure_index(self):
        """Создание индекса если не существует"""
        if not index.exists_in(self.index_path):
            os.makedirs(self.index_path, exist_ok=True)
            
            schema = self._create_schema()
            self.ix = index.create_in(self.index_path, schema)
        else:
            self.ix = index.open_dir(self.index_path)
    
    def _create_schema(self):
        """Создание схемы индекса"""
        analyzer = StemmingAnalyzer()
        
        return fields.Schema(
            uid=fields.ID(stored=True, unique=True),
            folder=fields.ID(stored=True),
            subject=fields.TEXT(stored=True, analyzer=analyzer),
            sender=fields.TEXT(stored=True, analyzer=analyzer),
            recipients=fields.TEXT(stored=True, analyzer=analyzer),
            body=fields.TEXT(stored=True, analyzer=analyzer),
            date=fields.DATETIME(stored=True),
            has_attachments=fields.BOOLEAN(stored=True)
        )
```

### 2. Search Engine (SQLite FTS5 вариант)
```python
# mcp_email_server/emails/search/engine_sqlite.py
class SQLiteSearchEngine:
    """Движок поиска на основе SQLite FTS5"""
    
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_fts_table()
    
    def _init_fts_table(self):
        """Инициализация FTS таблицы"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS email_fts 
                USING fts5(
                    uid, folder, subject, sender, recipients, body,
                    content='email_metadata',
                    content_rowid='id'
                )
            """)
```

### 3. Интеграция с кэшем
```python
# mcp_email_server/emails/search/integration.py
class SearchIntegration:
    """Интеграция поиска с системой кэширования"""
    
    def __init__(self, cache_manager, search_engine):
        self.cache_manager = cache_manager
        self.search_engine = search_engine
    
    async def search_emails(self, query: str, filters: Dict) -> List[Dict]:
        """Поиск писем с использованием полнотекстового поиска"""
        
        # Поиск в полнотекстовом индексе
        fts_results = await self.search_engine.search(query, filters)
        
        if not fts_results:
            return []
        
        # Получение полных метаданных из кэша
        uids = [result['uid'] for result in fts_results]
        full_metadata = await self.cache_manager.get_metadata_by_uids(uids)
        
        return full_metadata
```

## Метрики успеха

- ✅ Работающий полнотекстовый поиск
- ✅ Скорость поиска < 100ms для 10k писем
- ✅ Поддержка сложных запросов
- ✅ Интеграция с основной системой

## Конфигурация

```python
# mcp_email_server/config/search.py
class SearchConfig(BaseModel):
    enabled: bool = True
    engine: str = Field(
        default="whoosh",
        description="Поисковый движок: 'whoosh' или 'sqlite_fts'"
    )
    index_path: Path = Path(".cache/search_index")
    max_results: int = 1000
    default_operator: str = "AND"
    stemmer_enabled: bool = True
    stop_words_enabled: bool = True
```

## Тестирование

### Производительность поиска
```python
# tests/test_search_performance.py
@pytest.mark.performance
async def test_search_speed():
    """Тест скорости полнотекстового поиска"""
    
    # Добавление тестовых данных
    for i in range(1000):
        email = create_test_email(i)
        await search_engine.index_email(email)
    
    # Замер времени поиска
    start_time = time.time()
    results = await search_engine.search("test query")
    search_time = time.time() - start_time
    
    assert search_time < 0.1  # < 100ms
    assert len(results) > 0
```

### Качество поиска
```python
# tests/test_search_quality.py
@pytest.mark.quality
async def test_search_relevance():
    """Тест релевантности поиска"""
    
    # Добавление тестовых данных с разной релевантностью
    await add_test_emails_with_varying_relevance()
    
    # Поиск и проверка порядка результатов
    results = await search_engine.search("important project")
    
    # Проверка что наиболее релевантные результаты first
    assert is_sorted_by_relevance(results)
```

## Риски и mitigation

- **Риск**: Низкая производительность индексации
  **Mitigation**: Пакетная индексация, фоновая обработка
  
- **Риск**: Большой размер индекса
  **Mitigation**: Компрессия, очистка старых данных
  
- **Риск**: Некачественные результаты поиска
  **Mitigation**: Настройка анализаторов, стеммеров

## Деплоймент

### Стратегия внедрения
1. Индексация существующих данных в фоне
2. Постепенное включение поиска
3. A/B тестирование качества результатов
4. Полное включение после стабилизации

### Мониторинг
- Время выполнения поисковых запросов
- Качество результатов (relevance scoring)
- Размер и рост поискового индекса
- Частота обновления индекса

## Результаты этапа

К концу этапа будет реализован быстрый полнотекстовый поиск по локальным данным. Пользователи смогут искать письма по содержимому с мгновенной скоростью отклика, без необходимости обращаться к IMAP серверу.