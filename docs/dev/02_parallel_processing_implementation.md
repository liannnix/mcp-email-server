# Реализация параллельной обработки папок

## Текущая проблема

Методы `get_emails_all_folders()` и `get_emails_metadata_all_folders()` обрабатывают папки последовательно, что приводит к:
- Множественным IMAP соединениям (N+1 для N папок)
- Длительному времени выполнения
- Избыточному сетевому трафику

## Решение: Параллельная обработка

### Базовый код реализации

```python
async def get_emails_metadata_all_folders_optimized(
    self, page: int = 1, page_size: int = 10, **filters
) -> EmailMetadataPageResponse:
    """Оптимизированная версия с параллельной обработкой"""
    
    # Кэшированный список папок
    folders = await self.get_cached_folders()
    selectable_folders = [f for f in folders if f.get("can_select", True)]
    
    # Параллельная обработка папок
    tasks = []
    for folder_info in selectable_folders:
        task = self._process_folder_metadata(
            folder_info["name"], page, page_size, filters
        )
        tasks.append(task)
    
    # Выполнение с обработкой ошибок
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    # Агрегация результатов
    all_metadata = []
    total_count = 0
    
    for result in results:
        if isinstance(result, Exception):
            logger.warning(f"Folder processing failed: {result}")
            continue
        if result:
            all_metadata.extend(result["emails"])
            total_count += result["total"]
    
    # Сортировка и пагинация
    sorted_metadata = self._sort_emails(all_metadata, filters.get("order", "desc"))
    paginated = self._apply_pagination(sorted_metadata, page, page_size)
    
    return EmailMetadataPageResponse(
        page=page,
        page_size=page_size,
        emails=paginated,
        total=total_count,
        **filters
    )
```

### Класс IMAP Connection Pool

```python
class IMAPConnectionPool:
    """Пул соединений для переиспользования IMAP подключений"""
    
    def __init__(self, max_connections: int = 5):
        self.max_connections = max_connections
        self._connections: deque[aioimaplib.IMAP4] = deque()
        self._semaphore = asyncio.Semaphore(max_connections)
    
    @asynccontextmanager
    async def get_connection(self, email_server: EmailServer):
        """Получение соединения из пула"""
        async with self._semaphore:
            if self._connections:
                conn = self._connections.popleft()
            else:
                conn = await self._create_connection(email_server)
            
            try:
                yield conn
            finally:
                self._connections.append(conn)
    
    async def _create_connection(self, email_server: EmailServer):
        """Создание нового соединения"""
        imap_class = aioimaplib.IMAP4_SSL if email_server.use_ssl else aioimaplib.IMAP4
        
        # Создание SSL контекста если нужно
        ssl_context = None
        if email_server.use_ssl and not email_server.verify_ssl:
            import ssl
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
        
        imap = imap_class(email_server.host, email_server.port, ssl_context=ssl_context)
        
        # Установка соединения
        await imap._client_task
        await imap.wait_hello_from_server()
        await imap.login(email_server.user_name, email_server.password)
        
        return imap
    
    async def close_all(self):
        """Закрытие всех соединений"""
        for conn in self._connections:
            try:
                await conn.logout()
            except Exception:
                pass
        self._connections.clear()
```

### Обработка отдельной папки

```python
async def _process_folder_metadata(
    self, folder_name: str, page: int, page_size: int, filters: dict
) -> dict | None:
    """Обработка метаданных одной папки"""
    try:
        async with self.connection_pool.get_connection(self.email_server) as imap:
            # Выбор папки
            await imap.select(folder_name)
            
            # Построение критериев поиска
            search_criteria = self._build_search_criteria(**filters)
            
            # Поиск сообщений
            response, messages = await imap.uid_search(*search_criteria)
            
            if response.result != "OK" or not messages:
                return None
            
            # Получение UID
            message_ids = messages[0].split()
            
            # Оптимизированное получение метаданных
            metadata_list = []
            
            # Пакетная обработка UID
            batch_size = 50
            for i in range(0, len(message_ids), batch_size):
                batch_ids = message_ids[i:i + batch_size]
                
                # Параллельное получение метаданных для батча
                batch_tasks = [
                    self._get_email_metadata(imap, uid.decode('utf-8') if isinstance(uid, bytes) else uid)
                    for uid in batch_ids
                ]
                
                batch_results = await asyncio.gather(*batch_tasks, return_exceptions=True)
                
                for result in batch_results:
                    if isinstance(result, Exception):
                        logger.debug(f"Metadata fetch failed: {result}")
                        continue
                    if result:
                        result["folder"] = folder_name
                        metadata_list.append(result)
            
            return {
                "emails": metadata_list,
                "total": len(message_ids)
            }
            
    except Exception as e:
        logger.warning(f"Failed to process folder {folder_name}: {e}")
        return None
```

### Оптимизация пагинации

```python
def _apply_pagination(self, emails: list, page: int, page_size: int) -> list:
    """Применение пагинации к результатам"""
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    
    # Если результатов меньше чем page_size, возвращаем все
    if start_idx >= len(emails):
        return []
    
    return emails[start_idx:end_idx]

def _sort_emails(self, emails: list, order: str = "desc") -> list:
    """Сортировка писем по дате"""
    if not emails:
        return []
    
    # Сортировка по дате
    sorted_emails = sorted(emails, key=lambda x: x.get("date", datetime.min))
    
    if order == "desc":
        sorted_emails.reverse()
    
    return sorted_emails
```

### Кэширование списка папок

```python
from functools import lru_cache
import asyncio
from datetime import datetime, timedelta

class FolderCache:
    """Кэширование списка папок"""
    
    def __init__(self, ttl_minutes: int = 10):
        self._cache = {}
        self.ttl = timedelta(minutes=ttl_minutes)
    
    async def get_cached_folders(self, handler, pattern: str = "*") -> list:
        """Получение кэшированного списка папок"""
        cache_key = f"folders_{pattern}"
        
        # Проверка актуальности кэша
        if cache_key in self._cache:
            cached_data, timestamp = self._cache[cache_key]
            if datetime.now() - timestamp < self.ttl:
                return cached_data
        
        # Обновление кэша
        folders = await handler.list_folders(pattern)
        self._cache[cache_key] = (folders, datetime.now())
        
        return folders
    
    def invalidate_cache(self, pattern: str = None):
        """Инвалидация кэша"""
        if pattern:
            cache_key = f"folders_{pattern}"
            if cache_key in self._cache:
                del self._cache[cache_key]
        else:
            self._cache.clear()
```

## Конфигурация параллелизма

```python
# config/performance.py
class PerformanceConfig(BaseModel):
    # Настройки пула соединений
    max_imap_connections: int = 5
    connection_timeout: int = 30
    
    # Настройки параллельной обработки
    max_concurrent_folders: int = 10
    metadata_batch_size: int = 50
    
    # Настройки кэширования
    folder_cache_ttl_minutes: int = 10
    metadata_cache_ttl_minutes: int = 5
    
    # Настройки повторных попыток
    max_retries: int = 3
    retry_delay_seconds: int = 2
```

## Обработка ошибок

```python
async def execute_with_retry(
    self, 
    coro_func, 
    *args, 
    max_retries: int = 3, 
    delay: int = 2
):
    """Выполнение с повторными попытками"""
    for attempt in range(max_retries):
        try:
            return await coro_func(*args)
        except Exception as e:
            if attempt == max_retries - 1:
                raise
            
            logger.warning(
                f"Attempt {attempt + 1} failed, retrying in {delay}s: {e}"
            )
            await asyncio.sleep(delay)
```

## Метрики производительности

```python
class ParallelProcessingMetrics:
    """Метрики параллельной обработки"""
    
    def __init__(self):
        self.processing_times = []
        self.folder_counts = []
        self.successful_folders = 0
        self.failed_folders = 0
    
    def record_processing_time(self, duration: float):
        self.processing_times.append(duration)
    
    def record_folder_result(self, success: bool):
        if success:
            self.successful_folders += 1
        else:
            self.failed_folders += 1
    
    def get_stats(self) -> dict:
        total_folders = self.successful_folders + self.failed_folders
        
        return {
            "avg_processing_time": statistics.mean(self.processing_times) 
                                if self.processing_times else 0,
            "success_rate": self.successful_folders / total_folders 
                         if total_folders > 0 else 0,
            "total_processed": total_folders
        }
```

## Тестирование

```python
@pytest.mark.asyncio
async def test_parallel_processing():
    """Тест параллельной обработки папок"""
    handler = ClassicEmailHandler(test_settings)
    
    # Замер времени последовательной обработки
    start_time = time.time()
    result_sequential = await handler.get_emails_metadata_all_folders()
    sequential_time = time.time() - start_time
    
    # Замер времени параллельной обработки
    start_time = time.time()
    result_parallel = await handler.get_emails_metadata_all_folders_optimized()
    parallel_time = time.time() - start_time
    
    # Проверка результатов
    assert len(result_sequential.emails) == len(result_parallel.emails)
    assert parallel_time < sequential_time * 0.5  # 50% улучшение
```

## Ожидаемые улучшения

- **Время выполнения**: Ускорение в 3-5 раз
- **Использование памяти**: Оптимизированное управление соединениями
- **Сетевой трафик**: Уменьшение за счет пакетной обработки
- **Надежность**: Улучшенная обработка ошибок