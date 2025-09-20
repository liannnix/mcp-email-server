# Параллельная обработка - Пул соединений

## Класс IMAPConnectionPool

```python
import asyncio
from collections import deque
from contextlib import asynccontextmanager
from typing import Deque, Optional
import aioimaplib

from mcp_email_server.config import EmailServer
from mcp_email_server.log import logger


class IMAPConnectionPool:
    """
    Пул соединений для переиспользования IMAP подключений.
    Обеспечивает ограничение количества одновременных соединений.
    """
    
    def __init__(self, max_connections: int = 5, connection_timeout: int = 30):
        self.max_connections = max_connections
        self.connection_timeout = connection_timeout
        self._connections: Deque[aioimaplib.IMAP4] = deque()
        self._semaphore = asyncio.Semaphore(max_connections)
        self._closed = False
    
    @asynccontextmanager
    async def get_connection(self, email_server: EmailServer):
        """
        Получение соединения из пула с контекстным менеджером.
        
        Args:
            email_server: Настройки email сервера
            
        Yields:
            IMAP4 соединение
            
        Raises:
            ConnectionError: Если пул закрыт или превышен таймаут
        """
        if self._closed:
            raise ConnectionError("Connection pool is closed")
        
        async with self._semaphore:
            conn = await self._acquire_connection(email_server)
            
            try:
                yield conn
            finally:
                self._release_connection(conn)
    
    async def _acquire_connection(self, email_server: EmailServer) -> aioimaplib.IMAP4:
        """Получение соединения из пула или создание нового"""
        # Попытка взять соединение из пула
        while self._connections:
            conn = self._connections.popleft()
            if await self._is_connection_valid(conn):
                return conn
        
        # Создание нового соединения
        return await self._create_new_connection(email_server)
    
    async def _create_new_connection(self, email_server: EmailServer) -> aioimaplib.IMAP4:
        """Создание нового IMAP соединения"""
        # Определение класса соединения
        imap_class = aioimaplib.IMAP4_SSL if email_server.use_ssl else aioimaplib.IMAP4
        
        # Создание SSL контекста если нужно
        ssl_context = None
        if email_server.use_ssl and not email_server.verify_ssl:
            import ssl
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
        
        # Создание соединения
        imap = imap_class(
            email_server.host, 
            email_server.port, 
            ssl_context=ssl_context,
            timeout=self.connection_timeout
        )
        
        try:
            # Установка соединения с таймаутом
            await asyncio.wait_for(imap._client_task, timeout=self.connection_timeout)
            await asyncio.wait_for(imap.wait_hello_from_server(), timeout=self.connection_timeout)
            
            # Логин
            await asyncio.wait_for(
                imap.login(email_server.user_name, email_server.password),
                timeout=self.connection_timeout
            )
            
            # Опциональная команда ID для совместимости
            try:
                await asyncio.wait_for(
                    imap.id(name="mcp-email-server", version="1.0.0"),
                    timeout=5
                )
            except (asyncio.TimeoutError, Exception):
                # Игнорируем ошибки ID команды
                pass
                
            return imap
            
        except asyncio.TimeoutError:
            await self._close_connection(imap)
            raise ConnectionError(f"Connection timeout after {self.connection_timeout}s")
        except Exception as e:
            await self._close_connection(imap)
            raise ConnectionError(f"Failed to create connection: {e}")
    
    async def _is_connection_valid(self, conn: aioimaplib.IMAP4) -> bool:
        """Проверка валидности соединения"""
        try:
            # Простая проверка NOOP командой
            response = await asyncio.wait_for(conn.noop(), timeout=5)
            return response and hasattr(response, 'result') and response.result == "OK"
        except (asyncio.TimeoutError, Exception):
            return False
    
    def _release_connection(self, conn: aioimaplib.IMAP4):
        """Возвращение соединения в пул"""
        if not self._closed and conn:
            self._connections.append(conn)
    
    async def _close_connection(self, conn: aioimaplib.IMAP4):
        """Корректное закрытие соединения"""
        try:
            await conn.logout()
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
    
    async def close_all(self):
        """Закрытие всех соединений в пуле"""
        self._closed = True
        
        close_tasks = []
        while self._connections:
            conn = self._connections.popleft()
            close_tasks.append(self._close_connection(conn))
        
        if close_tasks:
            await asyncio.gather(*close_tasks, return_exceptions=True)
    
    def get_stats(self) -> dict:
        """Получение статистики пула"""
        return {
            "total_connections": len(self._connections),
            "max_connections": self.max_connections,
            "available_connections": len(self._connections),
            "semaphore_value": self._semaphore._value,
            "is_closed": self._closed
        }
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close_all()
```

## Использование пула соединений

### Интеграция с EmailClient

```python
class EmailClient:
    def __init__(self, email_server: EmailServer, sender: str | None = None):
        self.email_server = email_server
        self.sender = sender or email_server.user_name
        
        # Инициализация пула соединений
        self.connection_pool = IMAPConnectionPool(
            max_connections=5,
            connection_timeout=30
        )
        
        # ... остальная инициализация
    
    @asynccontextmanager
    async def imap_connection(self, select_folder: str = "INBOX"):
        """
        Переработанный контекстный менеджер с использованием пула
        """
        async with self.connection_pool.get_connection(self.email_server) as imap:
            if select_folder:
                await imap.select(select_folder)
            
            yield imap
```

### Конфигурация пула

```python
# config/performance.py
class ConnectionPoolConfig(BaseModel):
    max_connections: int = Field(
        default=5,
        description="Максимальное количество одновременных соединений"
    )
    connection_timeout: int = Field(
        default=30,
        description="Таймаут соединения в секундах"
    )
    validation_timeout: int = Field(
        default=5,
        description="Таймаут проверки валидности соединения"
    )
    max_retries: int = Field(
        default=3,
        description="Максимальное количество попыток переподключения"
    )
    retry_delay: int = Field(
        default=2,
        description="Задержка между попытками в секундах"
    )
```

## Стратегии управления пулом

### 1. Least Recently Used (LRU)
```python
class LRUConnectionPool(IMAPConnectionPool):
    """Пул с стратегией Least Recently Used"""
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._access_times: Dict[aioimaplib.IMAP4, float] = {}
    
    async def _acquire_connection(self, email_server: EmailServer) -> aioimaplib.IMAP4:
        # Использование LRU стратегии
        if self._connections:
            # Находим наименее используемое соединение
            conn = min(
                self._connections, 
                key=lambda c: self._access_times.get(c, 0)
            )
            self._connections.remove(conn)
            
            if await self._is_connection_valid(conn):
                self._access_times[conn] = time.time()
                return conn
        
        return await self._create_new_connection(email_server)
```

### 2. Round Robin
```python
class RoundRobinConnectionPool(IMAPConnectionPool):
    """Пул с Round Robin распределением"""
    
    def _acquire_connection(self, email_server: EmailServer) -> aioimaplib.IMAP4:
        if self._connections:
            # Простое круговое распределение
            conn = self._connections.popleft()
            self._connections.append(conn)  # Перемещаем в конец
            
            if self._is_connection_valid(conn):
                return conn
        
        return self._create_new_connection(email_server)
```

## Мониторинг и метрики

### Метрики пула соединений
```python
class ConnectionPoolMetrics:
    """Сбор метрик использования пула соединений"""
    
    def __init__(self):
        self.connection_creations = 0
        self.connection_reuses = 0
        self.connection_errors = 0
        self.validation_failures = 0
        self.avg_acquisition_time = 0.0
        self.total_acquisitions = 0
    
    def record_connection_creation(self):
        self.connection_creations += 1
    
    def record_connection_reuse(self):
        self.connection_reuses += 1
    
    def record_acquisition_time(self, duration: float):
        self.total_acquisitions += 1
        self.avg_acquisition_time = (
            (self.avg_acquisition_time * (self.total_acquisitions - 1) + duration) 
            / self.total_acquisitions
        )
    
    def get_stats(self) -> dict:
        total_operations = self.connection_creations + self.connection_reuses
        reuse_rate = self.connection_reuses / total_operations if total_operations > 0 else 0
        
        return {
            "connection_creations": self.connection_creations,
            "connection_reuses": self.connection_reuses,
            "reuse_rate": reuse_rate,
            "connection_errors": self.connection_errors,
            "validation_failures": self.validation_failures,
            "avg_acquisition_time_ms": self.avg_acquisition_time * 1000,
            "total_acquisitions": self.total_acquisitions
        }
```

## Тестирование

### Unit тесты для пула
```python
@pytest.mark.asyncio
async def test_connection_pool_basic():
    """Тест базовой функциональности пула"""
    pool = IMAPConnectionPool(max_connections=2)
    
    async with pool.get_connection(test_server) as conn1:
        assert conn1 is not None
        
        async with pool.get_connection(test_server) as conn2:
            assert conn2 is not None
            assert conn1 != conn2  # Разные соединения
    
    # Проверка возврата в пул
    stats = pool.get_stats()
    assert stats["available_connections"] == 2
```

### Тест переиспользования соединений
```python
@pytest.mark.asyncio
async def test_connection_reuse():
    """Тест переиспользования соединений"""
    pool = IMAPConnectionPool(max_connections=1)
    
    # Первое использование
    async with pool.get_connection(test_server) as conn1:
        pass
    
    # Второе использование - должно быть то же соединение
    async with pool.get_connection(test_server) as conn2:
        assert conn1 == conn2  # То же соединение
```

## Best Practices

1. **Размер пула**: 3-5 соединений на сервер
2. **Таймауты**: 30s для соединения, 5s для валидации
3. **Мониторинг**: Регулярная проверка метрик
4. **Очистка**: Закрытие пула при завершении приложения
5. **Retry логика**: 3 попытки с экспоненциальной задержкой