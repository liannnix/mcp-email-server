# Этап 5: UI и управление (Дни 15-16)

## Цели этапа
- Веб-интерфейс для управления кэшем
- Мониторинг состояния системы
- Управление синхронизацией
- Статистика использования

## Задачи

### День 15: Веб-интерфейс

#### 15.1. API endpoints
```bash
# Создание API для управления кэшем
mkdir -p mcp_email_server/api
touch mcp_email_server/api/__init__.py
touch mcp_email_server/api/cache.py
touch mcp_email_server/api/stats.py
```

#### 15.2. RESTful endpoints
- Статус кэша и синхронизации
- Управление очисткой
- Статистика использования
- Управление настройками

#### 15.3. WebSocket для real-time updates
- Live updates статуса синхронизации
- Real-time метрики производительности
- Уведомления об ошибках

### День 16: Административный интерфейс

#### 16.1. Панель управления
- Dashboard с ключевыми метриками
- Графики использования ресурсов
- Статус синхронизации по папкам

#### 16.2. Управление настройками
- Конфигурация кэширования
- Настройки синхронизации
- Лимиты и квоты

#### 16.3. Мониторинг и диагностика
- Логи операций
- Диагностика проблем
- Инструменты восстановления

## Ключевые компоненты

### 1. API endpoints
```python
# mcp_email_server/api/cache.py
from fastapi import APIRouter, HTTPException
from mcp_email_server.emails.cache.manager import EmailCacheManager

router = APIRouter(prefix="/cache", tags=["cache"])

@router.get("/status")
async def get_cache_status():
    """Получение статуса кэша"""
    try:
        stats = await cache_manager.get_stats()
        return {
            "enabled": cache_config.enabled,
            "size_mb": stats["size_mb"],
            "email_count": stats["email_count"],
            "last_sync": stats["last_sync"],
            "hit_rate": stats["hit_rate"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/sync")
async def trigger_sync(folder: str = None):
    """Запуск синхронизации"""
    try:
        if folder:
            await cache_manager.sync_folder(folder)
        else:
            await cache_manager.sync_all_folders()
        return {"status": "sync_started"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
```

### 2. WebSocket updates
```python
# mcp_email_server/api/websocket.py
from fastapi import WebSocket, WebSocketDisconnect

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    
    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except WebSocketDisconnect:
                self.active_connections.remove(connection)

@router.websocket("/ws/status")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Отправка периодических updates
            status = await cache_manager.get_status()
            await websocket.send_json(status)
            await asyncio.sleep(5)  # Update every 5 seconds
    except WebSocketDisconnect:
        manager.disconnect(websocket)
```

### 3. Admin dashboard
```python
# mcp_email_server/ui/dashboard.py
class AdminDashboard:
    """Панель управления кэшем"""
    
    def __init__(self, cache_manager, storage_manager):
        self.cache_manager = cache_manager
        self.storage_manager = storage_manager
    
    async def get_dashboard_data(self) -> Dict:
        """Получение данных для dashboard"""
        cache_stats = await self.cache_manager.get_stats()
        storage_stats = await self.storage_manager.get_stats()
        
        return {
            "cache": cache_stats,
            "storage": storage_stats,
            "performance": await self._get_performance_metrics(),
            "sync_status": await self._get_sync_status()
        }
```

## Метрики успеха

- ✅ Работающий веб-интерфейс
- ✅ Real-time мониторинг
- ✅ Управление настройками
- ✅ Диагностика проблем

## Конфигурация UI

```python
# mcp_email_server/config/ui.py
class UIConfig(BaseModel):
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8001
    auth_required: bool = False
    allowed_origins: List[str] = ["http://localhost:3000"]
    update_interval: int = 5000  # 5 seconds
```

## Тестирование

### API тесты
```python
# tests/test_api.py
@pytest.mark.asyncio
async def test_cache_status_api():
    """Тест API статуса кэша"""
    
    async with AsyncClient(app=app, base_url="http://test") as ac:
        response = await ac.get("/cache/status")
        
        assert response.status_code == 200
        data = response.json()
        assert "enabled" in data
        assert "size_mb" in data
```

### WebSocket тесты
```python
# tests/test_websocket.py
@pytest.mark.asyncio
async def test_websocket_updates():
    """Тест WebSocket обновлений"""
    
    async with websockets.connect("ws://localhost:8001/ws/status") as websocket:
        # Получение первого сообщения
        message = await websocket.recv()
        data = json.loads(message)
        
        assert "cache" in data
        assert "storage" in data
```

## Риски и mitigation

- **Риск**: Уязвимости безопасности в веб-интерфейсе
  **Mitigation**: Аутентификация, CORS, валидация входных данных
  
- **Риск**: Высокая нагрузка от real-time updates
  **Mitigation**: Оптимизация частоты обновлений, кэширование
  
- **Риск**: Сложность диагностики через UI
  **Mitigation**: Подробные логи, инструменты диагностики

## Деплоймент

### Стратегия внедрения
1. Отдельный порт для admin интерфейса
2. Ограниченный доступ по умолчанию
3. Постепенное добавление функциональности
4. Мониторинг нагрузки

### Безопасность
- Аутентификация и авторизация
- HTTPS в production
- Ограничение доступа по IP
- Валидация всех входных данных

## Результаты этапа

К концу этапа будет создан полнофункциональный веб-интерфейс для управления системой кэширования. Администраторы смогут мониторить состояние системы, управлять настройками и диагностировать проблемы через удобный UI.