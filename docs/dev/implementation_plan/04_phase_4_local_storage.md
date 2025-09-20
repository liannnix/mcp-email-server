# Этап 4: Локальное хранилище писем (Дни 11-14)

## Цели этапа
- Сохранение полных писем локально
- Эффективное хранение вложений
- Оффлайн доступ к данным
- Полная синхронизация

## Задачи

### День 11: Проектирование хранилища

#### 11.1. Структура данных
```bash
# Создание модуля локального хранилища
mkdir -p mcp_email_server/emails/storage
touch mcp_email_server/emails/storage/__init__.py
touch mcp_email_server/emails/storage/manager.py
touch mcp_email_server/emails/storage/models.py
```

#### 11.2. Формат хранения
- .eml файлы для原始 писем
- Отдельное хранение вложений
- Метadata для быстрого доступа

#### 11.3. Миграция данных
- План переноса существующих данных
- Инкрементальное добавление
- Обработка конфликтов

### День 12: Реализация хранилища

#### 12.1. Менеджер хранилища
```python
# mcp_email_server/emails/storage/manager.py
class EmailStorageManager:
    """Менеджер локального хранилища писем"""
    
    def __init__(self, storage_path: Path):
        self.storage_path = storage_path
        self.emails_dir = storage_path / "emails"
        self.attachments_dir = storage_path / "attachments"
        self._ensure_directories()
```

#### 12.2. Сохранение писем
- Запись .eml файлов
- Извлечение и сохранение вложений
- Обновление метаданных

#### 12.3. Чтение писем
- Быстрый доступ к .eml файлам
- Загрузка вложений по требованию
- Кэширование часто используемых данных

### День 13: Синхронизация и управление

#### 13.1. Полная синхронизация
- Загрузка всех писем с сервера
- Инкрементальные обновления
- Конфликт resolution

#### 13.2. Управление пространством
- Очистка старых данных
- Компрессия архивов
- Миграция на холодное хранилище

#### 13.3. Оффлайн режим
- Работа без сетевого соединения
- Отложенная синхронизация
- Обнаружение конфликтов

### День 14: Интеграция и тестирование

#### 14.1. Интеграция с системой
- Единый интерфейс доступа
- Прозрачное переключение источникоВ
- Fallback стратегии

#### 14.2. Тестирование хранилища
- Unit тесты всех компонентов
- Интеграционные тесты
- Нагрузочное тестирование

#### 14.3. Мониторинг
- Использование дискового пространства
- Скорость доступа к данным
- Статистика синхронизации

## Ключевые компоненты

### 1. Структура хранилища
```
storage/
├── emails/
│   ├── INBOX/
│   │   ├── 123.eml
│   │   ├── 124.eml
│   │   └── ...
│   ├── Sent/
│   └── ...
├── attachments/
│   ├── {email_uid}/
│   │   ├── file1.pdf
│   │   ├── file2.jpg
│   │   └── ...
│   └── ...
└── metadata.db
```

### 2. Менеджер хранилища
```python
# mcp_email_server/emails/storage/manager.py
class EmailStorageManager:
    """Менеджер локального хранилища писем"""
    
    async def save_email(self, email_data: Dict, raw_email: bytes) -> bool:
        """Сохранение письма в хранилище"""
        
        # Сохранение .eml файла
        email_path = self._get_email_path(email_data['uid'], email_data['folder'])
        async with aiofiles.open(email_path, 'wb') as f:
            await f.write(raw_email)
        
        # Извлечение и сохранение вложений
        attachments = self._extract_attachments(raw_email)
        for attachment in attachments:
            await self._save_attachment(email_data['uid'], attachment)
        
        return True
```

### 3. Интерфейс доступа
```python
# mcp_email_server/emails/storage/access.py
class EmailAccessor:
    """Единый интерфейс доступа к письмам"""
    
    async def get_email(self, uid: str, folder: str) -> Optional[Dict]:
        """Получение письма из локального хранилища или IMAP"""
        
        # Попытка получить из локального хранилища
        local_email = await self.storage_manager.get_email(uid, folder)
        if local_email:
            return local_email
        
        # Fallback на IMAP
        imap_email = await self.imap_client.get_email(uid, folder)
        if imap_email:
            # Сохранение в локальное хранилище
            await self.storage_manager.save_email(imap_email)
            return imap_email
        
        return None
```

## Метрики успеха

- ✅ Полное локальное хранилище писем
- ✅ Эффективное хранение вложений
- ✅ Работа в оффлайн режиме
- ✅ Быстрый доступ к данным

## Конфигурация

```python
# mcp_email_server/config/storage.py
class StorageConfig(BaseModel):
    enabled: bool = True
    storage_path: Path = Path(".storage/emails")
    max_storage_size_mb: int = 5120  # 5GB
    sync_strategy: str = "lazy"  # 'eager' или 'lazy'
    compression_enabled: bool = True
    offline_mode: bool = False
```

## Тестирование

### Функциональность хранилища
```python
# tests/test_storage.py
@pytest.mark.asyncio
async def test_email_storage():
    """Тест сохранения и чтения писем"""
    
    # Тестовые данные
    test_email = create_test_email()
    raw_email = b"From: test@example.com\nSubject: Test\n\nBody"
    
    # Сохранение
    success = await storage_manager.save_email(test_email, raw_email)
    assert success
    
    # Чтение
    retrieved = await storage_manager.get_email(test_email['uid'], test_email['folder'])
    assert retrieved is not None
    assert retrieved['subject'] == test_email['subject']
```

### Оффлайн режим
```python
# tests/test_offline.py
@pytest.mark.offline
async def test_offline_access():
    """Тест работы в оффлайн режиме"""
    
    # Отключение сетевого доступа
    with mock.patch('mcp_email_server.emails.classic.IMAP4', side_effect=ConnectionError):
        
        # Попытка доступа к письму
        email = await email_accessor.get_email("123", "INBOX")
        
        # Должен работать из локального хранилища
        assert email is not None
        assert email['uid'] == "123"
```

## Риски и mitigation

- **Риск**: Большой объем дискового пространства
  **Mitigation**: Лимиты размера, компрессия, очистка
  
- **Риск**: Расхождение данных при оффлайн работе
  **Mitigation**: Механизм разрешения конфликтов
  
- **Риск**: Медленный доступ к большим вложениям
  **Mitigation**: Ленивая загрузка, кэширование

## Деплоймент

### Стратегия внедрения
1. Начальная синхронизация существующих данных
2. Постепенное включение локального хранилища
3. Мониторинг использования дискового пространства
4. Полное включение после стабилизации

### Миграция данных
- Фоновая синхронизация всех писем
- Приоритизация часто используемых данных
- Валидация целостности после миграции

## Результаты этапа

К концу этапа система будет иметь полную локальную копию всех писем с возможностью оффлайн работы. Пользователи получат мгновенный доступ к истории писем без зависимости от сетевого соединения.