# Архитектура - Потоки данных

## Поисковый поток данных

### 1. Запрос поиска

```
Пользователь -> API -> ParametersParser -> CacheValidator
```

### 2. Проверка кэша

```
CacheValidator -> CacheManager.is_valid() -> Boolean
```

### 3. Поиск в кэше (если актуален)

```
SearchEngine -> SQLiteQuery -> ResultsFormatter -> API Response
```

### 4. Обновление кэша (если устарел)

```
IMAPClient -> FolderProcessor -> MetadataExtractor -> CacheManager.update()
```

### 5. Возврат результатов

```
SearchEngine -> API -> Пользователь
```

## Синхронизационный поток данных

### 1. Фоновая синхронизация

```
Scheduler -> SyncManager -> FolderSyncTask -> IMAPClient
```

### 2. Получение данных

```
IMAPClient -> UIDLister -> MetadataFetcher -> DataProcessor
```

### 3. Сохранение в кэш

```
DataProcessor -> CacheManager -> SQLiteDB + SearchIndex
```

### 4. Обновление состояния

```
SyncStateUpdater -> Database -> StatusMonitor
```

## Поток ошибок и восстановления

### 1. Обнаружение ошибки

```
IMAPClient/NetworkError -> ErrorHandler -> RetryManager
```

### 2. Обработка ошибки

```
RetryManager -> FallbackStrategy -> CacheFallback/Notification
```

### 3. Восстановление

```
RecoveryManager -> StateRestorer -> Continue/Abort
```

## Поток управления памятью

### 1. Мониторинг использования

```
MemoryMonitor -> CacheSizeCalculator -> CleanupDecider
```

### 2. Очистка кэша

```
CleanupManager -> OldDataRemover -> IndexOptimizer
```

### 3. Оптимизация БД

```
DBOptimizer -> Vacuum -> IndexRebuild
```

## Взаимодействие с внешними системами

### IMAP сервер

```
IMAPClient -> TCP Connection -> IMAP Commands -> Responses
```

### Локальная файловая система

```
CacheManager -> File Operations -> .eml files -> Metadata
```

### Пользовательский интерфейс

```
API -> HTTP/WebSocket -> JSON Responses -> UI Components
```

## Очереди и буферизация

### Асинхронные очереди

- Очередь синхронизации папок
- Очередь поисковых запросов
- Очередь обновления индексов

### Буферы данных

- Буфер метаданных для пакетной вставки
- Буфер поисковых результатов для пагинации
- Буфер сетевых данных для эффективной передачи

## Протоколы взаимодействия

### Внутренние протоколы

- JSON для конфигурации
- SQL для запросов к БД
- Protobuf/MessagePack для эффективной сериализации

### Внешние протоколы

- IMAP для почтовых серверов
- HTTP/REST для API
- WebSocket для real-time обновлений

## Мониторинг потоков

### Метрики производительности

- Время обработки запросов
- Размеры очередей
- Частота ошибок
- Hit/Miss ratio кэша

### Логирование

- Детальные логи потоков данных
- Трассировка запросов
- Аудиторские логи изменений
