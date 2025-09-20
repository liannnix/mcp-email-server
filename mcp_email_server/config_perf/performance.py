"""Конфигурация производительности"""

from pydantic import BaseModel, Field


class PerformanceConfig(BaseModel):
    """Конфигурация параметров производительности"""

    max_imap_connections: int = Field(default=5, description="Максимальное количество IMAP соединений в пуле")

    max_concurrent_folders: int = Field(
        default=10, description="Максимальное количество одновременно обрабатываемых папок"
    )

    connection_timeout: int = Field(default=30, description="Таймаут соединения в секундах")

    metadata_batch_size: int = Field(default=50, description="Размер батча для получения метаданных")

    folder_processing_timeout: float = Field(default=30.0, description="Таймаут обработки одной папки в секундах")

    connection_pool_enabled: bool = Field(default=True, description="Включить пул соединений")

    parallel_processing_enabled: bool = Field(default=True, description="Включить параллельную обработку")

    retry_attempts: int = Field(default=3, description="Количество попыток повторного соединения")

    retry_delay: float = Field(default=1.0, description="Задержка между попытками в секундах")

    def get_connection_pool_config(self) -> dict:
        """Получить конфигурацию для пула соединений"""
        return {"max_connections": self.max_imap_connections, "timeout": self.connection_timeout}

    def get_parallel_processor_config(self) -> dict:
        """Получить конфигурацию для параллельного процессора"""
        return {"max_concurrent": self.max_concurrent_folders}
