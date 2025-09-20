"""Параллельная обработка папок с ограничением"""

import asyncio
from collections.abc import Callable
from typing import Any

from loguru import logger


class ParallelFolderProcessor:
    """Параллельная обработка папок с ограничением"""

    def __init__(self, max_concurrent: int = 10):
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def process_folders_parallel(
        self, folders: list[str], process_func: Callable[[str], Any], *args, **kwargs
    ) -> list[Any | Exception]:
        """Обработать папки параллельно с ограничением"""
        tasks = []
        for folder in folders:
            task = self._process_single_folder(folder, process_func, *args, **kwargs)
            tasks.append(task)

        return await asyncio.gather(*tasks, return_exceptions=True)

    async def _process_single_folder(self, folder: str, process_func: Callable[[str], Any], *args, **kwargs) -> Any:
        """Обработать одну папку с ограничением concurrent задач"""
        async with self._semaphore:
            try:
                logger.debug(f"Processing folder: {folder}")
                result = await process_func(folder, *args, **kwargs)
                logger.debug(f"Completed folder: {folder}")
                return result
            except Exception as e:
                logger.error(f"Error processing folder {folder}: {e}")
                return e

    async def process_with_timeout(
        self, folders: list[str], process_func: Callable[[str], Any], timeout: float = 30.0, *args, **kwargs
    ) -> list[Any | Exception]:
        """Обработать папки с таймаутом"""
        tasks = []
        for folder in folders:
            task = self._process_with_timeout(folder, process_func, timeout, *args, **kwargs)
            tasks.append(task)

        return await asyncio.gather(*tasks, return_exceptions=True)

    async def _process_with_timeout(
        self, folder: str, process_func: Callable[[str], Any], timeout: float, *args, **kwargs
    ) -> Any:
        """Обработать папку с таймаутом"""
        try:
            async with asyncio.timeout(timeout):
                return await self._process_single_folder(folder, process_func, *args, **kwargs)
        except asyncio.TimeoutError:
            logger.warning(f"Timeout processing folder: {folder}")
            return TimeoutError(f"Timeout after {timeout} seconds")
        except Exception as e:
            logger.error(f"Error processing folder {folder}: {e}")
            return e
