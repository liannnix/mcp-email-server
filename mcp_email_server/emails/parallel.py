"""Параллельная обработка папок c ограничением"""

import asyncio
from collections.abc import Callable
from typing import Any

from loguru import logger


class ParallelFolderProcessor:
    """Параллельная обработка папок c ограничением"""

    def __init__(self, max_concurrent: int = 10):
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def process_folders_parallel(
        self, folders: list[str], process_func: Callable[[str], Any], *args: Any, **kwargs: Any
    ) -> list[Any | Exception]:
        """Обработать папки параллельно c ограничением"""
        tasks = []
        for folder in folders:
            task = self._process_single_folder(folder, process_func, *args, **kwargs)
            tasks.append(task)

        results: list[Any | Exception] = await asyncio.gather(*tasks, return_exceptions=True)
        return results

    async def _process_single_folder(self, folder: str, process_func: Callable[[str], Any], *args: Any, **kwargs: Any) -> Any:
        """Обработать одну папку c ограничением concurrent задач"""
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
        self, folders: list[str], process_func: Callable[[str], Any], timeout: float = 30.0, *args: Any, **kwargs: Any
    ) -> list[Any | Exception]:
        """Обработать папки c таймаутом"""
        tasks = []
        for folder in folders:
            task = self._process_with_timeout(folder, process_func, timeout, *args, **kwargs)
            tasks.append(task)

        results: list[Any | Exception] = await asyncio.gather(*tasks, return_exceptions=True)
        return results

    async def _process_with_timeout(
        self, folder: str, process_func: Callable[[str], Any], timeout: float, *args: Any, **kwargs: Any
    ) -> Any:
        """Обработать папку c таймаутом"""
        try:
            return await asyncio.wait_for(
                self._process_single_folder(folder, process_func, *args, **kwargs), timeout
            )
        except asyncio.TimeoutError:
            logger.warning(f"Timeout processing folder: {folder}")
            return TimeoutError(f"Timeout after {timeout} seconds")
        except Exception as e:
            logger.error(f"Error processing folder {folder}: {e}")
            return e
