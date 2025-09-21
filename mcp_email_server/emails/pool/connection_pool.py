"""Пул для переиспользования IMAP соединений"""

import asyncio
from collections import deque
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import aioimaplib
from loguru import logger


class IMAPConnectionPool:
    """Пул для переиспользования IMAP соединений"""

    def __init__(self, max_connections: int = 5, timeout: int = 30, ssl_context=None, use_starttls: bool = False):
        self.max_connections = max_connections
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.use_starttls = use_starttls
        self._connections: deque[aioimaplib.IMAP4_SSL | aioimaplib.IMAP4] = deque()
        self._semaphore = asyncio.Semaphore(max_connections)
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def get_connection(
        self, host: str, port: int, username: str, password: str
    ) -> AsyncGenerator[aioimaplib.IMAP4_SSL, None]:
        """Получить соединение из пула или создать новое"""
        try:
            async with self._semaphore:
                    connection = await self._acquire_connection(host, port, username, password)
                    try:
                        yield connection
                    finally:
                        await self._release_connection(connection)
        except asyncio.TimeoutError:
            logger.error(f"Connection timeout after {self.timeout} seconds")
            raise

    async def _acquire_connection(self, host: str, port: int, username: str, password: str) -> aioimaplib.IMAP4_SSL:
        """Получить соединение из пула или создать новое"""
        async with self._lock:
            if self._connections:
                connection = self._connections.popleft()
                try:
                    if await self._is_connection_valid(connection):
                        logger.debug("Reusing connection from pool")
                        return connection
                except Exception:
                    logger.warning("Invalid connection in pool, creating new one")
                    await self._close_connection(connection)

        return await self._create_new_connection(host, port, username, password)

    async def _release_connection(self, connection: aioimaplib.IMAP4_SSL) -> None:
        """Вернуть соединение в пул"""
        async with self._lock:
            if len(self._connections) < self.max_connections:
                if await self._is_connection_valid(connection):
                    self._connections.append(connection)
                    logger.debug("Connection returned to pool")
                else:
                    await self._close_connection(connection)
            else:
                await self._close_connection(connection)

    async def _create_new_connection(self, host: str, port: int, username: str, password: str) -> aioimaplib.IMAP4_SSL | aioimaplib.IMAP4:
        """Создать новое соединение"""
        logger.debug(f"Creating new connection to {host}:{port}, STARTTLS: {self.use_starttls}")

        if self.use_starttls:
            # For STARTTLS, we need to use a different approach since aioimaplib doesn't support it
            # We'll use the standard SSL connection but this won't be true STARTTLS
            # This is a limitation of the aioimaplib library
            logger.warning("STARTTLS requested but aioimaplib doesn't support it. Using SSL instead.")
            connection = aioimaplib.IMAP4_SSL(host=host, port=port, timeout=self.timeout, ssl_context=self.ssl_context)
        else:
            # Use SSL context if provided
            connection = aioimaplib.IMAP4_SSL(host=host, port=port, timeout=self.timeout, ssl_context=self.ssl_context)

        # Wait for connection to be established
        await connection._client_task
        await connection.wait_hello_from_server()

        # Login
        def _raise_login_error(message: str) -> None:
            logger.error(message)
            raise ConnectionError(message)

        try:
            response = await connection.login(username, password)
            if response.result != "OK":
                _raise_login_error(f"Login failed: {response}")
        except Exception as e:
            _raise_login_error(f"Login error: {e}")

        return connection

    async def _is_connection_valid(self, connection: aioimaplib.IMAP4_SSL) -> bool:
        """Проверить валидность соединения"""
        try:
            # Check if connection is in authenticated state
            if hasattr(connection, '_state') and connection._state == "authenticated":
                response = await connection.noop()
                return hasattr(response, 'result') and response.result == "OK"
            return False
        except Exception:
            return False

    async def _close_connection(self, connection: aioimaplib.IMAP4_SSL) -> None:
        """Закрыть соединение"""
        try:
            await connection.logout()
        except Exception as e:
            logger.debug(f"Error during logout: {e}")
        finally:
            try:
                await connection.close()
            except Exception as e:
                logger.debug(f"Error closing connection: {e}")

    async def close_all(self) -> None:
        """Закрыть все соединения в пуле"""
        async with self._lock:
            while self._connections:
                connection = self._connections.popleft()
                await self._close_connection(connection)
