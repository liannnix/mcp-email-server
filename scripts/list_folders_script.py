#!/usr/bin/env python3
"""
Скрипт для подключения ко всем почтовым серверам из настроек и получения списка папок.
"""

import asyncio
import sys
from pathlib import Path

# Добавляем путь к проекту для импорта модулей
sys.path.insert(0, str(Path(__file__).parent))

from mcp_email_server.config import get_settings
from mcp_email_server.emails.dispatcher import dispatch_handler


async def list_folders_for_account(account_name: str) -> dict:
    """Получить список папок для указанного аккаунта."""
    try:
        handler = dispatch_handler(account_name)
        folders = await handler.list_folders()
        return {"account_name": account_name, "folders": folders, "status": "success", "folder_count": len(folders)}
    except Exception as e:
        return {"account_name": account_name, "folders": [], "status": "error", "error": str(e)}


async def list_all_folders():
    """Получить список папок для всех настроенных аккаунтов."""
    settings = get_settings()
    email_accounts = settings.emails

    if not email_accounts:
        print("⚠️  Нет настроенных почтовых аккаунтов!")
        print("Добавьте аккаунты в конфигурационный файл или через переменные окружения.")
        return

    print(f"🔍 Найдено {len(email_accounts)} почтовых аккаунтов:")
    for i, account in enumerate(email_accounts, 1):
        print(f"  {i}. {account.account_name} ({account.email_address})")

    print("\n📁 Получение списка папок для каждого аккаунта...\n")

    # Запускаем задачи для всех аккаунтов параллельно
    tasks = [list_folders_for_account(account.account_name) for account in email_accounts]
    results = await asyncio.gather(*tasks)

    # Выводим результаты
    for result in results:
        print(f"📧 Аккаунт: {result['account_name']}")
        print(f"   Статус: {result['status']}")

        if result["status"] == "success":
            print(f"   Папок найдено: {result['folder_count']}")
            if result["folders"]:
                for folder in result["folders"]:
                    flags = ", ".join(folder["flags"]) if folder["flags"] else "нет"
                    selectable = "✓" if folder["can_select"] else "✗"
                    print(f"     {selectable} {folder['name']} (флаги: {flags})")
        else:
            print(f"   Ошибка: {result['error']}")
        print()


async def main():
    """Основная функция."""
    try:
        await list_all_folders()
    except KeyboardInterrupt:
        print("\n⏹️  Прервано пользователем")
    except Exception as e:
        print(f"\n❌ Критическая ошибка: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
