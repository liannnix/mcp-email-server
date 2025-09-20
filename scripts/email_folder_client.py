#!/usr/bin/env python3
"""
MCP Email Folder Client - Lists folders from all configured email accounts

This client directly uses the MCP Email Server's internal functionality to:
1. Load email account configurations
2. Connect to each email account
3. List all available folders
4. Display results and save to JSON file

Usage:
    python email_folder_client.py
"""

import asyncio
import json
import sys
from typing import Any

from mcp_email_server.config import get_settings
from mcp_email_server.emails.dispatcher import dispatch_handler


async def list_all_folders() -> dict[str, list[dict[str, Any]]]:
    """
    Get folders from all configured email accounts

    Returns:
        Dictionary mapping account names to their folder lists
    """
    settings = get_settings()
    all_accounts = settings.get_accounts()
    all_folders = {}

    print(f"📧 Found {len(all_accounts)} email accounts")

    for account in all_accounts:
        account_name = account.account_name
        print(f"\n🔗 Connecting to account: {account_name}")

        try:
            # Get the appropriate handler for this account
            handler = dispatch_handler(account_name)

            # List all folders including subfolders (uses default * pattern)
            folders = await handler.list_folders()
            all_folders[account_name] = folders

            print(f"   ✅ Successfully retrieved {len(folders)} folders")

        except Exception as e:
            print(f"   ❌ Failed to get folders: {e}")
            all_folders[account_name] = []

    return all_folders


def display_folder_summary(all_folders: dict[str, list[dict[str, Any]]]):
    """Display a formatted summary of all folders"""
    print("\n" + "=" * 70)
    print("📊 EMAIL FOLDER SUMMARY")
    print("=" * 70)

    total_accounts = len(all_folders)
    total_folders = sum(len(folders) for folders in all_folders.values())

    print(f"\n📈 Total accounts: {total_accounts}")
    print(f"📈 Total folders: {total_folders}")

    for account_name, folders in all_folders.items():
        print(f"\n📧 Account: {account_name}")
        print(f"   📁 Total folders: {len(folders)}")

        # Display first 10 folders with details
        for folder in folders[:10]:
            folder_name = folder.get("name", "Unknown")
            flags = folder.get("flags", [])
            can_select = folder.get("can_select", True)

            status = "✅" if can_select else "❌"
            flags_str = f" [{', '.join(flags)}]" if flags else ""
            print(f"   {status} {folder_name}{flags_str}")

        if len(folders) > 10:
            print(f"   ... and {len(folders) - 10} more folders")


def save_to_json(all_folders: dict[str, list[dict[str, Any]]], filename: str = "email_folders.json"):
    """Save folder data to JSON file"""
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(all_folders, f, indent=2, ensure_ascii=False, default=str)
    print(f"\n💾 Folder data saved to: {filename}")


async def main():
    """Main function to run the client"""
    try:
        print("🚀 Starting MCP Email Folder Client")
        print("📂 Loading email account configurations...")

        # Get folders from all accounts
        all_folders = await list_all_folders()

        # Display summary
        display_folder_summary(all_folders)

        # Save results to JSON file
        save_to_json(all_folders)

        print("\n🎉 Client completed successfully!")
        return 0

    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
