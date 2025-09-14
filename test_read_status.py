#!/usr/bin/env python3
"""
Script to test marking emails as read/unread using the MCP email server handler.
"""

import argparse
import asyncio
import sys
from pathlib import Path

# Add project path for imports
sys.path.insert(0, str(Path(__file__).parent))

from mcp_email_server.emails.dispatcher import dispatch_handler


async def mark_email_as_read(account_name: str, uid: str, is_read: bool = True):
    """Mark an email as read or unread."""
    try:
        handler = dispatch_handler(account_name)

        # Define flags to add/remove
        flags = ["Seen"]  # Standard IMAP flag for read emails

        if is_read:
            # Mark as read (add Seen flag)
            result = await handler.add_flags([uid], flags)
            action = "marked as READ"
        else:
            # Mark as unread (remove Seen flag)
            result = await handler.remove_flags([uid], flags)
            action = "marked as UNREAD"

        if result.get(uid, False):
            print(f"✅ Email with UID {uid} successfully {action}")
            return True
        else:
            print(f"❌ Failed to {action} email with UID {uid}")
            print(f"   Result: {result}")
            return False

    except Exception as e:
        print(f"❌ Error marking email as read/unread: {e}")
        import traceback

        traceback.print_exc()
        return False


async def list_emails(account_name: str, page: int = 1, page_size: int = 5):
    """List emails with their read status."""
    try:
        handler = dispatch_handler(account_name)
        response = await handler.get_emails_metadata(page=page, page_size=page_size, folder="INBOX")

        print(f"📧 Found {response.total} emails. Showing page {response.page}:")
        print("-" * 80)

        for email in response.emails:
            status = "READ  " if email.is_read else "UNREAD"
            print(f"UID: {email.uid} | {status} | Subject: {email.subject}")
            print(f"  From: {email.sender} | Date: {email.date}")
            print(f"  Flags: {', '.join(email.flags)}")
            print("-" * 40)

        return True
    except Exception as e:
        print(f"❌ Error listing emails: {e}")
        import traceback

        traceback.print_exc()
        return False


async def main():
    parser = argparse.ArgumentParser(description="Test email read/unread functionality")
    parser.add_argument("--account", required=True, help="Email account name")
    parser.add_argument("--uid", help="Email UID to mark as read/unread")
    parser.add_argument("--read", choices=["true", "false"], help="Mark as read (true) or unread (false)")
    parser.add_argument("--list", action="store_true", help="List emails with read status")
    parser.add_argument("--page", type=int, default=1, help="Page number for listing emails")
    parser.add_argument("--page-size", type=int, default=5, help="Number of emails per page")

    args = parser.parse_args()

    if args.list:
        # Show email list
        await list_emails(args.account, args.page, args.page_size)
    elif args.uid and args.read:
        # Change email read status
        is_read = args.read.lower() == "true"
        await mark_email_as_read(args.account, args.uid, is_read)
    else:
        print("Please specify either --list to show emails or --uid with --read to change read status")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
