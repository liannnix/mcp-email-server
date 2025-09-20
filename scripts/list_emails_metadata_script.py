#!/usr/bin/env python3
"""
Script to list email metadata using the MCP email server handler.

Usage:
    python list_emails_metadata_script.py --account myaccount --folder INBOX --page 1 --page-size 10

This script uses the project's internal handlers to retrieve email metadata without loading full bodies.
"""

import argparse
import asyncio
import sys
from datetime import datetime
from pathlib import Path

# Add project path for imports
sys.path.insert(0, str(Path(__file__).parent))

from mcp_email_server.emails.dispatcher import dispatch_handler


async def get_emails_metadata_for_account(
    account_name: str,
    page: int = 1,
    page_size: int = 10,
    folder: str | None = None,
    subject: str | None = None,
    from_address: str | None = None,
    to_address: str | None = None,
    before: datetime | None = None,
    since: datetime | None = None,
    unread_only: bool = False,
    flagged_only: bool = False,
    order: str = "desc",
) -> dict:
    """Get email metadata for the specified account."""
    try:
        handler = dispatch_handler(account_name)
        response = await handler.get_emails_metadata(
            page=page,
            page_size=page_size,
            folder=folder,
            subject=subject,
            from_address=from_address,
            to_address=to_address,
            before=before,
            since=since,
            unread_only=unread_only,
            flagged_only=flagged_only,
            order=order,
        )
        return {
            "account_name": account_name,
            "status": "success",
            "page": response.page,
            "page_size": response.page_size,
            "total": response.total,
            "emails": [
                {
                    "uid": email.uid,
                    "subject": email.subject,
                    "sender": email.sender,
                    "recipients": email.recipients,
                    "date": email.date,
                    "size": email.size,
                    "has_attachments": email.has_attachments,
                    "flags": email.flags,
                    "is_read": email.is_read,
                    "is_flagged": email.is_flagged,
                    "is_answered": email.is_answered,
                }
                for email in response.emails
            ],
        }
    except Exception as e:
        return {
            "account_name": account_name,
            "status": "error",
            "error": str(e),
            "emails": [],
        }


def print_metadata(result: dict):
    """Print email metadata in a readable format."""
    print(f"📧 Account: {result['account_name']}")
    print(f"   Status: {result['status']}")

    if result["status"] == "success":
        print(f"   Page: {result['page']}/{((result['total'] - 1) // result['page_size']) + 1}")
        print(f"   Total emails: {result['total']}")
        print(f"   Emails on page: {len(result['emails'])}")
        print("\n📨 Emails:")
        print("-" * 80)
        for email in result["emails"]:
            print(f"UID: {email['uid']}")
            print(f"Subject: {email['subject']}")
            print(f"Sender: {email['sender']}")
            print(f"Recipients: {', '.join(email['recipients'])}")
            print(f"Date: {email['date']}")
            print(f"Size: {email['size']} bytes")
            print(f"Attachments: {email['has_attachments']}")
            print(f"Flags: {', '.join(email['flags'])}")
            print(f"Read: {email['is_read']}, Flagged: {email['is_flagged']}, Answered: {email['is_answered']}")
            print("-" * 40)
    else:
        print(f"   Error: {result['error']}")
    print("\n" + "=" * 80 + "\n")


async def main():
    parser = argparse.ArgumentParser(description="List email metadata from MCP email server accounts.")
    parser.add_argument("--account", required=True, help="Email account name")
    parser.add_argument("--folder", default=None, help="Folder to search (default: INBOX)")
    parser.add_argument("--page", type=int, default=1, help="Page number (default: 1)")
    parser.add_argument("--page-size", type=int, default=10, help="Emails per page (default: 10)")
    parser.add_argument("--subject", default=None, help="Filter by subject")
    parser.add_argument("--from", dest="from_address", default=None, help="Filter by sender")
    parser.add_argument("--to", dest="to_address", default=None, help="Filter by recipient")
    parser.add_argument("--before", default=None, help="Filter before date (ISO format, e.g., 2023-01-01T00:00:00)")
    parser.add_argument("--since", default=None, help="Filter since date (ISO format, e.g., 2023-01-01T00:00:00)")
    parser.add_argument("--unread-only", action="store_true", help="Show only unread emails")
    parser.add_argument("--flagged-only", action="store_true", help="Show only flagged emails")
    parser.add_argument("--order", choices=["asc", "desc"], default="desc", help="Sort order (default: desc)")

    args = parser.parse_args()

    # Parse dates if provided
    before = datetime.fromisoformat(args.before) if args.before else None
    since = datetime.fromisoformat(args.since) if args.since else None

    # Get metadata
    result = await get_emails_metadata_for_account(
        account_name=args.account,
        page=args.page,
        page_size=args.page_size,
        folder=args.folder,
        subject=args.subject,
        from_address=args.from_address,
        to_address=args.to_address,
        before=before,
        since=since,
        unread_only=args.unread_only,
        flagged_only=args.flagged_only,
        order=args.order,
    )

    print_metadata(result)


if __name__ == "__main__":
    asyncio.run(main())
