#!/usr/bin/env python3
"""
Script to send a test email for debugging read/unread functionality.
"""

import asyncio
import sys
from pathlib import Path

# Add project path for imports
sys.path.insert(0, str(Path(__file__).parent))

from mcp_email_server.emails.dispatcher import dispatch_handler


async def send_test_email(account_name: str, recipient: str):
    """Send a test email to the specified recipient."""
    try:
        handler = dispatch_handler(account_name)
        await handler.send_email(
            recipients=[recipient],
            subject="Test email for read status verification",
            body="This is a test email to verify the read/unread email functionality.",
        )
        print(f"✅ Test email sent successfully to {recipient}")
        return True
    except Exception as e:
        print(f"❌ Failed to send test email: {e}")
        import traceback

        traceback.print_exc()
        return False


async def main():
    # Send test email from giran account
    account_name = "giran"  # Use real account from configuration
    # recipient = "giran@example.com"  # Replace with real email address
    # For testing, send to ourselves
    recipient = "liannnix@giran.cyou"

    print(f"Sending test email from account '{account_name}' to '{recipient}'...")
    success = await send_test_email(account_name, recipient)

    if success:
        print("Test email sent successfully!")
    else:
        print("Failed to send test email.")


if __name__ == "__main__":
    asyncio.run(main())
