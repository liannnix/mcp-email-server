#!/usr/bin/env python3
"""
List available UIDs to see what emails are accessible
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def list_available_uids():
    """List available UIDs to understand what's accessible"""
    try:
        account_name = "giran"
        
        print(f"Listing available UIDs for account '{account_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # Get email metadata to see available UIDs
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=20,  # Get first 20 emails
            order="desc"   # Get newest first
        )
        
        print(f"Found {metadata_response.total} emails total")
        print(f"Showing first {len(metadata_response.emails)} emails:")
        print("-" * 80)
        
        for i, email_meta in enumerate(metadata_response.emails):
            print(f"{i+1:2d}. UID: {email_meta.uid:4s} | Subject: '{email_meta.subject[:50]}{'...' if len(email_meta.subject) > 50 else ''}'")
            print(f"     From: {email_meta.sender} | Date: {email_meta.date}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Listing Available Email UIDs")
    print("=" * 80)
    
    success = await list_available_uids()
    
    print("=" * 80)
    if success:
        print("✅ UID listing completed successfully")
    else:
        print("❌ UID listing failed")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())