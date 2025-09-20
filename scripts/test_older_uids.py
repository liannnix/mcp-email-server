#!/usr/bin/env python3
"""
Test script to try fetching older emails that might include UID 8310
"""
import asyncio
import sys
from datetime import datetime, timedelta
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def test_older_uids():
    """Test fetching older emails that might include UID 8310"""
    try:
        account_name = "giran"
        
        print(f"Testing older emails for account '{account_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # Try to get emails from older dates
        older_date = datetime(2024, 1, 1)  # Start of 2024
        
        # Get email metadata for older emails
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=50,
            since=older_date,
            order="asc"  # Get oldest first
        )
        
        print(f"Found {metadata_response.total} emails since {older_date}")
        print(f"Showing first {len(metadata_response.emails)} emails:")
        print("-" * 100)
        
        for i, email_meta in enumerate(metadata_response.emails):
            print(f"{i+1:2d}. UID: {email_meta.uid:4s} | Subject: '{email_meta.subject[:60]}{'...' if len(email_meta.subject) > 60 else ''}'")
            print(f"     From: {email_meta.sender} | Date: {email_meta.date}")
            
            # Check if we found UID 8310
            if email_meta.uid == "8310":
                print(f"✅ FOUND TARGET UID 8310!")
                return True
        
        print("\nUID 8310 not found in the oldest emails. Trying to fetch it directly...")
        
        # Try to fetch UID 8310 directly
        try:
            email_data = await handler.get_email_by_uid("8310", output_format="html")
            if email_data:
                print(f"✅ SUCCESS: Direct fetch of UID 8310 worked!")
                print(f"   UID: {email_data.get('uid')}")
                print(f"   Subject: {email_data.get('subject')}")
                print(f"   From: {email_data.get('from')}")
                return True
            else:
                print("❌ Direct fetch of UID 8310 returned no data")
        except Exception as direct_error:
            print(f"❌ Direct fetch error: {direct_error}")
        
        return False
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 100)
    print("Testing Older Email UIDs (Looking for UID 8310)")
    print("=" * 100)
    
    success = await test_older_uids()
    
    print("=" * 100)
    if success:
        print("✅ UID 8310 found successfully!")
    else:
        print("❌ UID 8310 not found")
    print("=" * 100)

if __name__ == "__main__":
    asyncio.run(main())