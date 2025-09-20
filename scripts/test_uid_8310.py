#!/usr/bin/env python3
"""
Test script to verify page_email functionality with UID 8310
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.app import page_email
from mcp_email_server.config import get_settings

async def test_uid_8310():
    """Test fetching email with UID 8310"""
    try:
        # Test with giran account
        account_name = "giran"
        
        print(f"Testing page_email with account '{account_name}' and UID 8310...")
        
        # Call page_email with specific UID filtering
        result = await page_email(
            account_name=account_name,
            page=1,
            page_size=10,
            output_format="html"
        )
        
        print(f"Success! Found {len(result.emails)} emails")
        
        # Check if we have any emails and display their UIDs
        for i, email in enumerate(result.emails):
            print(f"Email {i+1}: UID={email.uid}, Subject='{email.subject}', From='{email.from_}'")
            
            # Check if we found the specific UID
            if email.uid == "8310":
                print(f"✅ SUCCESS: Found email with UID 8310!")
                print(f"   Subject: {email.subject}")
                print(f"   From: {email.from_}")
                print(f"   Date: {email.date}")
                return True
        
        print("❌ Email with UID 8310 not found in the results")
        return False
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main test function"""
    print("=" * 60)
    print("Testing MCP Email Server - UID 8310 Verification")
    print("=" * 60)
    
    # Load settings to verify config
    settings = get_settings()
    print(f"Available accounts: {[acc.account_name for acc in settings.emails]}")
    
    success = await test_uid_8310()
    
    print("=" * 60)
    if success:
        print("✅ TEST PASSED: Email with UID 8310 was correctly retrieved")
    else:
        print("❌ TEST FAILED: Could not retrieve email with UID 8310")
    print("=" * 60)

if __name__ == "__main__":
    asyncio.run(main())