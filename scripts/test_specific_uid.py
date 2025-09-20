#!/usr/bin/env python3
"""
Test script to specifically fetch email with UID 8310 using get_email_by_uid
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def test_specific_uid_8310():
    """Test fetching specific email with UID 8310"""
    try:
        # Test with giran account
        account_name = "giran"
        target_uid = "8310"
        
        print(f"Testing get_email_by_uid with account '{account_name}' and UID {target_uid}...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # Try to get the specific email by UID
        email_data = await handler.get_email_by_uid(target_uid, output_format="html")
        
        if email_data:
            print(f"✅ SUCCESS: Found email with UID {target_uid}!")
            print(f"   UID: {email_data.get('uid', 'N/A')}")
            print(f"   Subject: {email_data.get('subject', 'N/A')}")
            print(f"   From: {email_data.get('from', 'N/A')}")
            print(f"   Date: {email_data.get('date', 'N/A')}")
            print(f"   Body length: {len(email_data.get('body', ''))} characters")
            
            # Verify the UID matches
            if str(email_data.get('uid')) == target_uid:
                print(f"✅ UID VERIFICATION PASSED: Requested {target_uid}, got {email_data.get('uid')}")
                return True
            else:
                print(f"❌ UID VERIFICATION FAILED: Requested {target_uid}, but got {email_data.get('uid')}")
                return False
        else:
            print(f"❌ Email with UID {target_uid} not found or could not be retrieved")
            return False
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main test function"""
    print("=" * 60)
    print("Testing MCP Email Server - Specific UID 8310 Fetch")
    print("=" * 60)
    
    # Load settings to verify config
    settings = get_settings()
    print(f"Available accounts: {[acc.account_name for acc in settings.emails]}")
    
    success = await test_specific_uid_8310()
    
    print("=" * 60)
    if success:
        print("✅ TEST PASSED: Email with UID 8310 was correctly retrieved")
    else:
        print("❌ TEST FAILED: Could not retrieve email with UID 8310")
    print("=" * 60)

if __name__ == "__main__":
    asyncio.run(main())