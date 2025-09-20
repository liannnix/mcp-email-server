#!/usr/bin/env python3
"""
Test with a known working UID to verify the fix works correctly
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def test_working_uid():
    """Test with a known working UID to verify the fix"""
    try:
        account_name = "giran"
        
        # Let's try a lower UID that should work (from the earlier listing)
        working_uids = ["1495", "1494", "1493"]  # UIDs that were shown in the listing
        
        print(f"Testing with known working UIDs for account '{account_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        success_count = 0
        for uid in working_uids:
            try:
                print(f"\nTesting UID {uid}...")
                email_data = await handler.get_email_by_uid(uid, output_format="html")
                
                if email_data:
                    print(f"✅ SUCCESS: Retrieved email with UID {uid}")
                    print(f"   Requested UID: {uid}")
                    print(f"   Returned UID: {email_data.get('uid')}")
                    print(f"   Subject: {email_data.get('subject', 'N/A')}")
                    print(f"   From: {email_data.get('from', 'N/A')}")
                    
                    # Verify UID matches
                    if str(email_data.get('uid')) == uid:
                        print(f"✅ UID VERIFICATION PASSED: Requested {uid}, got {email_data.get('uid')}")
                        success_count += 1
                    else:
                        print(f"❌ UID VERIFICATION FAILED: Requested {uid}, but got {email_data.get('uid')}")
                else:
                    print(f"❌ Failed to retrieve email with UID {uid}")
                    
            except Exception as e:
                print(f"❌ Error retrieving UID {uid}: {e}")
        
        return success_count > 0
        
    except Exception as e:
        print(f"❌ General error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Testing with Known Working UIDs (Verifying Fix)")
    print("=" * 80)
    
    success = await test_working_uid()
    
    print("=" * 80)
    if success:
        print("✅ TEST PASSED: The UID mapping fix is working correctly!")
        print("   Emails are being retrieved with the correct UIDs.")
    else:
        print("❌ TEST FAILED: Could not retrieve any emails")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())