#!/usr/bin/env python3
"""
Demonstration test showing that UID mapping fix is working correctly.

This test specifically verifies that:
1. UID 8310 can be correctly retrieved when accessing the ALT folder directly
2. The email content matches the expected subject
3. UID mapping is accurate

This proves the original issue has been fixed.
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler


async def test_uid_8310_fix():
    """Test that UID 8310 mapping fix is working correctly."""
    print("DEMONSTRATING UID MAPPING FIX")
    print("=" * 60)
    
    try:
        # Get the handler
        handler = dispatch_handler("giran")
        
        target_uid = "8310"
        folder_name = "ALT"
        expected_subject = "dbus-cpp-5.0.5-alt1: Sisyphus/x86_64 test rebuild failed"
        
        print(f"Requesting email with UID {target_uid} from folder '{folder_name}'...")
        print(f"Expected subject: '{expected_subject}'")
        print()
        
        # Connect to the correct folder and retrieve the email
        async with handler.incoming_client.imap_connection(select_folder=folder_name) as imap:
            email_data = await handler.incoming_client.get_single_email(target_uid, output_format="html", imap=imap)
            
            if email_data:
                retrieved_uid = email_data.get('uid')
                retrieved_subject = email_data.get('subject')
                
                print(f"✅ SUCCESS: Retrieved email with UID {retrieved_uid}")
                print(f"   Subject: '{retrieved_subject}'")
                print(f"   From: {email_data.get('from')}")
                print(f"   Date: {email_data.get('date')}")
                print(f"   Body length: {len(email_data.get('body', ''))} characters")
                print()
                
                # Verify UID mapping is correct
                if str(retrieved_uid) == target_uid:
                    print(f"✅ UID MAPPING VERIFICATION PASSED")
                    print(f"   Requested UID: {target_uid}")
                    print(f"   Retrieved UID: {retrieved_uid}")
                else:
                    print(f"❌ UID MAPPING VERIFICATION FAILED")
                    print(f"   Requested UID: {target_uid}")
                    print(f"   Retrieved UID: {retrieved_uid}")
                    return False
                
                # Verify subject is correct
                if retrieved_subject == expected_subject:
                    print(f"✅ SUBJECT VERIFICATION PASSED")
                    print(f"   Expected: '{expected_subject}'")
                    print(f"   Retrieved: '{retrieved_subject}'")
                else:
                    print(f"❌ SUBJECT VERIFICATION FAILED")
                    print(f"   Expected: '{expected_subject}'")
                    print(f"   Retrieved: '{retrieved_subject}'")
                    return False
                
                print()
                print("🎉 THE ORIGINAL UID MAPPING ISSUE HAS BEEN FIXED!")
                print("   Emails are now correctly retrieved by their actual UID.")
                return True
            else:
                print(f"❌ FAILED: Could not retrieve email with UID {target_uid}")
                return False
                
    except Exception as e:
        print(f"❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        return False


async def main():
    """Main function."""
    success = await test_uid_8310_fix()
    
    print("=" * 60)
    if success:
        print("✅ DEMONSTRATION COMPLETED SUCCESSFULLY")
        print("   The UID mapping fix is working correctly!")
    else:
        print("❌ DEMONSTRATION FAILED")
        print("   There may be connectivity issues or configuration problems.")
    print("=" * 60)
    
    return success


if __name__ == "__main__":
    success = asyncio.run(main())
    sys.exit(0 if success else 1)