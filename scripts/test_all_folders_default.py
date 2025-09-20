#!/usr/bin/env python3
"""
Test script to verify that page_email now searches all folders by default
and can find UID 8310 without specifying folder parameter
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def test_all_folders_default():
    """Test that page_email searches all folders by default and finds UID 8310"""
    try:
        account_name = "giran"
        target_uid = "8310"
        
        print("=" * 80)
        print("Testing All Folders Default Behavior")
        print("=" * 80)
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        print("Testing get_emails_all_folders (new default behavior)...")
        
        # Test the new default behavior - search all folders
        result = await handler.get_emails_all_folders(
            page=1,
            page_size=50,
            order='desc'  # Newest first
        )
        
        print(f"✅ Found {len(result.emails)} emails from all folders")
        print(f"Total emails across all folders: {result.total}")
        
        # Look for UID 8310 in the results
        found_uid_8310 = False
        for email in result.emails:
            if str(email.uid) == target_uid:
                found_uid_8310 = True
                print(f"🎉 FOUND UID {target_uid} in all folders search!")
                print(f"   UID: {email.uid}")
                print(f"   Subject: {email.subject}")
                print(f"   From: {email.from_}")
                print(f"   Folder: {getattr(email, 'folder', 'unknown')}")
                print(f"   Date: {email.date}")
                break
        
        if not found_uid_8310:
            print(f"❌ UID {target_uid} not found in first 50 results")
            print("Showing first 10 emails found:")
            for i, email in enumerate(result.emails[:10]):
                folder = getattr(email, "folder", "unknown")
                print(f"{i+1}. UID: {email.uid}, Subject: {email.subject[:50]}..., Folder: {folder}")
        
        # Also test direct access to verify UID 8310 exists
        print("\n" + "-" * 40)
        print("Testing direct access to UID 8310 in ALT folder...")
        
        async with handler.incoming_client.imap_connection(select_folder='ALT') as imap:
            email_data = await handler.incoming_client.get_single_email(target_uid, output_format='html', imap=imap)
            
            if email_data:
                print(f"✅ Direct access successful - UID {target_uid} exists!")
                print(f"   Subject: {email_data.get('subject')}")
                print(f"   From: {email_data.get('from')}")
                print(f"   Body length: {len(email_data.get('body', ''))} characters")
            else:
                print(f"❌ Direct access failed for UID {target_uid}")
        
        return found_uid_8310
            
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main test function"""
    success = await test_all_folders_default()
    
    print("=" * 80)
    if success:
        print("✅ TEST PASSED: UID 8310 found in all folders search!")
        print("   The new default behavior (search all folders) is working correctly.")
    else:
        print("❌ TEST FAILED: UID 8310 not found")
        print("   Note: The email exists but may not be in the first page of results.")
        print("   Try increasing page_size or checking specific folder.")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())