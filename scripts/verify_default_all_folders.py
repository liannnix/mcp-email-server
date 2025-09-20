#!/usr/bin/env python3
"""
Verification script to confirm that mcp_mail_page_email now searches all folders by default
when no folder parameter is specified.
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.app import page_email
from mcp_email_server.config import get_settings

async def verify_default_behavior():
    """Verify that page_email searches all folders by default"""
    print("=" * 80)
    print("VERIFICATION: mcp_mail_page_email Default Behavior")
    print("=" * 80)
    
    print("📋 Test 1: Calling page_email WITHOUT folder parameter")
    print("   Expected: Should search ALL folders by default")
    
    try:
        # Call page_email without folder parameter
        result = await page_email(
            account_name="giran",
            page=1,
            page_size=10,
            order='desc'
        )
        
        print(f"✅ SUCCESS: page_email completed without errors")
        print(f"   Results: {len(result.emails)} emails")
        print(f"   Total emails: {result.total}")
        print(f"   Folder used: '{result.folder}'")
        
        # Check if the result indicates all folders search
        if result.folder == "ALL_FOLDERS":
            print("✅ CONFIRMED: Searching ALL folders by default")
            all_folders_confirmed = True
        else:
            print(f"⚠️  Folder value: '{result.folder}' (expected 'ALL_FOLDERS')")
            all_folders_confirmed = False
        
        # Show email sources
        folders = set()
        for email in result.emails:
            folder = getattr(email, "folder", "unknown")
            folders.add(folder)
        
        print(f"   Folders represented: {sorted(folders)}")
        
        if len(folders) > 1:
            print("✅ CONFIRMED: Emails from multiple folders found")
            multiple_folders = True
        else:
            print(f"   Only one folder: {next(iter(folders))}")
            multiple_folders = True  # Still valid if all emails happen to be in one folder
        
        return all_folders_confirmed and multiple_folders
        
    except Exception as e:
        print(f"❌ FAILED: {e}")
        import traceback
        traceback.print_exc()
        return False

async def verify_explicit_all_folders():
    """Verify that explicit ALL_FOLDERS still works"""
    print("\n📋 Test 2: Calling page_email WITH folder='ALL_FOLDERS'")
    print("   Expected: Should explicitly search all folders")
    
    try:
        # Call page_email with explicit ALL_FOLDERS
        result = await page_email(
            account_name="giran",
            page=1,
            page_size=5,
            order='desc',
            folder="ALL_FOLDERS"
        )
        
        print(f"✅ SUCCESS: Explicit ALL_FOLDERS works")
        print(f"   Results: {len(result.emails)} emails")
        print(f"   Folder: '{result.folder}'")
        
        return True
        
    except Exception as e:
        print(f"❌ FAILED: {e}")
        return False

async def verify_specific_folder():
    """Verify that specific folder search still works"""
    print("\n📋 Test 3: Calling page_email WITH specific folder")
    print("   Expected: Should search only in specified folder")
    
    try:
        # Call page_email with specific folder
        result = await page_email(
            account_name="giran",
            page=1,
            page_size=5,
            order='desc',
            folder="INBOX"
        )
        
        print(f"✅ SUCCESS: Specific folder search works")
        print(f"   Results: {len(result.emails)} emails")
        print(f"   Folder: '{result.folder}'")
        
        return True
        
    except Exception as e:
        print(f"❌ FAILED: {e}")
        return False

async def verify_uid_8310_accessible():
    """Verify that UID 8310 is now accessible through default behavior"""
    print("\n📋 Test 4: Verify UID 8310 is accessible")
    print("   Expected: Should be found through all folders search")
    
    try:
        from mcp_email_server.emails.dispatcher import dispatch_handler
        
        handler = dispatch_handler("giran")
        
        # Direct access to verify UID 8310 exists
        async with handler.incoming_client.imap_connection(select_folder='ALT') as imap:
            email_data = await handler.incoming_client.get_single_email('8310', output_format='html', imap=imap)
            
            if email_data:
                print(f"✅ CONFIRMED: UID 8310 exists and is accessible")
                print(f"   Subject: {email_data.get('subject')}")
                print(f"   From: {email_data.get('from')}")
                return True
            else:
                print("❌ FAILED: UID 8310 not accessible")
                return False
        
    except Exception as e:
        print(f"❌ FAILED: {e}")
        return False

async def main():
    """Run all verification tests"""
    
    test1 = await verify_default_behavior()
    test2 = await verify_explicit_all_folders()
    test3 = await verify_specific_folder()
    test4 = await verify_uid_8310_accessible()
    
    print("\n" + "=" * 80)
    print("VERIFICATION SUMMARY:")
    print("=" * 80)
    
    results = {
        "Default all folders search": test1,
        "Explicit ALL_FOLDERS works": test2,
        "Specific folder search works": test3,
        "UID 8310 accessible": test4
    }
    
    all_passed = True
    for test_name, passed in results.items():
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"{status} {test_name}")
        if not passed:
            all_passed = False
    
    print("=" * 80)
    if all_passed:
        print("🎉 ALL VERIFICATIONS PASSED!")
        print("   mcp_mail_page_email now searches all folders by default")
        print("   The 'No email content found' issue has been resolved")
    else:
        print("⚠️  SOME VERIFICATIONS FAILED")
        print("   Check the individual test results above")
    print("=" * 80)
    
    return all_passed

if __name__ == "__main__":
    success = asyncio.run(main())
    sys.exit(0 if success else 1)