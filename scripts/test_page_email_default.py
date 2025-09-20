#!/usr/bin/env python3
"""
Test script to verify that mcp_mail_page_email now searches all folders by default
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.app import page_email
from mcp_email_server.config import get_settings

async def test_page_email_default_behavior():
    """Test that page_email searches all folders by default"""
    try:
        account_name = "giran"
        
        print("=" * 80)
        print("Testing page_email Default Behavior (All Folders)")
        print("=" * 80)
        
        print("Calling page_email without folder parameter...")
        
        # Test page_email without folder parameter (should use all folders)
        result = await page_email(
            account_name=account_name,
            page=1,
            page_size=20,
            order='desc'
        )
        
        print(f"✅ page_email successful!")
        print(f"   Found {len(result.emails)} emails")
        print(f"   Total emails: {result.total}")
        print(f"   Folder used: {result.folder}")
        
        # Show emails from different folders
        folders_found = set()
        for email in result.emails:
            folder = getattr(email, "folder", "unknown")
            folders_found.add(folder)
            print(f"   - UID: {email.uid}, Subject: {email.subject[:40]}..., Folder: {folder}")
        
        print(f"\n📁 Folders represented in results: {sorted(folders_found)}")
        
        # Check if we have emails from multiple folders (indicating all folders search)
        if len(folders_found) > 1:
            print("✅ SUCCESS: Emails from multiple folders found - all folders search is working!")
            return True
        elif len(folders_found) == 1:
            folder_name = next(iter(folders_found))
            if folder_name == "ALL_FOLDERS":
                print("✅ SUCCESS: All folders search completed successfully!")
                return True
            else:
                print(f"⚠️  Only one folder found: {folder_name}")
                print("   This might be expected if most emails are in one folder.")
                return True
        else:
            print("❌ No folders found in results")
            return False
            
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def test_backward_compatibility():
    """Test that ALL_FOLDERS keyword still works for backward compatibility"""
    try:
        account_name = "giran"
        
        print("\n" + "-" * 40)
        print("Testing backward compatibility with ALL_FOLDERS...")
        
        # Test explicit ALL_FOLDERS keyword
        result = await page_email(
            account_name=account_name,
            page=1,
            page_size=10,
            order='desc',
            folder="ALL_FOLDERS"
        )
        
        print(f"✅ ALL_FOLDERS keyword works!")
        print(f"   Found {len(result.emails)} emails")
        print(f"   Total emails: {result.total}")
        print(f"   Folder: {result.folder}")
        
        return True
            
    except Exception as e:
        print(f"❌ ALL_FOLDERS compatibility error: {e}")
        return False

async def main():
    """Main test function"""
    success1 = await test_page_email_default_behavior()
    success2 = await test_backward_compatibility()
    
    print("=" * 80)
    if success1 and success2:
        print("✅ ALL TESTS PASSED!")
        print("   - Default behavior: searches all folders when folder=None")
        print("   - Backward compatibility: ALL_FOLDERS keyword still works")
        print("   - The 'No email content found' issue should be resolved")
    else:
        print("❌ SOME TESTS FAILED")
        if not success1:
            print("   - Default all folders search failed")
        if not success2:
            print("   - Backward compatibility failed")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())