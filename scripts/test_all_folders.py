#!/usr/bin/env python3
"""
Test searching for UID 8310 across all folders
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.app import page_email
from mcp_email_server.config import get_settings

async def test_uid_8310_all_folders():
    """Test searching for UID 8310 across all folders"""
    try:
        account_name = "giran"
        
        print(f"Searching for UID 8310 across ALL folders for account '{account_name}'...")
        
        # Use ALL_FOLDERS to search everywhere
        result = await page_email(
            account_name=account_name,
            page=1,
            page_size=50,
            folder="ALL_FOLDERS",
            output_format="html"
        )
        
        print(f"Found {len(result.emails)} emails across all folders")
        
        # Check if we found UID 8310
        for i, email in enumerate(result.emails):
            print(f"Email {i+1}: UID={email.uid}, Folder='{getattr(email, 'folder', 'INBOX')}', Subject='{email.subject[:50]}{'...' if len(email.subject) > 50 else ''}'")
            
            if email.uid == "8310":
                print(f"✅ SUCCESS: Found email with UID 8310 in folder '{getattr(email, 'folder', 'INBOX')}'!")
                print(f"   Subject: {email.subject}")
                print(f"   From: {email.from_}")
                print(f"   Date: {email.date}")
                return True
        
        print("❌ Email with UID 8310 not found in any folder")
        return False
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Searching for UID 8310 Across All Folders")
    print("=" * 80)
    
    success = await test_uid_8310_all_folders()
    
    print("=" * 80)
    if success:
        print("✅ UID 8310 found successfully!")
    else:
        print("❌ UID 8310 not found in any folder")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())