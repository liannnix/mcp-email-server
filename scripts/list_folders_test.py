#!/usr/bin/env python3
"""
List all folders to see where UID 8310 might be located
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def list_all_folders():
    """List all available folders"""
    try:
        account_name = "giran"
        
        print(f"Listing all folders for account '{account_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # List all folders
        folders = await handler.list_folders(pattern="*")
        
        print(f"Found {len(folders)} folders:")
        print("-" * 80)
        
        for i, folder in enumerate(folders):
            print(f"{i+1:2d}. Name: '{folder['name']}'")
            print(f"     Delimiter: '{folder.get('delimiter', 'N/A')}'")
            print(f"     Flags: {folder.get('flags', [])}")
            print(f"     Can select: {folder.get('can_select', True)}")
        
        return folders
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return []

async def main():
    """Main function"""
    print("=" * 80)
    print("Listing All Email Folders")
    print("=" * 80)
    
    folders = await list_all_folders()
    
    print("=" * 80)
    if folders:
        print(f"✅ Found {len(folders)} folders successfully")
    else:
        print("❌ No folders found or error occurred")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())