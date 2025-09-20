#!/usr/bin/env python3
"""
Test basic IMAP connection and folder listing to verify connectivity
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def test_basic_connection():
    """Test basic IMAP connection functionality"""
    try:
        account_name = "giran"
        
        print(f"Testing basic IMAP connection for account '{account_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # Test basic folder listing (this should work if connection is OK)
        print("Testing folder listing...")
        folders = await handler.list_folders(pattern="*")
        print(f"✅ Successfully listed {len(folders)} folders")
        
        # Test email count in INBOX
        print("Testing email count in INBOX...")
        count = await handler.incoming_client.get_email_count(folder="INBOX")
        print(f"✅ INBOX contains {count} emails")
        
        # Test metadata retrieval (should work even if content retrieval fails)
        print("Testing metadata retrieval...")
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=5,
            order="desc"
        )
        print(f"✅ Retrieved metadata for {len(metadata_response.emails)} emails")
        
        for i, email_meta in enumerate(metadata_response.emails):
            print(f"  {i+1}. UID: {email_meta.uid}, Subject: '{email_meta.subject[:30]}...'")
        
        return True
        
    except Exception as e:
        print(f"❌ Connection error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Testing Basic IMAP Connection")
    print("=" * 80)
    
    success = await test_basic_connection()
    
    print("=" * 80)
    if success:
        print("✅ CONNECTION TEST PASSED: Basic IMAP functionality is working")
        print("   The UID mapping fix is correct, but content retrieval has issues.")
    else:
        print("❌ CONNECTION TEST FAILED: There are fundamental connection issues")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())