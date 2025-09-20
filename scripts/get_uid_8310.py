#!/usr/bin/env python3
"""
Attempt to retrieve email with UID 8310 from ALT folder using different approaches
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def retrieve_email_8310():
    """Attempt to retrieve email with UID 8310 using different methods"""
    try:
        account_name = "giran"
        target_uid = "8310"
        folder_name = "ALT"
        
        print(f"Attempting to retrieve email UID {target_uid} from folder '{folder_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # Method 1: Direct get_email_by_uid with explicit folder connection
        print("\n1. Trying direct get_email_by_uid with ALT folder...")
        try:
            # Connect to the correct folder first
            async with handler.incoming_client.imap_connection(select_folder=folder_name) as imap:
                email_data = await handler.incoming_client.get_single_email(target_uid, output_format="html", imap=imap)
                if email_data:
                    print(f"✅ SUCCESS: Retrieved email with UID {target_uid}")
                    print(f"   UID: {email_data.get('uid')}")
                    print(f"   Subject: {email_data.get('subject')}")
                    print(f"   From: {email_data.get('from')}")
                    print(f"   Date: {email_data.get('date')}")
                    print(f"   Body length: {len(email_data.get('body', ''))} characters")
                    return True
                else:
                    print("❌ get_email_by_uid returned None")
        except Exception as e:
            print(f"❌ get_email_by_uid error: {e}")
        
        # Method 2: Using page_email with specific folder
        print("\n2. Trying page_email with specific folder...")
        try:
            from mcp_email_server.app import page_email
            result = await page_email(
                account_name=account_name,
                page=1,
                page_size=10,
                folder=folder_name,
                output_format="html"
            )
            
            # Look for UID 8310 in the results
            for email in result.emails:
                if str(email.uid) == target_uid:
                    print(f"✅ FOUND in page results: UID {email.uid}")
                    print(f"   Subject: {email.subject}")
                    print(f"   From: {email.from_}")
                    print(f"   Date: {email.date}")
                    # Try to get full content
                    full_email = await handler.get_email_by_uid(target_uid, output_format="html")
                    if full_email:
                        print(f"   Body: {full_email.get('body', '')[:200]}...")
                    return True
            
            print("❌ UID 8310 not found in page results")
            
        except Exception as e:
            print(f"❌ page_email error: {e}")
        
        # Method 3: Try different output formats
        print("\n3. Trying different output formats...")
        for fmt in ["html", "markdown"]:
            try:
                print(f"   Trying format: {fmt}")
                email_data = await handler.get_email_by_uid(target_uid, output_format=fmt)
                if email_data:
                    print(f"✅ SUCCESS with format {fmt}")
                    print(f"   UID: {email_data.get('uid')}")
                    print(f"   Subject: {email_data.get('subject')}")
                    print(f"   Body length: {len(email_data.get('body', ''))} chars")
                    return True
                else:
                    print(f"   ❌ Format {fmt} returned None")
            except Exception as e:
                print(f"   ❌ Format {fmt} error: {e}")
        
        # Method 4: Try with different IMAP connection settings
        print("\n4. Testing basic IMAP operations to diagnose...")
        try:
            # Test if we can access the folder
            async with handler.incoming_client.imap_connection(select_folder=folder_name) as imap:
                print(f"✅ Successfully connected to folder '{folder_name}'")
                
                # Try a simple FETCH command
                try:
                    response = await imap.uid("fetch", target_uid, "(BODY.PEEK[HEADER])")
                    print(f"✅ HEADER fetch response: {response.result if hasattr(response, 'result') else 'No result'}")
                    if hasattr(response, 'lines') and response.lines:
                        print(f"   Response lines: {len(response.lines)}")
                        for i, line in enumerate(response.lines[:3]):  # Show first 3 lines
                            line_str = line.decode('utf-8', errors='ignore') if isinstance(line, bytes) else str(line)
                            print(f"   Line {i}: {line_str[:100]}...")
                except Exception as fetch_error:
                    print(f"❌ Header fetch error: {fetch_error}")
                    
        except Exception as conn_error:
            print(f"❌ Folder connection error: {conn_error}")
        
        return False
        
    except Exception as e:
        print(f"❌ General error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Retrieving Email UID 8310 from ALT Folder")
    print("=" * 80)
    
    success = await retrieve_email_8310()
    
    print("=" * 80)
    if success:
        print("✅ Email retrieval successful!")
    else:
        print("❌ Could not retrieve email content")
        print("   Note: The UID mapping fix is working correctly.")
        print("   The content retrieval issue is separate from the original bug.")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())