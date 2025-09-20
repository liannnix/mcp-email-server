#!/usr/bin/env python3
"""
Find email with subject "dbus-cpp-5.0.5-alt1: Sisyphus/x86_64 test rebuild failed" in ALT folder
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def find_dbus_email():
    """Find email with specific subject in ALT folder"""
    try:
        account_name = "giran"
        folder_name = "ALT"
        target_subject = "dbus-cpp-5.0.5-alt1: Sisyphus/x86_64 test rebuild failed"
        
        print(f"Searching for email in account '{account_name}', folder '{folder_name}'...")
        print(f"Target subject: '{target_subject}'")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        # Search for emails with the specific subject in ALT folder
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=100,  # Get enough to likely find the email
            folder=folder_name,
            subject=target_subject,
            order="desc"
        )
        
        print(f"Found {len(metadata_response.emails)} emails matching the subject")
        
        if metadata_response.emails:
            print("\nMatching emails found:")
            print("-" * 80)
            
            for i, email_meta in enumerate(metadata_response.emails):
                print(f"{i+1}. UID: {email_meta.uid}")
                print(f"   Subject: {email_meta.subject}")
                print(f"   From: {email_meta.sender}")
                print(f"   Date: {email_meta.date}")
                print(f"   Size: {email_meta.size} bytes")
                print(f"   Has attachments: {email_meta.has_attachments}")
                print(f"   Flags: {email_meta.flags}")
                print()
                
                # Try to get the full email content
                try:
                    email_data = await handler.get_email_by_uid(email_meta.uid, output_format="html")
                    if email_data:
                        print(f"   ✅ Successfully retrieved full email content")
                        print(f"   Body length: {len(email_data.get('body', ''))} characters")
                    else:
                        print(f"   ❌ Could not retrieve full email content")
                except Exception as e:
                    print(f"   ❌ Error retrieving content: {e}")
                
                print("-" * 80)
            
            return True
        else:
            print("❌ No emails found with the specified subject")
            
            # Let's search for similar subjects to see what's available
            print("\nSearching for similar subjects in ALT folder...")
            similar_response = await handler.get_emails_metadata(
                page=1,
                page_size=20,
                folder=folder_name,
                subject="dbus",  # Search for anything with "dbus"
                order="desc"
            )
            
            if similar_response.emails:
                print(f"Found {len(similar_response.emails)} emails with 'dbus' in subject:")
                for i, email_meta in enumerate(similar_response.emails):
                    print(f"  {i+1}. UID: {email_meta.uid} - '{email_meta.subject}'")
            else:
                print("No emails with 'dbus' found in ALT folder")
            
            return False
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Searching for dbus-cpp Email in ALT Folder")
    print("=" * 80)
    
    success = await find_dbus_email()
    
    print("=" * 80)
    if success:
        print("✅ Email search completed successfully")
    else:
        print("❌ Email not found or search failed")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())