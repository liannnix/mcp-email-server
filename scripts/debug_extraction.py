#!/usr/bin/env python3
"""
Debug the email content extraction process
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def debug_extraction():
    """Debug the email content extraction process"""
    try:
        account_name = "giran"
        target_uid = "8310"
        folder_name = "ALT"
        
        print(f"Debugging extraction for UID {target_uid} in folder '{folder_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        async with handler.incoming_client.imap_connection(select_folder=folder_name) as imap:
            print(f"✅ Connected to folder '{folder_name}'")
            
            # Get the raw IMAP response
            response = await imap.uid("fetch", target_uid, "BODY.PEEK[]")
            
            print(f"Response result: {response.result}")
            print(f"Number of lines: {len(response.lines) if hasattr(response, 'lines') else 'No lines'}")
            
            if hasattr(response, 'lines') and response.lines:
                print("\nResponse lines analysis:")
                for i, line in enumerate(response.lines):
                    line_type = type(line).__name__
                    line_length = len(line) if hasattr(line, '__len__') else 'N/A'
                    
                    print(f"Line {i}: {line_type}, length: {line_length}")
                    
                    # Show preview of content
                    if isinstance(line, (bytes, bytearray)):
                        preview = line[:100] if len(line) > 100 else line
                        try:
                            decoded = preview.decode('utf-8', errors='ignore')
                            print(f"      Preview: {repr(decoded)}")
                        except:
                            print(f"      Preview: {repr(preview)}")
                    else:
                        print(f"      Content: {repr(str(line)[:100])}")
            
            # Now test the extraction method
            print("\nTesting _extract_email_and_flags method...")
            
            # Import and test the method directly
            from mcp_email_server.emails.classic import EmailClient
            
            # Create a temporary client to test the method
            email_server = handler.incoming_client.email_server
            test_client = EmailClient(email_server)
            
            raw_email, flags = test_client._extract_email_and_flags(response.lines)
            
            print(f"Extracted raw_email: {type(raw_email).__name__ if raw_email else None}, length: {len(raw_email) if raw_email else 0}")
            print(f"Extracted flags: {flags}")
            
            if raw_email:
                print(f"Email content preview: {repr(raw_email[:200])}")
                
                # Try to parse it
                try:
                    parsed = test_client._parse_email_data(raw_email, target_uid, flags, "html", None)
                    print(f"✅ Successfully parsed email!")
                    print(f"   Subject: {parsed.get('subject')}")
                    print(f"   From: {parsed.get('from')}")
                except Exception as parse_error:
                    print(f"❌ Parse error: {parse_error}")
            
        return True
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Debugging Email Content Extraction")
    print("=" * 80)
    
    success = await debug_extraction()
    
    print("=" * 80)
    if success:
        print("✅ Debug completed")
    else:
        print("❌ Debug failed")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())