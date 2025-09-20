#!/usr/bin/env python3
"""
Diagnose IMAP response format to understand why content retrieval is failing
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.config import get_settings

async def diagnose_imap_response():
    """Diagnose the IMAP response format for UID 8310"""
    try:
        account_name = "giran"
        target_uid = "8310"
        folder_name = "ALT"
        
        print(f"Diagnosing IMAP response for UID {target_uid} in folder '{folder_name}'...")
        
        # Get the handler
        handler = dispatch_handler(account_name)
        
        async with handler.incoming_client.imap_connection(select_folder=folder_name) as imap:
            print(f"✅ Connected to folder '{folder_name}'")
            
            # Test different fetch formats to see what works
            test_formats = [
                "BODY.PEEK[]",
                "(BODY.PEEK[])",
                "RFC822",
                "(RFC822)",
                "BODY.PEEK[HEADER]",
                "BODY.PEEK[TEXT]",
                "(BODY.PEEK[] FLAGS)",
                "(RFC822 FLAGS)"
            ]
            
            for fetch_format in test_formats:
                print(f"\nTesting format: {fetch_format}")
                try:
                    response = await imap.uid("fetch", target_uid, fetch_format)
                    
                    print(f"   Result: {response.result if hasattr(response, 'result') else 'No result'}")
                    
                    if hasattr(response, 'lines') and response.lines:
                        print(f"   Response lines: {len(response.lines)}")
                        
                        for i, line in enumerate(response.lines):
                            # Show limited preview of each line
                            if isinstance(line, (bytes, bytearray)):
                                line_preview = line[:200] if len(line) > 200 else line
                                line_str = line_preview.decode('utf-8', errors='ignore') if isinstance(line_preview, bytes) else str(line_preview)
                                print(f"   Line {i} ({type(line).__name__}, {len(line)} bytes): {repr(line_str)}")
                            else:
                                print(f"   Line {i} ({type(line).__name__}): {repr(str(line)[:200])}")
                    else:
                        print("   No response lines")
                        
                except Exception as e:
                    print(f"   ❌ Error: {e}")
        
        return True
        
    except Exception as e:
        print(f"❌ General error: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Main function"""
    print("=" * 80)
    print("Diagnosing IMAP Response Format")
    print("=" * 80)
    
    success = await diagnose_imap_response()
    
    print("=" * 80)
    if success:
        print("✅ Diagnosis completed")
    else:
        print("❌ Diagnosis failed")
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())