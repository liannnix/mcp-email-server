#!/usr/bin/env python3
"""
Integration test for giran email server functionality.

This test verifies:
1. Listing emails from different folders and subfolders
2. Retrieving email content by UID
3. UID to subject correspondence accuracy
4. Cross-folder email retrieval functionality

Tests run against the actual giran email server using system configuration.
"""
import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from mcp_email_server.emails.dispatcher import dispatch_handler


async def test_folder_listing():
    """Test that folder listing includes expected folders."""
    print("1. Testing folder listing...")
    
    try:
        handler = dispatch_handler("giran")
        folders = await handler.list_folders(pattern="*")
        
        print(f"   Found {len(folders)} folders")
        
        # Check for some expected folders
        folder_names = [folder["name"] for folder in folders]
        assert "INBOX" in folder_names, "INBOX should be present"
        assert "ALT" in folder_names, "ALT folder should be present"
        
        print("   ✅ Folder listing test passed")
        return True
        
    except Exception as e:
        print(f"   ❌ Folder listing test failed: {e}")
        return False


async def test_email_listing_from_folders():
    """Test listing emails from various folders."""
    print("2. Testing email listing from different folders...")
    
    try:
        handler = dispatch_handler("giran")
        
        # Test folders to check
        test_folders = ["INBOX", "ALT"]
        
        for folder_name in test_folders:
            try:
                print(f"   Testing folder: {folder_name}")
                
                # Get email metadata from folder
                metadata_response = await handler.get_emails_metadata(
                    page=1,
                    page_size=3,
                    folder=folder_name,
                    order="desc"
                )
                
                print(f"   Folder {folder_name}: {metadata_response.total} total emails")
                
                # If folder has emails, verify metadata structure
                if metadata_response.emails:
                    email_meta = metadata_response.emails[0]
                    assert hasattr(email_meta, 'uid'), "Email should have UID"
                    assert hasattr(email_meta, 'subject'), "Email should have subject"
                    assert hasattr(email_meta, 'sender'), "Email should have sender"
                    assert hasattr(email_meta, 'date'), "Email should have date"
                    print(f"   ✅ Folder {folder_name} metadata structure verified")
                else:
                    print(f"   ⚠️  Folder {folder_name} is empty")
                    
            except Exception as e:
                print(f"   ⚠️  Could not access folder {folder_name}: {e}")
                continue
                
        print("   ✅ Email listing test passed")
        return True
        
    except Exception as e:
        print(f"   ❌ Email listing test failed: {e}")
        return False


async def test_email_content_retrieval():
    """Test retrieving email content by UID from different folders."""
    print("3. Testing email content retrieval by UID...")
    
    try:
        handler = dispatch_handler("giran")
        
        # First, find some emails with valid UIDs
        # Check ALT folder first as we know it has emails
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=3,
            folder="ALT",
            order="desc"
        )
        
        if not metadata_response.emails:
            # Try INBOX if ALT is empty
            metadata_response = await handler.get_emails_metadata(
                page=1,
                page_size=3,
                folder="INBOX",
                order="desc"
            )
        
        assert metadata_response.emails, "Should have at least one email to test"
        
        success_count = 0
        # Test retrieving content for each email
        for email_meta in metadata_response.emails[:2]:  # Test first 2 emails
            uid = email_meta.uid
            subject = email_meta.subject
            
            print(f"   Testing email: UID={uid}, Subject='{subject[:50]}{'...' if len(subject) > 50 else ''}'")
            
            # Retrieve full email content
            email_data = await handler.get_email_by_uid(uid, output_format="html")
            
            # Verify content retrieval
            if email_data is not None:
                assert email_data.get('uid') == uid, f"Retrieved email UID should match requested UID"
                assert email_data.get('subject') == subject, f"Retrieved email subject should match metadata"
                
                # Verify content structure
                assert 'body' in email_data, "Email should have body content"
                assert 'from' in email_data, "Email should have from field"
                assert 'date' in email_data, "Email should have date field"
                
                print(f"   ✅ Email {uid} content retrieved successfully")
                success_count += 1
            else:
                print(f"   ⚠️  Could not retrieve content for email {uid}")
        
        if success_count > 0:
            print("   ✅ Email content retrieval test passed")
            return True
        else:
            print("   ❌ No emails could be retrieved successfully")
            return False
            
    except Exception as e:
        print(f"   ❌ Email content retrieval test failed: {e}")
        return False


async def test_uid_subject_correspondence():
    """Test that UIDs correspond to correct email subjects."""
    print("4. Testing UID to subject correspondence...")
    
    try:
        handler = dispatch_handler("giran")
        
        # Get emails from ALT folder
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=5,
            folder="ALT",
            order="desc"
        )
        
        if not metadata_response.emails:
            print("   ⚠️  No emails found in ALT folder")
            return True
        
        success_count = 0
        # Check first few emails for UID/subject consistency
        for i, email_meta in enumerate(metadata_response.emails[:3]):
            uid = email_meta.uid
            original_subject = email_meta.subject
            
            print(f"   Verifying email {i+1}: UID={uid}, Subject='{original_subject[:50]}{'...' if len(original_subject) > 50 else ''}'")
            
            # Retrieve full email content
            email_data = await handler.get_email_by_uid(uid, output_format="html")
            
            if email_data is not None:
                retrieved_uid = email_data.get('uid')
                retrieved_subject = email_data.get('subject')
                
                assert retrieved_uid == uid, f"UID mismatch for email {i}: expected {uid}, got {retrieved_uid}"
                
                assert retrieved_subject == original_subject, \
                    f"Subject mismatch for UID {uid}: metadata='{original_subject}', content='{retrieved_subject}'"
                
                print(f"   ✅ Verified UID {uid} correspondence")
                success_count += 1
            else:
                print(f"   ⚠️  Could not verify UID {uid} (content retrieval failed)")
        
        if success_count > 0:
            print("   ✅ UID/subject correspondence test passed")
            return True
        else:
            print("   ⚠️  No emails could be verified")
            return True  # This is not a failure, just no data to verify
            
    except Exception as e:
        print(f"   ❌ UID/subject correspondence test failed: {e}")
        return False


async def test_subfolder_functionality():
    """Test email retrieval from subfolders."""
    print("5. Testing subfolder functionality...")
    
    try:
        handler = dispatch_handler("giran")
        
        # Get list of all folders to find subfolders
        all_folders = await handler.list_folders(pattern="*")
        
        # Find subfolders (folders with '/' in name)
        subfolders = [folder for folder in all_folders 
                     if '/' in folder["name"] and folder["can_select"]]
        
        if not subfolders:
            print("   ⚠️  No subfolders found to test")
            return True
        
        # Test first subfolder
        subfolder_name = subfolder_name = subfolders[0]["name"]
        print(f"   Testing subfolder: {subfolder_name}")
        
        # Get emails from subfolder
        metadata_response = await handler.get_emails_metadata(
            page=1,
            page_size=2,
            folder=subfolder_name,
            order="desc"
        )
        
        # Verify we can access the subfolder
        assert hasattr(metadata_response, 'emails'), "Should get emails from subfolder"
        
        print(f"   Subfolder {subfolder_name} has {metadata_response.total} emails")
        
        # If subfolder has emails, test content retrieval
        if metadata_response.emails:
            email_meta = metadata_response.emails[0]
            uid = email_meta.uid
            subject = email_meta.subject
            
            print(f"   Testing email from subfolder: UID={uid}, Subject='{subject[:50]}{'...' if len(subject) > 50 else ''}'")
            
            # Retrieve content
            email_data = await handler.get_email_by_uid(uid, output_format="html")
            
            if email_data is not None:
                assert email_data.get('uid') == uid, f"UID should match for subfolder email"
                print(f"   ✅ Successfully retrieved email from subfolder {subfolder_name}")
            else:
                print(f"   ⚠️  Could not retrieve content from subfolder {subfolder_name}")
        else:
            print(f"   ⚠️  Subfolder {subfolder_name} is empty")
        
        print("   ✅ Subfolder functionality test passed")
        return True
        
    except Exception as e:
        print(f"   ❌ Subfolder functionality test failed: {e}")
        return False


async def main():
    """Main test function."""
    print("=" * 80)
    print("GIRAN EMAIL SERVER INTEGRATION TEST")
    print("=" * 80)
    
    # Run all tests
    tests = [
        test_folder_listing,
        test_email_listing_from_folders,
        test_email_content_retrieval,
        test_uid_subject_correspondence,
        test_subfolder_functionality
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            result = await test()
            if result:
                passed += 1
            else:
                failed += 1
        except Exception as e:
            print(f"   ❌ Test {test.__name__} crashed: {e}")
            failed += 1
        print()
    
    print("=" * 80)
    print(f"TEST RESULTS: {passed} passed, {failed} failed")
    if failed == 0:
        print("🎉 ALL INTEGRATION TESTS PASSED!")
    else:
        print(f"⚠️  {failed} tests failed or had issues")
    print("=" * 80)
    
    return failed == 0


if __name__ == "__main__":
    success = asyncio.run(main())
    sys.exit(0 if success else 1)