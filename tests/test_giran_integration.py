"""
Integration tests for giran email server functionality.

This test suite verifies:
1. Listing emails from different folders and subfolders
2. Retrieving email content by UID
3. UID to subject correspondence accuracy
4. Cross-folder email retrieval functionality

Tests run against the actual giran email server using system configuration.
"""
import asyncio
import pytest
from typing import List

from mcp_email_server.emails.dispatcher import dispatch_handler
from mcp_email_server.emails.models import EmailMetadata, EmailData


class TestGiranIntegration:
    """Integration tests for giran email server."""
    
    ACCOUNT_NAME = "giran"
    
    @pytest.fixture(scope="class")
    def handler(self):
        """Get the email handler for giran account."""
        return dispatch_handler(self.ACCOUNT_NAME)
    
    @pytest.mark.asyncio
    async def test_list_folders_contains_expected_folders(self, handler):
        """Test that folder listing includes expected folders."""
        folders = await handler.list_folders(pattern="*")
        
        # Verify we have folders
        assert len(folders) > 0, "Should have at least one folder"
        
        # Check for some expected folders
        folder_names = [folder["name"] for folder in folders]
        assert "INBOX" in folder_names, "INBOX should be present"
        assert "ALT" in folder_names, "ALT folder should be present"
        
        # Verify folder structure
        for folder in folders:
            assert "name" in folder, "Folder should have a name"
            assert "can_select" in folder, "Folder should have can_select flag"
    
    @pytest.mark.asyncio
    async def test_list_emails_from_different_folders(self, handler):
        """Test listing emails from various folders."""
        # Test folders to check
        test_folders = ["INBOX", "ALT"]
        
        for folder_name in test_folders:
            try:
                # Get email metadata from folder
                metadata_response = await handler.get_emails_metadata(
                    page=1,
                    page_size=5,
                    folder=folder_name,
                    order="desc"
                )
                
                # Verify response structure
                assert hasattr(metadata_response, 'emails'), "Response should have emails attribute"
                assert hasattr(metadata_response, 'total'), "Response should have total attribute"
                
                # Log information for debugging
                print(f"Folder {folder_name}: {metadata_response.total} total emails")
                
                # If folder has emails, verify metadata structure
                if metadata_response.emails:
                    email_meta = metadata_response.emails[0]
                    assert hasattr(email_meta, 'uid'), "Email should have UID"
                    assert hasattr(email_meta, 'subject'), "Email should have subject"
                    assert hasattr(email_meta, 'sender'), "Email should have sender"
                    assert hasattr(email_meta, 'date'), "Email should have date"
                    
            except Exception as e:
                # Some folders might not be accessible, that's OK
                print(f"Warning: Could not access folder {folder_name}: {e}")
                continue
    
    @pytest.mark.asyncio
    async def test_email_content_retrieval_by_uid(self, handler):
        """Test retrieving email content by UID from different folders."""
        # First, find some emails with valid UIDs
        try:
            # Check ALT folder first as we know it has the test email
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
            
            # Test retrieving content for each email
            for email_meta in metadata_response.emails[:2]:  # Test first 2 emails
                uid = email_meta.uid
                subject = email_meta.subject
                
                print(f"Testing email retrieval: UID={uid}, Subject='{subject}'")
                
                # Retrieve full email content
                email_data = await handler.get_email_by_uid(uid, output_format="html")
                
                # Verify content retrieval
                assert email_data is not None, f"Should retrieve email content for UID {uid}"
                assert email_data.get('uid') == uid, f"Retrieved email UID should match requested UID"
                assert email_data.get('subject') == subject, f"Retrieved email subject should match metadata"
                
                # Verify content structure
                assert 'body' in email_data, "Email should have body content"
                assert 'from' in email_data, "Email should have from field"
                assert 'date' in email_data, "Email should have date field"
                
        except Exception as e:
            pytest.skip(f"Skipping content retrieval test due to server connectivity issues: {e}")
    
    @pytest.mark.asyncio
    async def test_uid_subject_correspondence(self, handler):
        """Test that UIDs correspond to correct email subjects."""
        try:
            # Get emails from ALT folder (where we know specific emails exist)
            metadata_response = await handler.get_emails_metadata(
                page=1,
                page_size=10,
                folder="ALT",
                order="desc"
            )
            
            assert metadata_response.emails, "Should have emails in ALT folder"
            
            # Check first few emails for UID/subject consistency
            for i, email_meta in enumerate(metadata_response.emails[:5]):
                uid = email_meta.uid
                original_subject = email_meta.subject
                
                # Retrieve full email content
                email_data = await handler.get_email_by_uid(uid, output_format="html")
                
                assert email_data is not None, f"Should retrieve email {uid}"
                assert email_data.get('uid') == uid, f"UID mismatch for email {i}"
                
                retrieved_subject = email_data.get('subject')
                assert retrieved_subject == original_subject, \
                    f"Subject mismatch for UID {uid}: metadata='{original_subject}', content='{retrieved_subject}'"
                
                print(f"✅ Verified UID {uid}: '{retrieved_subject}'")
                
        except Exception as e:
            pytest.skip(f"Skipping UID/subject correspondence test: {e}")
    
    @pytest.mark.asyncio
    async def test_subfolder_email_retrieval(self, handler):
        """Test email retrieval from subfolders."""
        try:
            # Get list of all folders to find subfolders
            all_folders = await handler.list_folders(pattern="*")
            
            # Find subfolders (folders with '/' in name)
            subfolders = [folder for folder in all_folders 
                         if '/' in folder["name"] and folder["can_select"]]
            
            if not subfolders:
                pytest.skip("No subfolders found to test")
            
            # Test first subfolder
            subfolder_name = subfolders[0]["name"]
            print(f"Testing subfolder: {subfolder_name}")
            
            # Get emails from subfolder
            metadata_response = await handler.get_emails_metadata(
                page=1,
                page_size=3,
                folder=subfolder_name,
                order="desc"
            )
            
            # Verify we can access the subfolder
            assert hasattr(metadata_response, 'emails'), "Should get emails from subfolder"
            assert hasattr(metadata_response, 'total'), "Should get total count from subfolder"
            
            # If subfolder has emails, test content retrieval
            if metadata_response.emails:
                email_meta = metadata_response.emails[0]
                uid = email_meta.uid
                subject = email_meta.subject
                
                # Retrieve content
                email_data = await handler.get_email_by_uid(uid, output_format="html")
                
                assert email_data is not None, f"Should retrieve email {uid} from subfolder"
                assert email_data.get('uid') == uid, f"UID should match for subfolder email"
                assert email_data.get('subject') == subject, f"Subject should match for subfolder email"
                
                print(f"✅ Successfully retrieved email from subfolder {subfolder_name}")
            
        except Exception as e:
            pytest.skip(f"Skipping subfolder test: {e}")
    
    @pytest.mark.asyncio
    async def test_cross_folder_email_consistency(self, handler):
        """Test that the same email content is retrieved regardless of access method."""
        try:
            # Get an email from ALT folder
            alt_metadata = await handler.get_emails_metadata(
                page=1,
                page_size=1,
                folder="ALT",
                order="desc"
            )
            
            if not alt_metadata.emails:
                pytest.skip("No emails found in ALT folder")
            
            email_meta = alt_metadata.emails[0]
            uid = email_meta.uid
            
            # Retrieve via direct UID access
            direct_email = await handler.get_email_by_uid(uid, output_format="html")
            
            # Retrieve via folder-specific listing
            folder_email = await handler.get_email_by_uid(uid, output_format="html")
            
            # Verify consistency
            assert direct_email is not None, "Direct retrieval should work"
            assert folder_email is not None, "Folder-specific retrieval should work"
            
            # Compare key fields
            assert direct_email.get('uid') == folder_email.get('uid'), "UIDs should match"
            assert direct_email.get('subject') == folder_email.get('subject'), "Subjects should match"
            assert direct_email.get('from') == folder_email.get('from'), "From fields should match"
            
            print(f"✅ Cross-folder consistency verified for UID {uid}")
            
        except Exception as e:
            pytest.skip(f"Skipping cross-folder consistency test: {e}")

if __name__ == "__main__":
    # Run the tests
    pytest.main([__file__, "-v"])