from datetime import datetime, timedelta
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from mcp_email_server.config import EmailServer, EmailSettings
from mcp_email_server.emails.classic import ClassicEmailHandler, EmailClient
from mcp_email_server.emails.models import EmailMetadata, EmailMetadataPageResponse


@pytest_asyncio.fixture
async def mock_email_client():
    mock_client = AsyncMock(spec=EmailClient)
    return mock_client


@pytest_asyncio.fixture
async def mock_handler(mock_email_client):
    settings = EmailSettings(
        account_name="test",
        full_name="Test User",
        email_address="test@example.com",
        incoming=EmailServer(
            user_name="user",
            password="pass",
            host="imap.example.com",
            port=993,
            use_ssl=True,
        ),
        outgoing=EmailServer(
            user_name="user",
            password="pass",
            host="smtp.example.com",
            port=465,
            use_ssl=True,
        ),
    )
    handler = ClassicEmailHandler(settings)
    handler.incoming_client = mock_email_client
    return handler


class TestEmailMetadata:
    @pytest.mark.asyncio
    async def test_get_emails_metadata_empty(self, mock_handler):
        # Create an async iterator that yields nothing
        async def empty_stream():
            return
            yield  # This makes it an async generator

        mock_handler.incoming_client.get_emails_metadata_stream.return_value = empty_stream()
        mock_handler.incoming_client.get_email_count.return_value = 0

        result = await mock_handler.get_emails_metadata()

        assert isinstance(result, EmailMetadataPageResponse)
        assert result.page == 1
        assert result.page_size == 10
        assert len(result.emails) == 0
        assert result.total == 0

    @pytest.mark.asyncio
    async def test_get_emails_metadata_with_data(self, mock_handler):
        # Mock stream data
        mock_metadata = {
            "uid": "123",
            "subject": "Test Subject",
            "sender": "sender@example.com",
            "recipients": ["recipient@example.com"],
            "date": datetime.now(),
            "flags": ["\\Seen"],
            "size": 1024,
            "has_attachments": False,
        }

        # Create an async iterator that yields the mock metadata
        async def mock_stream():
            yield mock_metadata

        mock_handler.incoming_client.get_emails_metadata_stream.return_value = mock_stream()
        mock_handler.incoming_client.get_email_count.return_value = 1

        result = await mock_handler.get_emails_metadata()

        assert len(result.emails) == 1
        email = result.emails[0]
        assert email.uid == "123"
        assert email.subject == "Test Subject"
        assert email.sender == "sender@example.com"
        assert email.is_read is True
        assert result.total == 1

    @pytest.mark.asyncio
    async def test_get_emails_metadata_pagination(self, mock_handler):
        # Create an async iterator that yields nothing
        async def empty_stream():
            return
            yield  # This makes it an async generator

        mock_handler.incoming_client.get_emails_metadata_stream.return_value = empty_stream()
        mock_handler.incoming_client.get_email_count.return_value = 50

        result = await mock_handler.get_emails_metadata(page=2, page_size=10)

        assert result.page == 2
        assert result.page_size == 10
        assert len(result.emails) == 0
        assert result.total == 50

    @pytest.mark.asyncio
    async def test_email_metadata_from_dict(self):
        data = {
            "uid": "456",
            "subject": "Another Test",
            "sender": "another@example.com",
            "recipients": ["to@example.com"],
            "date": datetime.now() - timedelta(days=1),
            "flags": ["\\Flagged", "\\Seen"],
            "size": 2048,
            "has_attachments": True,
        }

        metadata = EmailMetadata.from_email_metadata_dict(data)

        assert metadata.uid == "456"
        assert metadata.subject == "Another Test"
        assert metadata.is_read is True
        assert metadata.is_flagged is True
        assert metadata.has_attachments is True
        assert len(metadata.recipients) == 1
        assert metadata.size == 2048
