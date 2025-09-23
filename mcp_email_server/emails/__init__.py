import abc
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_email_server.emails.models import EmailMetadataPageResponse, EmailPageResponse


class EmailHandler(abc.ABC):
    @abc.abstractmethod
    async def get_emails(
        self,
        page: int = 1,
        page_size: int = 10,
        before: datetime | None = None,
        after: datetime | None = None,
        subject: str | None = None,
        body: str | None = None,
        text: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        order: str = "desc",
        unread_only: bool = False,
        flagged_only: bool = False,
        output_format: str = "html",
        truncate_body: int | None = None,
        folder: str | None = None,
    ) -> "EmailPageResponse":
        """
        Get emails
        """

    @abc.abstractmethod
    async def get_emails_metadata(
        self,
        page: int = 1,
        page_size: int = 10,
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        order: str = "desc",
        unread_only: bool = False,
        flagged_only: bool = False,
        folder: str | None = None,
    ) -> "EmailMetadataPageResponse":
        """
        Get email metadata without body content
        """

    @abc.abstractmethod
    async def send_email(
        self, recipients: list[str], subject: str, body: str, cc: list[str] | None = None, bcc: list[str] | None = None
    ) -> None:
        """
        Send email
        """

    @abc.abstractmethod
    async def list_folders(self, pattern: str = "*", include_stats: bool = True) -> list[dict[str, Any]]:
        """
        List available folders

        Args:
            pattern: IMAP folder pattern. Use "*" for all folders including subfolders,
                    specific patterns for filtered results.
            include_stats: Whether to include folder statistics (messages count, etc.)
        """

    @abc.abstractmethod
    async def move_to_folder(
        self, uid: str, source_folder: str, target_folder: str, create_if_missing: bool = True
    ) -> bool:
        """
        Move email to specified folder
        """

    @abc.abstractmethod
    async def get_email_by_uid(self, uid: str, folder: str, output_format: str = "html") -> dict[str, Any] | None:
        """
        Get a single email by its UID without truncation
        """

    @abc.abstractmethod
    async def add_flags(self, uids: list[str], folder: str, flags: list[str], silent: bool = False) -> dict[str, bool]:
        """
        Add flags to emails
        """

    @abc.abstractmethod
    async def remove_flags(
        self, uids: list[str], folder: str, flags: list[str], silent: bool = False
    ) -> dict[str, bool]:
        """
        Remove flags from emails
        """

    @abc.abstractmethod
    async def replace_flags(
        self, uids: list[str], folder: str, flags: list[str], silent: bool = False
    ) -> dict[str, bool]:
        """
        Replace all flags on emails
        """

    @abc.abstractmethod
    async def get_emails_metadata_all_folders(
        self,
        page: int = 1,
        page_size: int = 10,
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        order: str = "desc",
        unread_only: bool = False,
        flagged_only: bool = False,
    ) -> "EmailMetadataPageResponse":
        """
        Get email metadata from all folders without body content
        """

    @abc.abstractmethod
    async def get_emails_all_folders(
        self,
        page: int = 1,
        page_size: int = 10,
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        body: str | None = None,
        text: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        order: str = "desc",
        unread_only: bool = False,
        flagged_only: bool = False,
        output_format: str = "html",
        truncate_body: int | None = None,
    ) -> "EmailPageResponse":
        """
        Get emails from all folders with body content
        """

    @abc.abstractmethod
    async def test_connection(self) -> bool:
        """
        Test basic connection to email server
        """
