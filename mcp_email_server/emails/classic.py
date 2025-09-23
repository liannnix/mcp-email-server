import email
import email.utils
import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import datetime
from email.mime.text import MIMEText
from typing import Any

import aioimaplib
import aiosmtplib

from mcp_email_server.config import EmailServer, EmailSettings
from mcp_email_server.config_perf.performance import PerformanceConfig
from mcp_email_server.emails import EmailHandler
from mcp_email_server.emails.models import EmailData, EmailMetadata, EmailMetadataPageResponse, EmailPageResponse
from mcp_email_server.emails.parallel import ParallelFolderProcessor
from mcp_email_server.emails.pool.connection_pool import IMAPConnectionPool
from mcp_email_server.log import logger

# Special value to indicate search across all folders
ALL_FOLDERS = ""


def decode_mime_header(header: str) -> str:
    """Decode MIME encoded-word headers like =?utf-8?b?....?="""
    if not header:
        return header

    # First, join multiline headers by removing line breaks and extra spaces
    header = " ".join(header.split())

    # Check if it's a MIME encoded-word
    if "=?" in header and "?=" in header:
        try:
            from email.header import decode_header

            decoded_parts = []
            for part, encoding in decode_header(header):
                if isinstance(part, bytes):
                    if encoding:
                        try:
                            decoded_parts.append(part.decode(encoding))
                        except UnicodeDecodeError:
                            # Fallback to utf-8 with error replacement
                            decoded_parts.append(part.decode("utf-8", errors="replace"))
                    else:
                        # Try common encodings
                        for enc in ["utf-8", "latin-1", "cp1251", "ascii"]:
                            try:
                                decoded_parts.append(part.decode(enc))
                                break
                            except UnicodeDecodeError:
                                continue
                        else:
                            decoded_parts.append(part.decode("utf-8", errors="replace"))
                else:
                    # Handle string parts that might contain additional encoded parts
                    if "=?" in part and "?=" in part:
                        # Recursively decode nested encoded parts
                        decoded_parts.append(decode_mime_header(part))
                    else:
                        decoded_parts.append(part)

            # Join and clean up the result
            result = "".join(decoded_parts)  # Join without spaces for proper concatenation
            # Remove extra spaces and normalize
            result = " ".join(result.split())
            return result
        except Exception as e:
            logger.debug(f"Failed to decode MIME header '{header}': {e}")
            # If decoding fails, return original but clean up spaces
            return " ".join(header.split())

    # For non-MIME headers, just clean up extra spaces
    return " ".join(header.split())


def is_valid_folder_name(name: str) -> bool:
    """Check if folder name is valid and not an IMAP artifact."""
    if not name or not isinstance(name, str):
        return False

    # Skip IMAP completion messages and artifacts
    invalid_patterns = [
        "completed",
        "list completed",
        "ok",
        "bye",
        "bad",
        "no",
        "secs",
        "seconds",
        "select",
        "fetch",
        "search",
        "uid",
        "status",
        "expunge",
        "copy",
        "move",
        "create",
        "delete",
        "rename",
        "subscribe",
        "unsubscribe",
        "append",
        "check",
        "close",
        "examine",
        "idle",
        "namespace",
        "xlist",
    ]

    name_lower = name.lower()

    # Check for IMAP command artifacts
    if any(pattern in name_lower for pattern in invalid_patterns):
        return False

    # Check for invalid characters
    if any(c in name for c in ["(", ")", "[", "]", "{", "}", '"', "'", "=", "?", "*", "%"]):
        return False

    # Check for numeric-only or very short names
    if name.isdigit() or len(name.strip()) < 2:
        return False

    return not (name.isdigit() or len(name.strip()) < 2)


class EmailClient:
    def __init__(self, email_server: EmailServer, sender: str | None = None):
        self.email_server = email_server
        self.sender = sender or email_server.user_name

        # IMAP: Create SSL context based on verify_ssl setting
        self.imap_ssl_context = None
        if self.email_server.use_ssl and not self.email_server.verify_ssl:
            import ssl

            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            self.imap_ssl_context = ssl_context

        self.imap_class = aioimaplib.IMAP4_SSL if self.email_server.use_ssl else aioimaplib.IMAP4

        # SMTP: Store verify_ssl setting
        self.smtp_use_tls = self.email_server.use_ssl
        self.smtp_start_tls = self.email_server.start_ssl
        self.smtp_verify_ssl = self.email_server.verify_ssl

        # Performance optimization components
        self.performance_config = PerformanceConfig()
        self.connection_pool = IMAPConnectionPool(
            **self.performance_config.get_connection_pool_config(),
            ssl_context=self.imap_ssl_context,
            use_starttls=self.email_server.start_ssl and not self.email_server.use_ssl,
        )
        self.parallel_processor = ParallelFolderProcessor(**self.performance_config.get_parallel_processor_config())

    @asynccontextmanager
    async def imap_connection(self, select_folder: str = ALL_FOLDERS):
        """Reusable IMAP connection context manager with connection pool support"""
        if self.performance_config.connection_pool_enabled:
            # Use connection pool
            async with self.connection_pool.get_connection(
                self.email_server.host, self.email_server.port, self.email_server.user_name, self.email_server.password
            ) as imap:
                # Select folder if specified
                if select_folder:
                    logger.debug(f"Selecting IMAP folder: {select_folder}")
                    select_result = await imap.select(select_folder)

                    # Verify the folder was actually selected
                    if hasattr(select_result, "result") and select_result.result == "OK":
                        logger.debug(f"Successfully selected folder: {select_folder}")
                    else:
                        logger.error(f"Failed to select folder {select_folder}: {select_result}")
                        raise ValueError(f"Failed to select folder {select_folder}")

                yield imap
        else:
            # Fallback to original implementation
            imap = self.imap_class(self.email_server.host, self.email_server.port, ssl_context=self.imap_ssl_context)
            try:
                # Establish connection
                await imap._client_task
                await imap.wait_hello_from_server()

                # Login
                await imap.login(self.email_server.user_name, self.email_server.password)

                # Optional IMAP ID for compatibility
                try:
                    await imap.id(name="mcp-email-server", version="1.0.0")
                except Exception as e:
                    logger.warning(f"IMAP ID command failed: {e!s}")

                # Select folder if specified
                if select_folder:
                    logger.debug(f"Selecting IMAP folder: {select_folder}")
                    select_result = await imap.select(select_folder)

                    # Verify the folder was actually selected
                    if hasattr(select_result, "result") and select_result.result == "OK":
                        logger.debug(f"Successfully selected folder: {select_folder}")
                    else:
                        logger.error(f"Failed to select folder {select_folder}: {select_result}")
                        raise ValueError(f"Failed to select folder {select_folder}")

                yield imap

            finally:
                try:
                    await imap.logout()
                except Exception as e:
                    logger.info(f"Error during logout: {e}")

    async def _fetch_email_data(
        self, imap, identifier: str, by_uid: bool = True, include_flags: bool = True
    ) -> tuple[bytes | None, list[str]]:
        """Unified email fetching with multiple format fallbacks"""

        # Use UID fetch for UID-based requests, regular fetch for sequence numbers
        if by_uid:
            # For UID requests, we need to use imap.uid with 'FETCH' as first argument
            def uid_fetch_cmd(uid, fetch_format):
                return imap.uid("FETCH", uid, fetch_format)

            fetch_cmd = uid_fetch_cmd
        else:
            fetch_cmd = imap.fetch

        # Determine fetch formats based on needs
        if include_flags:
            # For flags + content, we need to use simpler formats that the server supports
            fetch_formats = ["BODY.PEEK[]", "RFC822", "BODY[]", "(BODY.PEEK[])"]
            # Flags will be extracted separately if needed
        else:
            fetch_formats = ["BODY.PEEK[]", "(BODY.PEEK[])", "BODY[]", "RFC822"]

        # Try each format until we get content
        for fetch_format in fetch_formats:
            try:
                response = await fetch_cmd(identifier, fetch_format)

                if response and response.result == "OK" and response.lines:
                    raw_email, flags_data = self._extract_email_and_flags(response.lines)

                    if raw_email and len(raw_email) > 10:  # Validate content
                        logger.debug(f"Successfully fetched email with format: {fetch_format}")
                        return raw_email, flags_data
                    else:
                        logger.debug(f"Format {fetch_format} returned OK but no content extracted")
                        logger.debug(f"Response lines: {len(response.lines)}")
                        for i, line in enumerate(response.lines):
                            if hasattr(line, "__len__"):
                                logger.debug(f"Line {i}: {type(line).__name__}, length: {len(line)}")
                                if isinstance(line, bytes) and len(line) < 100:
                                    logger.debug(f"Line {i} content: {line!r}")
                            else:
                                logger.debug(f"Line {i}: {type(line).__name__}, no length")

            except Exception as e:
                logger.debug(f"Fetch format {fetch_format} failed: {e}")
                continue

        return None, []

    def _extract_email_and_flags(self, response_lines) -> tuple[bytes | None, list[str]]:
        """Extract email content and flags from IMAP response"""
        raw_email = None
        flags_data = []

        # Extract flags from response
        for item in response_lines:
            # Convert bytes to string if needed
            item_str = item.decode("utf-8") if isinstance(item, bytes) else item
            if isinstance(item_str, str) and "FLAGS" in item_str:
                flags_match = re.search(r"FLAGS \(([^)]*)\)", item_str)
                if flags_match:
                    flags_str = flags_match.group(1)
                    flags_data = [flag.strip().replace("\\", "") for flag in flags_str.split() if flag.strip()]
                    logger.debug(f"Parsed flags from '{flags_str}' -> {flags_data}")
                break

        # Find email content - search through all items for the largest byte array
        logger.debug("Searching through all response lines for email content")
        candidate_email = None
        candidate_size = 0

        for i, item in enumerate(response_lines):
            if isinstance(item, bytes | bytearray) and len(item) > 100:  # Reasonable minimum for email
                # Skip IMAP protocol responses
                if isinstance(item, bytes) and b"FETCH" in item:
                    logger.debug(f"Skipping protocol response at index {i}, length: {len(item)}")
                    continue

                # Track the largest candidate
                if len(item) > candidate_size:
                    candidate_email = item
                    candidate_size = len(item)
                    logger.debug(f"Found email candidate at index {i}, length: {len(item)}")

        if candidate_email:
            raw_email = bytes(candidate_email) if isinstance(candidate_email, bytearray) else candidate_email
            logger.debug(f"Selected email content, length: {len(raw_email)}")
        else:
            logger.debug("No email content candidate found")

        return raw_email, flags_data

    async def get_single_email(
        self,
        uid: str,
        output_format: str = "html",
        truncate_body: int | None = None,
        imap=None,
        folder: str | None = None,
    ) -> dict[str, Any] | None:
        """Get a single email by UID - unified method used by both streaming and direct retrieval"""

        async def _fetch_and_parse(imap_conn) -> dict[str, Any] | None:
            try:
                raw_email, flags_data = await self._fetch_email_data(imap_conn, uid, by_uid=True, include_flags=True)

                if raw_email:
                    try:
                        return self._parse_email_data(raw_email, uid, flags_data, output_format, truncate_body)
                    except Exception as e:
                        logger.error(f"Error parsing email {uid}: {e}")
                        return None
                else:
                    logger.warning(f"No email content found for UID {uid} - email may have been deleted")
                    return None
            except Exception as e:
                logger.error(f"Error fetching email {uid}: {e}")
                return None

        # Use provided IMAP connection or create a new one
        if imap is not None:
            return await _fetch_and_parse(imap)
        else:
            if not folder:
                raise ValueError("Folder must be specified when getting email by UID")
            async with self.imap_connection(select_folder=folder) as imap:
                return await _fetch_and_parse(imap)

    def _parse_email_data(
        self, raw_email: bytes, uid: str, flags: list[str], output_format: str, truncate_body: int | None
    ) -> dict[str, Any]:
        """Parse raw email data into structured format."""
        from email.parser import BytesParser

        # Parse the email
        parser = BytesParser()
        email_message = parser.parsebytes(raw_email)

        # Extract headers
        subject, sender, date = self._parse_email_headers(email_message)

        # Decode MIME encoded headers
        subject = decode_mime_header(subject)
        sender = decode_mime_header(sender)

        # Extract recipients (To, Cc)
        to = email_message.get("To", "")
        cc = email_message.get("Cc", "")
        recipients = []
        from email.utils import getaddresses

        # Decode MIME encoded recipient fields
        to = decode_mime_header(to)
        cc = decode_mime_header(cc)

        if to:
            recipients.extend([addr[1] for addr in getaddresses([to])])
        if cc:
            recipients.extend([addr[1] for addr in getaddresses([cc])])

        # Extract content
        if email_message.is_multipart():
            content, content_type, attachments, text_part = self._extract_multipart_content(email_message)
        else:
            content, content_type = self._extract_single_part_content(email_message)
            attachments = []
            text_part = ""

        # Truncate body if needed
        if truncate_body and len(content) > truncate_body:
            content = content[:truncate_body] + "..."
            if text_part and len(text_part) > truncate_body:
                text_part = text_part[:truncate_body] + "..."

        # Determine final body format
        body_format = "text/plain"

        # Import utilities for markdown conversion
        from mcp_email_server.utils.html_converter import html_to_markdown

        if output_format == "html":
            # Prefer HTML if available, otherwise keep text
            if content_type == "text/html":
                body_format = "text/html"
            elif content_type == "text/plain":
                # For plain text in HTML output, we keep it as plain text unless conversion is explicitly needed
                # or we could convert it to HTML if needed, but for now let's keep it simple
                body_format = "text/plain"
        elif output_format == "markdown":
            # Always convert to markdown and choose the most informative version
            if content_type == "text/html" and text_part:
                # Both HTML and plain text available - convert both to markdown and choose better one
                html_markdown = html_to_markdown(content)
                text_markdown = text_part  # Plain text is already markdown-friendly

                # Choose the version with more meaningful content (non-empty lines, more text)
                html_lines = [line.strip() for line in html_markdown.split("\n") if line.strip()]
                text_lines = [line.strip() for line in text_markdown.split("\n") if line.strip()]

                content = (
                    html_markdown if len(html_lines) > len(text_lines) * 0.8 else text_markdown
                )  # HTML has at least 80% of text's content
                body_format = "markdown"
            elif content_type == "text/html":
                # Only HTML available - convert to markdown
                content = html_to_markdown(content)
                body_format = "markdown"
            elif content_type == "text/plain":
                # Plain text - keep as is (already markdown-friendly)
                body_format = "markdown"
            else:
                # Unknown format - keep as is
                body_format = content_type

        return {
            "uid": uid,
            "subject": subject,
            "from": sender,
            "to": to,
            "cc": cc,
            "recipients": recipients,
            "date": date,
            "body": content,
            "body_format": body_format,
            "attachments": attachments,
            "flags": flags,
        }

    def _parse_email_headers(self, email_message) -> tuple[str, str, datetime]:
        """Extract email headers and parse date."""
        subject = email_message.get("Subject", "")
        sender = email_message.get("From", "")
        date_str = email_message.get("Date", "")

        # Convert Header objects to strings
        if hasattr(subject, "__str__"):
            subject = str(subject)
        if hasattr(sender, "__str__"):
            sender = str(sender)
        if hasattr(date_str, "__str__"):
            date_str = str(date_str)

        # Parse date
        try:
            date_tuple = email.utils.parsedate_tz(date_str)
            date = datetime.fromtimestamp(email.utils.mktime_tz(date_tuple)) if date_tuple else datetime.now()
        except Exception:
            date = datetime.now()

        return subject, sender, date

    def _decode_part_content(self, part) -> str:
        """Decode email part content with proper charset handling."""
        body_part: bytes | None = part.get_payload(decode=True)
        if not body_part:
            return ""

        charset = part.get_content_charset("utf-8")
        try:
            return body_part.decode(str(charset))
        except UnicodeDecodeError:
            return body_part.decode("utf-8", errors="replace")

    def _process_email_part(
        self, part, html_part: str, text_part: str, attachments: list[dict[str, Any]]
    ) -> tuple[str, str]:
        """Process a single email part and return updated html/text content."""
        part_content_type = part.get_content_type()
        content_disposition = str(part.get("Content-Disposition", ""))

        # Handle attachments
        if "attachment" in content_disposition:
            filename = part.get_filename()
            if filename:
                attachments.append(filename)
        # Handle HTML parts
        elif part_content_type == "text/html":
            if not html_part:  # Only take first HTML part
                html_part = self._decode_part_content(part)
        # Handle text parts
        elif part_content_type == "text/plain":
            if not text_part:  # Only take first text part
                text_part = self._decode_part_content(part)

        return html_part, text_part

    def _extract_multipart_content(self, email_message) -> tuple[str, str, list[dict[str, Any]]]:
        """Extract content and attachments from multipart email."""
        html_part = ""
        text_part = ""
        attachments: list[dict[str, Any]] = []

        for part in email_message.walk():
            html_part, text_part = self._process_email_part(part, html_part, text_part, attachments)

        # Return both parts for later processing
        if html_part and text_part:
            return html_part, "text/html", attachments, text_part
        elif html_part:
            return html_part, "text/html", attachments, ""
        elif text_part:
            return text_part, "text/plain", attachments, ""
        else:
            return "", "text/plain", attachments, ""

    def _extract_single_part_content(self, email_message) -> tuple[str, str]:
        """Extract content from single-part email."""
        content_type = email_message.get_content_type() or "text/plain"
        payload = email_message.get_payload(decode=True)
        body = ""

        if payload:
            charset = email_message.get_content_charset("utf-8")
            try:
                body = payload.decode(charset)
            except UnicodeDecodeError:
                body = payload.decode("utf-8", errors="replace")

        return body, content_type

    async def _get_email_metadata(self, imap, uid: str) -> dict[str, Any] | None:
        """Fetch email metadata (headers + flags + size) without body content."""
        try:
            # Fetch headers, flags, and size without body
            fetch_response = await imap.uid("fetch", uid, "(UID BODY.PEEK[HEADER] FLAGS RFC822.SIZE)")

            if not hasattr(fetch_response, "result") or fetch_response.result != "OK":
                logger.error(f"Failed to fetch metadata for UID {uid}: {fetch_response}")
                return None

            # Parse response
            if not hasattr(fetch_response, "lines"):
                logger.error(f"Invalid response format for UID {uid}: {fetch_response}")
                return None

            lines = fetch_response.lines
            if not lines:
                return None

            # Extract flags
            flags = []
            for line in lines:
                line_str = line.decode("utf-8", errors="ignore")
                if "FLAGS" in line_str:
                    import re

                    flags_match = re.search(r"FLAGS\s*\(([^)]*)\)", line_str)
                    if flags_match:
                        flags = [f.strip().replace("\\", "") for f in flags_match.group(1).split()]
                    break

            # Extract headers (find the HEADER part)
            header_data = None
            # Пробуем найти заголовки в ответе
            for i, line in enumerate(lines):
                if isinstance(line, bytes | bytearray):
                    line_str = line.decode("utf-8", errors="ignore")
                    # Ищем строку, которая содержит информацию o заголовках
                    if "BODY[HEADER]" in line_str.upper() and i + 1 < len(lines):
                        next_line = lines[i + 1]
                        if isinstance(next_line, bytes | bytearray):
                            # Проверяем, что это действительно заголовки
                            header_str = next_line.decode("utf-8", errors="ignore").upper()
                            if "FROM:" in header_str or "SUBJECT:" in header_str or "DATE:" in header_str:
                                header_data = next_line
                                break

            if not header_data:
                return None

            # Parse headers
            from email.parser import BytesParser

            parser = BytesParser()
            msg = parser.parsebytes(header_data)

            subject = msg.get("Subject", "")
            if isinstance(subject, bytes):
                try:
                    subject = subject.decode("utf-8")
                except UnicodeDecodeError:
                    subject = subject.decode("utf-8", errors="replace")
            # Join multiline subject before decoding
            if isinstance(subject, str):
                subject = " ".join(subject.split())
            # Decode MIME encoded subject
            subject = decode_mime_header(subject)

            sender = msg.get("From", "")
            if isinstance(sender, bytes):
                try:
                    sender = sender.decode("utf-8")
                except UnicodeDecodeError:
                    sender = sender.decode("utf-8", errors="replace")
            # Decode MIME encoded sender
            sender = decode_mime_header(sender)

            date_str = msg.get("Date", "")

            # Parse date
            from email.utils import mktime_tz, parsedate_tz

            date_tuple = parsedate_tz(date_str)
            if date_tuple:
                try:
                    date = datetime.fromtimestamp(mktime_tz(date_tuple))
                except (ValueError, OverflowError, OSError):
                    # Если возникает ошибка при преобразовании, используем текущую дату
                    date = datetime.now()
            else:
                date = datetime.now()

            # Extract recipients (To, Cc)
            to = msg.get("To", "")
            cc = msg.get("Cc", "")
            recipients = []

            # Decode MIME encoded recipient fields
            to = decode_mime_header(to)
            cc = decode_mime_header(cc)

            if to:
                from email.utils import getaddresses

                recipients.extend([addr[1] for addr in getaddresses([to])])
            if cc:
                recipients.extend([addr[1] for addr in getaddresses([cc])])

            # Check for attachments (look for Content-Type multipart/mixed or similar)
            has_attachments = (
                "multipart" in msg.get("Content-Type", "")
                or any(part.get_content_maintype() == "multipart" for part in msg.walk())
                if msg.is_multipart()
                else False
            )

            # Extract size from response
            size = 0
            for line in lines:
                line_str = line.decode("utf-8", errors="ignore")
                if "RFC822.SIZE" in line_str:
                    import re

                    size_match = re.search(r"RFC822.SIZE\s+(\d+)", line_str)
                    if size_match:
                        size = int(size_match.group(1))
                    break

            return {
                "uid": uid,
                "subject": subject,
                "sender": sender,
                "recipients": recipients,
                "date": date,
                "flags": flags,
                "size": size,
                "has_attachments": has_attachments,
            }
        except Exception as e:
            logger.error(f"Error fetching metadata for UID {uid}: {e}")
            return None

    async def get_emails_metadata_stream(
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
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Stream email metadata without body content."""
        effective_folder = folder or ALL_FOLDERS

        # If searching across all folders, use the all-folders method
        if effective_folder == ALL_FOLDERS:
            async for email_data in self._stream_emails_from_all_folders(
                before=before,
                since=since,
                subject=subject,
                from_address=from_address,
                to_address=to_address,
                unread_only=unread_only,
                flagged_only=flagged_only,
            ):
                yield email_data
            return

        # Search in specific folder
        async with self.imap_connection(select_folder=effective_folder) as imap:
            search_criteria = self._build_search_criteria(
                before,
                since,
                subject=subject,
                body=None,
                text=None,
                from_address=from_address,
                to_address=to_address,
                unread_only=unread_only,
                flagged_only=flagged_only,
            )

            response, messages = await imap.uid_search(*search_criteria)

            # Проверяем результат поиска
            if hasattr(response, "result") and response.result != "OK":
                logger.error(f"Search failed: {response}")
                return

            # Проверяем, есть ли сообщения
            if not messages or not messages[0]:
                logger.debug("No messages found for search criteria")
                return

            # Parse UIDs
            message_ids: list[bytes | str] = messages[0].split()

            # Sort UIDs numerically to ensure correct order
            try:
                message_ids = sorted(message_ids, key=lambda x: int(x.decode("utf-8") if isinstance(x, bytes) else x))
            except (ValueError, TypeError):
                # If sorting fails, continue with original order
                logger.warning("Failed to sort message IDs numerically")

            if order == "desc":
                message_ids.reverse()

            start = (page - 1) * page_size
            end = start + page_size

            for message_id in message_ids[start:end]:
                uid = message_id.decode("utf-8") if isinstance(message_id, bytes) else message_id
                metadata = await self._get_email_metadata(imap, uid)
                if metadata:
                    yield metadata

    async def get_emails_stream(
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
        folder: str | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        effective_folder = folder or ALL_FOLDERS
        async with self.imap_connection(select_folder=effective_folder) as imap:
            search_criteria = self._build_search_criteria(
                before, since, subject, body, text, from_address, to_address, unread_only, flagged_only
            )
            logger.info(f"Get: Search criteria: {search_criteria}")

            # Search for messages - use UID SEARCH for better compatibility
            response, messages = await imap.uid_search(*search_criteria)
            logger.debug(f"Search response status: {response}")

            # Check if the search command failed
            if response and hasattr(response, "result") and response.result != "OK":
                logger.error(f"IMAP search failed with result: {response.result}")
                logger.error(f"Search criteria: {search_criteria}")
                if messages:
                    logger.error(f"Error details: {messages}")
                message_ids: list[str] = []
                # Early return on search failure
                return

            # Handle empty or None responses
            if not messages or not messages[0]:
                logger.warning("No messages returned from search")
                message_ids = []
            else:
                # Debug log the raw response
                logger.debug(f"Raw search response: {messages}")
                logger.debug(f"messages[0] type: {type(messages[0])}, value: {messages[0]}")

                # Validate that we have UIDs (should be numeric)
                try:
                    # First try to split the response
                    potential_ids = messages[0].split()

                    # Verify at least one ID is numeric (UIDs should be numbers)
                    if potential_ids:
                        # Decode first ID and check if numeric
                        first_id = (
                            potential_ids[0].decode("utf-8")
                            if isinstance(potential_ids[0], bytes)
                            else str(potential_ids[0])
                        )
                        int(first_id)  # Will raise ValueError if not numeric

                    message_ids = potential_ids
                    logger.info(f"Found {len(message_ids)} message IDs")
                    logger.debug(f"Parsed message IDs: {message_ids[:10] if len(message_ids) > 10 else message_ids}")
                except (ValueError, AttributeError):
                    # Not valid UIDs - likely an error message
                    logger.error(f"Invalid IMAP search response (expected UIDs): {messages[0]}")
                    logger.error(f"Search criteria that triggered this: {search_criteria}")
                    message_ids = []

            # Sort UIDs numerically to ensure correct order
            try:
                message_ids = sorted(message_ids, key=lambda x: int(x.decode("utf-8") if isinstance(x, bytes) else x))
            except (ValueError, TypeError):
                # If sorting fails, continue with original order
                logger.warning("Failed to sort message IDs numerically")

            start = (page - 1) * page_size
            end = start + page_size

            if order == "desc":
                message_ids.reverse()

            # Fetch each message using unified single email method
            for _, message_id in enumerate(message_ids[start:end]):
                try:
                    # Convert message_id from bytes to string
                    message_id_str = message_id.decode("utf-8") if isinstance(message_id, bytes) else message_id

                    # Use unified get_single_email method with shared IMAP connection
                    try:
                        email_data = await self.get_single_email(
                            message_id_str, output_format, truncate_body, imap=imap
                        )

                        if email_data:
                            yield email_data
                        else:
                            logger.warning(f"Failed to retrieve email with UID {message_id_str} - skipping")
                    except Exception as e:
                        logger.warning(f"Error retrieving email {message_id_str}: {e} - skipping")

                except Exception as e:
                    logger.error(f"Error processing email {message_id}: {e!s}")

    @staticmethod
    def _build_date_criteria(before: datetime | None, since: datetime | None) -> list[str]:
        """Build date-based search criteria."""
        criteria = []
        if before:
            criteria.extend(["BEFORE", before.strftime("%d-%b-%Y").upper()])
        if since:
            criteria.extend(["SINCE", since.strftime("%d-%b-%Y").upper()])
        return criteria

    @staticmethod
    def _build_content_criteria(
        subject: str | None, body: str | None, text: str | None, from_address: str | None, to_address: str | None
    ) -> list[str]:
        """Build content-based search criteria."""
        criteria = []
        # Add quotes for text content to handle spaces and special characters
        if subject:
            criteria.extend(["SUBJECT", f'"{subject}"'])
        if body:
            criteria.extend(["BODY", f'"{body}"'])
        if text:
            criteria.extend(["TEXT", f'"{text}"'])
        if from_address:
            criteria.extend(["FROM", f'"{from_address}"'])
        if to_address:
            criteria.extend(["TO", f'"{to_address}"'])
        return criteria

    @staticmethod
    def _build_flag_criteria(unread_only: bool, flagged_only: bool) -> list[str]:
        """Build flag-based search criteria."""
        criteria = []
        if unread_only:
            criteria.append("UNSEEN")
        if flagged_only:
            criteria.append("FLAGGED")
        return criteria

    @staticmethod
    def _build_search_criteria(
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        body: str | None = None,
        text: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        unread_only: bool = False,
        flagged_only: bool = False,
    ):
        """Build comprehensive search criteria for IMAP search."""
        search_criteria = []

        # Add date criteria
        search_criteria.extend(EmailClient._build_date_criteria(before, since))

        # Add content criteria
        search_criteria.extend(EmailClient._build_content_criteria(subject, body, text, from_address, to_address))

        # Add flag criteria
        search_criteria.extend(EmailClient._build_flag_criteria(unread_only, flagged_only))

        # If no specific criteria, search for ALL
        if not search_criteria:
            search_criteria = ["ALL"]

        return search_criteria

    async def get_email_count(
        self,
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        body: str | None = None,
        text: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        unread_only: bool = False,
        flagged_only: bool = False,
        folder: str | None = None,
    ) -> int:
        effective_folder = folder or ALL_FOLDERS

        # If searching across all folders, use parallel processing
        if effective_folder == ALL_FOLDERS:
            # Get list of all folders
            folders = await self.list_folders("*", include_stats=False)  # No need for stats here
            selectable_folders = [folder_info["name"] for folder_info in folders if folder_info.get("can_select", True)]

            # Use parallel processing for better performance
            import asyncio

            async def count_folder_emails(folder_name: str) -> int:
                """Count emails in a single folder."""
                try:
                    async with self.imap_connection(select_folder=folder_name) as imap:
                        search_criteria = self._build_search_criteria(
                            before, since, subject, body, text, from_address, to_address, unread_only, flagged_only
                        )
                        response, messages = await imap.uid_search(*search_criteria)

                        if response and hasattr(response, "result") and response.result != "OK":
                            logger.warning(f"IMAP count search failed in folder {folder_name}: {response.result}")
                            return 0

                        if not messages or not messages[0]:
                            return 0

                        # Validate we have UIDs, not an error message
                        try:
                            potential_ids = messages[0].split()
                            if potential_ids:
                                # Check first ID is numeric
                                first_id = (
                                    potential_ids[0].decode("utf-8")
                                    if isinstance(potential_ids[0], bytes)
                                    else str(potential_ids[0])
                                )
                                int(first_id)
                            return len(potential_ids)
                        except (ValueError, AttributeError):
                            logger.warning(f"Invalid count response in folder {folder_name}: {messages[0]}")
                            return 0
                except Exception as e:
                    logger.warning(f"Failed to count emails in folder {folder_name}: {e}")
                    return 0

            # Process folders in parallel with limited concurrency
            semaphore = asyncio.Semaphore(10)  # Limit to 10 concurrent connections

            async def bounded_count_folder(folder_name: str) -> int:
                async with semaphore:
                    return await count_folder_emails(folder_name)

            # Run all folder count requests in parallel
            tasks = [bounded_count_folder(folder_name) for folder_name in selectable_folders]
            folder_counts = await asyncio.gather(*tasks, return_exceptions=True)

            # Sum up all counts, handling exceptions
            total_count = 0
            for count in folder_counts:
                if isinstance(count, int):
                    total_count += count
                elif isinstance(count, Exception):
                    logger.warning(f"Folder count failed: {count}")

            return total_count
        else:
            # Search in specific folder
            async with self.imap_connection(select_folder=effective_folder) as imap:
                search_criteria = self._build_search_criteria(
                    before, since, subject, body, text, from_address, to_address, unread_only, flagged_only
                )
                logger.info(f"Count: Search criteria: {search_criteria}")
                # Search for messages and count them - use UID SEARCH for consistency
                response, messages = await imap.uid_search(*search_criteria)

                # Check if search failed
                if response and hasattr(response, "result") and response.result != "OK":
                    logger.error(f"IMAP count search failed with result: {response.result}")
                    logger.error(f"Search criteria: {search_criteria}")
                    return 0

                if not messages or not messages[0]:
                    return 0

                # Validate we have UIDs, not an error message
                try:
                    potential_ids = messages[0].split()
                    if potential_ids:
                        # Check first ID is numeric
                        first_id = (
                            potential_ids[0].decode("utf-8")
                            if isinstance(potential_ids[0], bytes)
                            else str(potential_ids[0])
                        )
                        int(first_id)
                    return len(potential_ids)
                except (ValueError, AttributeError):
                    logger.error(f"Invalid count response: {messages[0]}")
                    return 0

    async def _stream_emails_from_all_folders(
        self,
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        unread_only: bool = False,
        flagged_only: bool = False,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Stream emails from all folders."""
        # Get list of all folders
        folders = await self.list_folders("*", include_stats=False)  # No need for stats here
        selectable_folders = [folder_info["name"] for folder_info in folders if folder_info.get("can_select", True)]

        # Process folders in parallel for better performance
        import asyncio

        async def stream_folder_emails(folder_name: str) -> list[dict[str, Any]]:
            """Stream emails from a single folder."""
            try:
                emails = []
                async for email_data in self.get_emails_metadata_stream(
                    before=before,
                    since=since,
                    subject=subject,
                    from_address=from_address,
                    to_address=to_address,
                    unread_only=unread_only,
                    flagged_only=flagged_only,
                    folder=folder_name,
                ):
                    emails.append(email_data)
                return emails
            except Exception as e:
                logger.warning(f"Failed to stream emails from folder {folder_name}: {e}")
                return []

        # Process folders in parallel with limited concurrency
        semaphore = asyncio.Semaphore(10)  # Limit to 10 concurrent connections

        async def bounded_stream_folder(folder_name: str) -> list[dict[str, Any]]:
            async with semaphore:
                return await stream_folder_emails(folder_name)

        # Run all folder stream requests in parallel
        tasks = [bounded_stream_folder(folder_name) for folder_name in selectable_folders]
        all_folder_emails = await asyncio.gather(*tasks, return_exceptions=True)

        # Yield emails from all folders
        for folder_emails in all_folder_emails:
            if isinstance(folder_emails, list):
                for email_data in folder_emails:
                    yield email_data
            elif isinstance(folder_emails, Exception):
                logger.warning(f"Folder streaming failed: {folder_emails}")

    async def list_folders(self, pattern: str = "*", include_stats: bool = True) -> list[dict[str, Any]]:
        """List all IMAP folders with details.

        Args:
            pattern: IMAP folder pattern. Use "*" for all folders including subfolders,
                    specific patterns for filtered results.
            include_stats: Whether to include folder statistics (messages count, etc.)
        """
        async with self.imap_connection(select_folder="") as imap:
            # List folders matching pattern
            # list() expects reference_name and mailbox_pattern
            _, folders = await imap.list('""', pattern)

            folder_info = []

            for folder in folders:
                if isinstance(folder, bytes):
                    folder_str = folder.decode("utf-8")

                    # Skip IMAP completion messages and other non-folder responses
                    # Only skip actual completion messages, not folders containing these words
                    if any(folder_str.lower().endswith(msg) for msg in ["completed", "list completed", "ok", "bye"]):
                        continue

                    # Parse IMAP LIST response: (\Flags) delimiter folder_name
                    # Example formats:
                    # 1. (\HasNoChildren \UnMarked) "/" WorkInProgress
                    # 2. (\HasNoChildren) "/" "Folder Name"
                    # 3. (\Noselect) "/" "Folder Name"

                    # Try pattern 1: (flags) delimiter name (no quotes)
                    match = re.match(r"\(([^)]*)\)\s+([^\s]+)\s+(.+)$", folder_str)
                    if match:
                        flags, delimiter, name = match.groups()
                        # Remove quotes from delimiter and name if present
                        delimiter = delimiter.strip('"')
                        name = name.strip('"')
                        if is_valid_folder_name(name):
                            folder_info.append({
                                "name": name,
                                "delimiter": delimiter,
                                "flags": flags.split() if flags else [],
                                "can_select": "\\Noselect" not in flags,
                            })
                        continue

                    # Try pattern 2: (flags) "delimiter" "folder name"
                    match = re.match(r'\(([^)]*)\)\s+"([^"]+)"\s+"([^"]+)"', folder_str)
                    if match:
                        flags, delimiter, name = match.groups()
                        if is_valid_folder_name(name):
                            folder_info.append({
                                "name": name,
                                "delimiter": delimiter,
                                "flags": flags.split() if flags else [],
                                "can_select": "\\Noselect" not in flags,
                            })
                        continue

                    # Fallback: extract last part as folder name
                    parts = folder_str.split()
                    if len(parts) >= 3:
                        name = parts[-1].strip('"')
                        if is_valid_folder_name(name):
                            folder_info.append({
                                "name": name,
                                "delimiter": "/",
                                "flags": [],
                                "can_select": True,
                            })

            # Get folder statistics only if requested
            if include_stats:
                # Process folders in parallel for better performance
                import asyncio

                async def get_folder_status(folder: dict[str, Any]) -> dict[str, Any]:
                    """Get status for a single folder."""
                    if not folder["can_select"]:
                        folder["total_messages"] = 0
                        folder["unseen_messages"] = 0
                        folder["recent_messages"] = 0
                        return folder

                    # Skip folders with invalid names that can't be selected
                    folder_name = folder.get("name")
                    if (
                        not folder_name
                        or not isinstance(folder_name, str)
                        or any(c in folder_name for c in ["(", ")", "[", "]", "{", "}", '"', "'"])
                    ):
                        folder["total_messages"] = 0
                        folder["unseen_messages"] = 0
                        folder["recent_messages"] = 0
                        return folder

                    try:
                        async with self.imap_connection(select_folder=folder_name) as folder_imap:
                            # Get total messages
                            status_result = await folder_imap.status(folder["name"], "(MESSAGES UNSEEN RECENT)")
                            if status_result and status_result.result == "OK" and status_result.lines:
                                status_line = status_result.lines[0]
                                if isinstance(status_line, bytes):
                                    status_line = status_line.decode("utf-8")

                                # Parse status response
                                messages_match = re.search(r"MESSAGES\s+(\d+)", status_line)
                                unseen_match = re.search(r"UNSEEN\s+(\d+)", status_line)
                                recent_match = re.search(r"RECENT\s+(\d+)", status_line)

                                folder["total_messages"] = int(messages_match.group(1)) if messages_match else 0
                                folder["unseen_messages"] = int(unseen_match.group(1)) if unseen_match else 0
                                folder["recent_messages"] = int(recent_match.group(1)) if recent_match else 0
                            else:
                                folder["total_messages"] = 0
                                folder["unseen_messages"] = 0
                                folder["recent_messages"] = 0
                    except Exception as e:
                        logger.debug(f"Failed to get status for folder {folder['name']}: {e}")
                        folder["total_messages"] = 0
                        folder["unseen_messages"] = 0
                        folder["recent_messages"] = 0

                    return folder

                # Process folders in parallel with limited concurrency to avoid overwhelming the server
                semaphore = asyncio.Semaphore(10)  # Limit to 10 concurrent connections

                async def bounded_get_folder_status(folder: dict[str, Any]) -> dict[str, Any]:
                    async with semaphore:
                        return await get_folder_status(folder)

                # Run all folder status requests in parallel
                tasks = [bounded_get_folder_status(folder) for folder in folder_info]
                folder_info = await asyncio.gather(*tasks, return_exceptions=True)

                # Handle exceptions
                for i, result in enumerate(folder_info):
                    if isinstance(result, Exception):
                        logger.warning(f"Failed to get status for folder: {result}")
                        folder_info[i]["total_messages"] = 0
                        folder_info[i]["unseen_messages"] = 0
                        folder_info[i]["recent_messages"] = 0
            else:
                # Add empty stats if not requested
                for folder in folder_info:
                    folder["total_messages"] = 0
                    folder["unseen_messages"] = 0
                    folder["recent_messages"] = 0

            return folder_info

    async def create_folder_if_needed(self, folder_name: str) -> bool:
        """Create a folder if it doesn't exist."""
        try:
            async with self.imap_connection(select_folder="") as imap:
                # Check if folder exists
                _, existing = await imap.list('""', folder_name)
                if existing and len(existing) > 0:
                    return True

                # Create folder
                await imap.create(folder_name)
                logger.info(f"Created folder: {folder_name}")
                return True

        except Exception as e:
            logger.error(f"Error creating folder {folder_name}: {e}")
            return False

    async def move_to_folder(
        self, uid: str, source_folder: str, target_folder: str, create_if_missing: bool = True
    ) -> bool:
        """Move email to specified folder."""
        if not source_folder:
            raise ValueError("Source folder must be specified when moving email by UID")
        try:
            # Ensure target folder exists (do this before opening IMAP connection)
            if create_if_missing:
                folder_created = await self.create_folder_if_needed(target_folder)
                if not folder_created:
                    logger.error(f"Failed to create folder: {target_folder}")
                    return False

            async with self.imap_connection(select_folder=source_folder) as imap:
                # Try MOVE command first (RFC 6851)
                try:
                    await imap.uid("move", uid, target_folder)
                    logger.info(f"Moved email {uid} from {source_folder} to {target_folder} using MOVE")
                    return True
                except Exception as move_error:
                    logger.debug(f"MOVE not supported: {move_error}")

                    # Fallback to COPY + DELETE
                    try:
                        # Copy to target folder
                        await imap.uid("copy", uid, target_folder)

                        # Mark as deleted in source
                        await imap.uid("store", uid, "+FLAGS", "\\Deleted")

                        # Expunge to remove from source
                        await imap.expunge()

                        logger.info(f"Moved email {uid} to {target_folder} using COPY+DELETE")
                        return True

                    except Exception as e:
                        logger.error(f"Failed to move email: {e}")
                        return False

        except Exception as e:
            logger.error(f"Error moving email {uid} to {target_folder}: {e}")
            return False

    async def get_email_by_uid(self, uid: str, folder: str, output_format: str = "html") -> dict[str, Any] | None:
        """Get a single email by its UID without truncation."""
        if not folder:
            raise ValueError("Folder must be specified when getting email by UID")
        return await self.get_single_email(uid, output_format, truncate_body=None, folder=folder)

    def _normalize_flags(self, flags: list[str]) -> list[str]:
        """Normalize flag format - ensure proper backslash prefix for system flags."""
        normalized = []
        for flag in flags:
            # Remove any existing backslashes and normalize
            clean_flag = flag.strip().lstrip("\\")

            # System flags should have backslash prefix
            system_flags = ["Seen", "Answered", "Flagged", "Deleted", "Draft", "Recent"]
            if clean_flag in system_flags:
                normalized.append(f"\\{clean_flag}")
            else:
                # Custom flags - add backslash if not present
                normalized.append(f"\\{clean_flag}")

        return normalized

    def _build_store_command(self, operation: str, silent: bool) -> str:
        """Build STORE command based on operation and silent flag."""
        commands = {
            "add": "+FLAGS.SILENT" if silent else "+FLAGS",
            "remove": "-FLAGS.SILENT" if silent else "-FLAGS",
            "replace": "FLAGS.SILENT" if silent else "FLAGS",
        }

        if operation not in commands:
            raise ValueError(f"Invalid operation: {operation}")

        return commands[operation]

    async def _execute_batch_flag_operation(
        self, imap, uid_list: str, store_cmd: str, flags_str: str, uids: list[str], operation: str
    ) -> dict[str, bool]:
        """Execute batch flag operation and return results."""
        results = {}
        response = await imap.uid("store", uid_list, store_cmd, flags_str)

        if response and response.result == "OK":
            # Parse the response to determine which UIDs were actually modified
            # IMAP STORE response format: UID STORE completed with updated flags
            success_count = 0

            # For now, we'll check if we got a response for each UID
            # In a more robust implementation, we would parse the actual response
            for uid in uids:
                # Mark as successful for now, but in a real implementation we would
                # check the actual response to see if the operation was successful
                results[str(uid)] = True
                success_count += 1

            logger.info(f"Successfully {operation} flags {flags_str} on {success_count}/{len(uids)} emails")
        else:
            # Batch failed, mark all as failed
            for uid in uids:
                results[str(uid)] = False
            logger.error(f"Failed to {operation} flags {flags_str}: {response}")

        return results

    async def _execute_individual_flag_operations(
        self, imap, uids: list[str], store_cmd: str, flags_str: str, operation: str
    ) -> dict[str, bool]:
        """Execute individual flag operations as fallback."""
        results = {}
        success_count = 0

        for uid in uids:
            try:
                response = await imap.uid("store", str(uid), store_cmd, flags_str)
                # More detailed response checking
                success = response and response.result == "OK"
                results[str(uid)] = success

                if success:
                    success_count += 1
                else:
                    logger.error(f"Failed to {operation} flags on UID {uid}: {response}")
            except Exception as individual_error:
                logger.error(f"Error modifying flags on UID {uid}: {individual_error}")
                results[str(uid)] = False

        logger.info(f"Individual operations: successfully {operation} flags on {success_count}/{len(uids)} emails")
        return results

    async def modify_flags(
        self, uids: list[str], folder: str, flags: list[str], operation: str, silent: bool = False
    ) -> dict[str, bool]:
        """Core flag modification method using IMAP STORE command."""
        if not uids or not flags:
            return {}

        # Prepare command components
        normalized_flags = self._normalize_flags(flags)
        flags_str = f"({' '.join(normalized_flags)})"
        store_cmd = self._build_store_command(operation, silent)

        # For individual operations when batch fails
        if len(uids) == 1:
            uid = uids[0]
            try:
                async with self.imap_connection(select_folder=folder) as imap:
                    response = await imap.uid("store", str(uid), store_cmd, flags_str)
                    success = response and response.result == "OK"
                    result = {str(uid): success}

                    if success:
                        action = "add" if operation == "add" else "remove" if operation == "remove" else "replace"
                        logger.info(f"Successfully {action} flags {flags_str} on email UID {uid}")
                    else:
                        logger.error(f"Failed to {operation} flags {flags_str} on email UID {uid}: {response}")

                    return result
            except Exception as e:
                logger.error(f"Error in flag modification for UID {uid}: {e}")
                return {str(uid): False}

        # For batch operations
        uid_list = ",".join(str(uid) for uid in uids)

        try:
            async with self.imap_connection(select_folder=folder) as imap:
                try:
                    # Try batch operation first
                    return await self._execute_batch_flag_operation(
                        imap, uid_list, store_cmd, flags_str, uids, operation
                    )
                except Exception as e:
                    # Fall back to individual operations
                    logger.warning(f"Batch flag operation failed, trying individual operations: {e}")
                    return await self._execute_individual_flag_operations(imap, uids, store_cmd, flags_str, operation)

        except Exception as e:
            logger.error(f"Error in flag modification: {e}")
            return {str(uid): False for uid in uids}

    async def add_flags(self, uids: list[str], folder: str, flags: list[str], silent: bool = False) -> dict[str, bool]:
        """Add flags to emails using +FLAGS operation."""
        if not folder:
            raise ValueError("Folder must be specified when modifying flags by UID")
        return await self.modify_flags(uids, folder, flags, "add", silent)

    async def remove_flags(
        self, uids: list[str], folder: str, flags: list[str], silent: bool = False
    ) -> dict[str, bool]:
        """Remove flags from emails using -FLAGS operation."""
        if not folder:
            raise ValueError("Folder must be specified when modifying flags by UID")
        return await self.modify_flags(uids, folder, flags, "remove", silent)

    async def replace_flags(
        self, uids: list[str], folder: str, flags: list[str], silent: bool = False
    ) -> dict[str, bool]:
        """Replace all flags on emails using FLAGS operation."""
        if not folder:
            raise ValueError("Folder must be specified when modifying flags by UID")
        return await self.modify_flags(uids, folder, flags, "replace", silent)

    async def send_email(
        self, recipients: list[str], subject: str, body: str, cc: list[str] | None = None, bcc: list[str] | None = None
    ):
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = self.sender
        msg["To"] = ", ".join(recipients)

        # Add CC header if provided (visible to recipients)
        if cc:
            msg["Cc"] = ", ".join(cc)

        # Note: BCC recipients are not added to headers (they remain hidden)
        # but will be included in the actual recipients for SMTP delivery

        async with aiosmtplib.SMTP(
            hostname=self.email_server.host,
            port=self.email_server.port,
            start_tls=self.smtp_start_tls,
            use_tls=self.smtp_use_tls,
            validate_certs=self.smtp_verify_ssl,
        ) as smtp:
            await smtp.login(self.email_server.user_name, self.email_server.password)

            # Create a combined list of all recipients for delivery
            all_recipients = recipients.copy()
            if cc:
                all_recipients.extend(cc)
            if bcc:
                all_recipients.extend(bcc)

            await smtp.send_message(msg, recipients=all_recipients)

    async def close(self) -> None:
        """Close all connections and cleanup resources"""
        if self.performance_config.connection_pool_enabled:
            await self.connection_pool.close_all()


class ClassicEmailHandler(EmailHandler):
    def __init__(self, email_settings: EmailSettings):
        self.email_settings = email_settings
        self.incoming_client = EmailClient(email_settings.incoming)
        self.outgoing_client = EmailClient(
            email_settings.outgoing,
            sender=f"{email_settings.full_name} <{email_settings.email_address}>",
        )
        # Performance configuration
        self.performance_config = PerformanceConfig()
        self.parallel_processor = ParallelFolderProcessor(**self.performance_config.get_parallel_processor_config())

    async def test_connection(self) -> bool:
        """Test basic connection to email server."""
        try:
            import time

            start_time = time.time()
            async with self.incoming_client.imap_connection() as imap_client:
                connect_time = time.time() - start_time
                logger.debug(f"Connection established in {connect_time:.2f}s")

                # Just check if we can get a response from the server
                response = await imap_client.noop()
                noop_time = time.time() - start_time - connect_time
                logger.debug(f"NOOP response: {response} (took {noop_time:.2f}s)")

                total_time = time.time() - start_time
                logger.debug(f"Total connection test time: {total_time:.2f}s")
                return bool(response.result == "OK")
        except Exception as e:
            logger.error(f"Connection test failed: {type(e).__name__}: {e}")
            import traceback

            logger.debug(f"Traceback: {traceback.format_exc()}")
            return False

    async def get_emails(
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
        folder: str | None = None,
    ) -> "EmailPageResponse":
        """
        Get emails
        """

        email_list = []
        async for email_data in self.incoming_client.get_emails_stream(
            page=page,
            page_size=page_size,
            before=before,
            since=since,
            subject=subject,
            body=body,
            text=text,
            from_address=from_address,
            to_address=to_address,
            order=order,
            unread_only=unread_only,
            flagged_only=flagged_only,
            output_format=output_format,
            truncate_body=truncate_body,
            folder=folder,
        ):
            # Convert dict to EmailData model
            email_list.append(EmailData.from_email(email_data))

        # Get total count
        total = await self.incoming_client.get_email_count(
            before=before,
            since=since,
            subject=subject,
            body=body,
            text=text,
            from_address=from_address,
            to_address=to_address,
            unread_only=unread_only,
            flagged_only=flagged_only,
            folder=folder,
        )

        return EmailPageResponse(
            page=page,
            page_size=page_size,
            before=before,
            since=since,
            subject=subject,
            body=body,
            text=text,
            emails=email_list,
            total=total,
        )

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
    ) -> EmailMetadataPageResponse:
        """Get paginated email metadata without body content."""
        metadata_list = []
        async for metadata_dict in self.incoming_client.get_emails_metadata_stream(
            page, page_size, before, since, subject, from_address, to_address, order, unread_only, flagged_only, folder
        ):
            metadata = EmailMetadata.from_email_metadata_dict(metadata_dict)
            metadata_list.append(metadata)

        total = await self.incoming_client.get_email_count(
            before,
            since,
            subject=subject,
            body=None,
            text=None,
            from_address=from_address,
            to_address=to_address,
            unread_only=unread_only,
            flagged_only=flagged_only,
            folder=folder,
        )

        return EmailMetadataPageResponse(
            page=page,
            page_size=page_size,
            before=before,
            since=since,
            subject=subject,
            from_address=from_address,
            to_address=to_address,
            folder=folder,
            emails=metadata_list,
            total=total,
        )

    async def send_email(
        self, recipients: list[str], subject: str, body: str, cc: list[str] | None = None, bcc: list[str] | None = None
    ) -> None:
        await self.outgoing_client.send_email(recipients, subject, body, cc, bcc)

    async def list_folders(self, pattern: str = "*", include_stats: bool = True) -> list[dict[str, Any]]:
        return await self.incoming_client.list_folders(pattern, include_stats)

    async def move_to_folder(
        self, uid: str, source_folder: str, target_folder: str, create_if_missing: bool = True
    ) -> bool:
        if not source_folder:
            raise ValueError("Source folder must be specified when moving email by UID")
        return await self.incoming_client.move_to_folder(uid, source_folder, target_folder, create_if_missing)

    async def get_email_by_uid(self, uid: str, folder: str, output_format: str = "html") -> dict[str, Any] | None:
        if not folder:
            raise ValueError("Folder must be specified when getting email by UID")
        return await self.incoming_client.get_email_by_uid(uid, folder, output_format)

    async def add_flags(self, uids: list[str], folder: str, flags: list[str], silent: bool = False) -> dict[str, bool]:
        """Add flags to emails."""
        if not folder:
            raise ValueError("Folder must be specified when modifying flags by UID")
        return await self.incoming_client.add_flags(uids, folder, flags, silent)

    async def remove_flags(
        self, uids: list[str], folder: str, flags: list[str], silent: bool = False
    ) -> dict[str, bool]:
        """Remove flags from emails."""
        if not folder:
            raise ValueError("Folder must be specified when modifying flags by UID")
        return await self.incoming_client.remove_flags(uids, folder, flags, silent)

    async def replace_flags(
        self, uids: list[str], folder: str, flags: list[str], silent: bool = False
    ) -> dict[str, bool]:
        """Replace all flags on emails."""
        if not folder:
            raise ValueError("Folder must be specified when modifying flags by UID")
        return await self.incoming_client.replace_flags(uids, folder, flags, silent)

    async def close(self) -> None:
        """Close all connections and cleanup resources"""
        await self.incoming_client.close()
        # Outgoing client uses SMTP which doesn't need persistent connections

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
    ) -> EmailMetadataPageResponse:
        """Get paginated email metadata from all folders without body content."""
        # Get list of all folders
        folders = await self.list_folders("*")

        # Filter selectable folders
        selectable_folders = [folder_info["name"] for folder_info in folders if folder_info.get("can_select", True)]

        if self.performance_config.parallel_processing_enabled:
            # Use parallel processing
            results: list[
                tuple[list[EmailMetadata], int] | Exception
            ] = await self.parallel_processor.process_folders_parallel(
                selectable_folders,
                self._get_folder_metadata_batch,
                before=before,
                since=since,
                subject=subject,
                from_address=from_address,
                to_address=to_address,
                order=order,
                unread_only=unread_only,
                flagged_only=flagged_only,
                batch_size=page_size * 5,  # Get more items for better pagination
            )
        else:
            # Fallback to sequential processing
            sequential_results: list[tuple[list[EmailMetadata], int] | Exception] = []
            for folder_name in selectable_folders:
                try:
                    result = await self._get_folder_metadata_batch(
                        folder_name,
                        before=before,
                        since=since,
                        subject=subject,
                        from_address=from_address,
                        to_address=to_address,
                        order=order,
                        unread_only=unread_only,
                        flagged_only=flagged_only,
                        batch_size=page_size * 5,
                    )
                    sequential_results.append(result)
                except Exception as e:
                    logger.warning(f"Failed to get metadata from folder {folder_name}: {e}")
                    sequential_results.append(([], 0))

        # Process results
        all_metadata_list = []
        total_count = 0

        # Combine results from both approaches
        all_results: list[tuple[list[EmailMetadata], int] | Exception] = (
            results if self.performance_config.parallel_processing_enabled else sequential_results
        )

        for result in all_results:  # type: ignore[assignment]
            if isinstance(result, Exception):
                continue  # Skip failed folders
            else:
                # Use cast to help mypy understand the type
                from typing import cast

                result_tuple = cast(tuple[list[EmailMetadata], int], result)
                folder_emails, folder_total = result_tuple  # type: ignore[assignment]
                all_metadata_list.extend(folder_emails)
                total_count += folder_total

        # Sort all emails by date according to order parameter
        if order == "desc":
            all_metadata_list.sort(key=lambda x: x.date, reverse=True)
        else:
            all_metadata_list.sort(key=lambda x: x.date)

        # Apply pagination to the combined results
        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        paginated_metadata = all_metadata_list[start_idx:end_idx]

        return EmailMetadataPageResponse(
            page=page,
            page_size=page_size,
            before=before,
            since=since,
            subject=subject,
            from_address=from_address,
            to_address=to_address,
            folder="ALL_FOLDERS",
            emails=paginated_metadata,
            total=total_count,
        )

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
    ) -> EmailPageResponse:
        """Get paginated emails from all folders with body content."""
        # Get list of all folders
        folders = await self.list_folders("*")

        # Filter selectable folders
        selectable_folders = [folder_info["name"] for folder_info in folders if folder_info.get("can_select", True)]

        if self.performance_config.parallel_processing_enabled:
            # Use parallel processing
            results: list[
                tuple[list[EmailData], int] | Exception
            ] = await self.parallel_processor.process_folders_parallel(
                selectable_folders,
                self._get_folder_emails_batch,
                before=before,
                since=since,
                subject=subject,
                body=body,
                text=text,
                from_address=from_address,
                to_address=to_address,
                order=order,
                unread_only=unread_only,
                flagged_only=flagged_only,
                output_format=output_format,
                truncate_body=truncate_body,
                batch_size=page_size * 5,  # Get more items for better pagination
            )
        else:
            # Fallback to sequential processing
            sequential_results: list[tuple[list[EmailData], int] | Exception] = []
            for folder_name in selectable_folders:
                try:
                    result = await self._get_folder_emails_batch(
                        folder_name,
                        before=before,
                        since=since,
                        subject=subject,
                        body=body,
                        text=text,
                        from_address=from_address,
                        to_address=to_address,
                        order=order,
                        unread_only=unread_only,
                        flagged_only=flagged_only,
                        output_format=output_format,
                        truncate_body=truncate_body,
                        batch_size=page_size * 5,
                    )
                    sequential_results.append(result)
                except Exception as e:
                    logger.warning(f"Failed to get emails from folder {folder_name}: {e}")
                    sequential_results.append(([], 0))
            sequential_results_list: list[tuple[list[EmailData], int] | Exception] = sequential_results

        # Combine results from both approaches
        all_results: list[tuple[list[EmailData], int] | Exception] = (
            results if self.performance_config.parallel_processing_enabled else sequential_results_list
        )

        # Process results and handle errors
        all_emails: list[EmailData] = []
        total_count = 0

        for result in all_results:  # type: ignore[assignment]
            if isinstance(result, Exception):
                logger.warning(f"Folder processing failed: {result}")
                continue
            # result is guaranteed to be tuple at this point
            emails, count = result
            all_emails.extend(emails)
            total_count += count

        # Sort emails by date
        all_emails.sort(key=lambda x: x.date or datetime.min, reverse=(order == "desc"))

        # Paginate results
        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        paginated_emails = all_emails[start_idx:end_idx]

        return EmailPageResponse(
            page=page,
            page_size=page_size,
            before=before,
            since=since,
            subject=subject,
            body=body,
            text=text,
            emails=paginated_emails,
            total=total_count,
        )

    async def _get_folder_emails_batch(
        self,
        folder_name: str,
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
        batch_size: int = 50,
    ) -> tuple[list[EmailData], int]:
        """Get emails batch from a single folder"""
        try:
            folder_emails = await self.get_emails(
                page=1,
                page_size=batch_size,
                before=before,
                since=since,
                subject=subject,
                body=body,
                text=text,
                from_address=from_address,
                to_address=to_address,
                order=order,
                unread_only=unread_only,
                flagged_only=flagged_only,
                output_format=output_format,
                truncate_body=truncate_body,
                folder=folder_name,
            )

            # Add folder information to each email
            for email_data in folder_emails.emails:
                email_data.folder = folder_name

            return (folder_emails.emails, folder_emails.total)
        except Exception as e:
            logger.warning(f"Failed to get emails from folder {folder_name}: {e}")
            return ([], 0)

    async def _get_folder_metadata_batch(
        self,
        folder_name: str,
        before: datetime | None = None,
        since: datetime | None = None,
        subject: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        order: str = "desc",
        unread_only: bool = False,
        flagged_only: bool = False,
        batch_size: int = 50,
    ) -> tuple[list[EmailMetadata], int]:
        """Get metadata batch from a single folder"""
        try:
            folder_metadata = await self.get_emails_metadata(
                page=1,
                page_size=batch_size,
                before=before,
                since=since,
                subject=subject,
                from_address=from_address,
                to_address=to_address,
                order=order,
                unread_only=unread_only,
                flagged_only=flagged_only,
                folder=folder_name,
            )

            # Add folder information to each email
            for email_meta in folder_metadata.emails:
                email_meta.folder = folder_name

            return (folder_metadata.emails, folder_metadata.total)
        except Exception as e:
            logger.warning(f"Failed to get metadata from folder {folder_name}: {e}")
            return ([], 0)
