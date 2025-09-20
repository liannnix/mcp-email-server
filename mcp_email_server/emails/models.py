from datetime import datetime
from typing import Any

from pydantic import BaseModel


class EmailData(BaseModel):
    uid: str
    subject: str
    sender: str
    body: str
    body_format: str = "html"  # "html", "markdown", or "text"
    date: datetime
    attachments: list[str]
    flags: list[str]
    is_read: bool
    is_flagged: bool
    is_answered: bool
    folder: str | None = None

    @classmethod
    def from_email(cls, email: dict[str, Any]) -> "EmailData":
        flags = email.get("flags", [])
        return cls(
            uid=email["uid"],
            subject=email["subject"],
            sender=email["from"],
            body=email["body"],
            body_format=email.get("body_format", "html"),
            date=email["date"],
            attachments=email["attachments"],
            flags=flags,
            is_read="Seen" in flags,
            is_flagged="Flagged" in flags,
            is_answered="Answered" in flags,
            folder=email.get("folder"),
        )


class EmailPageResponse(BaseModel):
    page: int
    page_size: int
    before: datetime | None
    since: datetime | None
    subject: str | None
    body: str | None
    text: str | None
    emails: list[EmailData]
    total: int


class EmailMetadata(BaseModel):
    uid: str
    subject: str
    sender: str
    recipients: list[str]
    date: datetime
    flags: list[str]
    size: int
    has_attachments: bool
    is_read: bool = False
    is_flagged: bool = False
    is_answered: bool = False
    folder: str | None = None

    @classmethod
    def from_email_metadata_dict(cls, data: dict[str, Any]) -> "EmailMetadata":
        flags = data.get("flags", [])
        # Нормализуем флаги, убирая обратные слеши для проверки
        normalized_flags = [f.replace("\\", "") for f in flags]
        return cls(
            uid=data["uid"],
            subject=data["subject"],
            sender=data["sender"],
            recipients=data.get("recipients", []),
            date=data["date"],
            flags=flags,
            size=data["size"],
            has_attachments=data["has_attachments"],
            is_read="Seen" in normalized_flags,
            is_flagged="Flagged" in normalized_flags,
            is_answered="Answered" in normalized_flags,
            folder=data.get("folder"),
        )


class EmailMetadataPageResponse(BaseModel):
    page: int
    page_size: int
    before: datetime | None
    since: datetime | None
    subject: str | None
    from_address: str | None
    to_address: str | None
    folder: str | None
    emails: list[EmailMetadata]
    total: int
