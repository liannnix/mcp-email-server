import asyncio
import sys

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from mcp_email_server.config import get_settings
from mcp_email_server.emails.dispatcher import dispatch_handler

app = typer.Typer(help="MCP Email Server CLI", rich_markup_mode="rich", no_args_is_help=True)
console = Console()


def get_account_name(account_name: str | None = None) -> str:
    """Get account name or prompt user for selection."""
    if account_name:
        return account_name

    settings = get_settings()
    accounts = settings.get_accounts()

    if not accounts:
        console.print("[red]❌ No email accounts configured[/red]")
        console.print("Use 'mcp-email-server config add' to add an account first")
        sys.exit(1)

    if len(accounts) == 1:
        return accounts[0].account_name

    console.print("[yellow]Multiple accounts found:[/yellow]")
    table = Table(show_header=False)
    table.add_column("#", style="cyan")
    table.add_column("Account", style="green")
    table.add_column("Email", style="blue")

    for i, account in enumerate(accounts, 1):
        email_addr = account.email_address if hasattr(account, "email_address") else "N/A"
        table.add_row(str(i), account.account_name, email_addr)

    console.print(table)

    choice = console.input("\n[bold]Select account (number):[/bold] ").strip()
    try:
        index = int(choice) - 1
        if 0 <= index < len(accounts):
            return accounts[index].account_name
        else:
            console.print("[red]Invalid selection[/red]")
            sys.exit(1)
    except ValueError:
        console.print("[red]Please enter a valid number[/red]")
        sys.exit(1)


@app.command()
def accounts():
    """List all configured email accounts with detailed information."""
    settings = get_settings()
    accounts = settings.get_accounts(masked=True)

    if not accounts:
        console.print("[yellow]No accounts configured[/yellow]")
        return

    table = Table(title="📧 Configured Email Accounts")
    table.add_column("Account", style="cyan", no_wrap=True)
    table.add_column("Email", style="green")
    table.add_column("IMAP Server", style="blue")
    table.add_column("SSL/TLS", style="yellow", no_wrap=True)
    table.add_column("SMTP Server", style="magenta")
    table.add_column("SSL/TLS", style="yellow", no_wrap=True)

    for account in accounts:
        imap_ssl_info = f"SSL:{account.incoming.use_ssl} START:{account.incoming.start_ssl}"
        smtp_ssl_info = f"SSL:{account.outgoing.use_ssl} START:{account.outgoing.start_ssl}"

        table.add_row(
            account.account_name,
            account.email_address,
            f"{account.incoming.host}:{account.incoming.port}",
            imap_ssl_info,
            f"{account.outgoing.host}:{account.outgoing.port}",
            smtp_ssl_info,
        )

    console.print(table)

    # Show additional account details
    console.print("\n[bold]Account Details:[/bold]")
    for account in accounts:
        console.print(f"\n[cyan]{account.account_name}:[/cyan]")
        console.print(f"  Full Name: {account.full_name}")
        console.print(f"  Description: {account.description or 'None'}")
        console.print(f"  Created: {account.created_at}")
        console.print(f"  Updated: {account.updated_at}")


@app.command()
def folders(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    pattern: str = typer.Option("*", "--pattern", "-p", help="IMAP folder pattern"),
    include_stats: bool = typer.Option(
        True, "--stats/--no-stats", help="Include folder statistics (messages count, etc.)"
    ),
):
    """List email folders for an account."""
    account_name = get_account_name(account_name)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description=f"Listing folders for {account_name}...", total=None)

        handler = dispatch_handler(account_name)
        folders = asyncio.run(handler.list_folders(pattern, include_stats=include_stats))

    if not folders:
        console.print("[yellow]No folders found[/yellow]")
        return

    table = Table(title=f"📁 Folders for {account_name}")
    table.add_column("Folder Name", style="cyan")

    if include_stats:
        table.add_column("Total", style="blue", justify="right", no_wrap=True)
        table.add_column("Unread", style="red", justify="right", no_wrap=True)
        table.add_column("Recent", style="green", justify="right", no_wrap=True)

    table.add_column("Delimiter", style="yellow", no_wrap=True)
    table.add_column("Flags", style="magenta")

    for folder in folders:
        flags = ", ".join(folder.get("flags", []))

        if include_stats:
            total = folder.get("total_messages", 0)
            unread = folder.get("unseen_messages", 0)
            recent = folder.get("recent_messages", 0)

            table.add_row(
                folder["name"],
                str(total),
                str(unread),
                str(recent),
                folder.get("delimiter", "/"),
                flags if flags else "None",
            )
        else:
            table.add_row(
                folder["name"],
                folder.get("delimiter", "/"),
                flags if flags else "None",
            )

    console.print(table)
    console.print(f"[dim]Total: {len(folders)} folders[/dim]")
    if not include_stats:
        console.print("[yellow]Note: Statistics disabled. Use --stats to include message counts.[/yellow]")


@app.command()
def metadata(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    folder: str = typer.Option("INBOX", "--folder", "-f", help="Folder name"),
    page: int = typer.Option(1, "--page", "-p", help="Page number"),
    page_size: int = typer.Option(10, "--size", "-s", help="Page size"),
    order: str = typer.Option("desc", "--order", "-o", help="Sort order: asc/desc"),
):
    """List email metadata."""
    account_name = get_account_name(account_name)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description=f"Fetching emails from {folder}...", total=None)

        handler = dispatch_handler(account_name)
        response = asyncio.run(handler.get_emails_metadata(page=page, page_size=page_size, order=order, folder=folder))

    console.print(f"📧 [bold]Emails in {folder}[/bold] (Page {page}, Total: {response.total})")
    console.print("-" * 80)

    if not response.emails:
        console.print("[yellow]No emails found[/yellow]")
        return

    for i, email in enumerate(response.emails, 1):
        # Format size in human-readable format
        size_kb = email.size / 1024
        size_str = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb / 1024:.1f} MB"

        # Format flags
        flags = []
        if email.is_read:
            flags.append("📖 Read")
        else:
            flags.append("📨 Unread")
        if email.is_flagged:
            flags.append("🚩 Flagged")
        if email.is_answered:
            flags.append("↩️ Answered")
        if email.has_attachments:
            flags.append("📎 Attachments")

        console.print(f"{i}. [bold]{email.subject}[/bold]")
        console.print(f"   From: {email.sender}")
        console.print(f"   Date: {email.date.strftime('%Y-%m-%d %H:%M') if email.date else 'Unknown'}")
        console.print(f"   Size: {size_str}")
        console.print(f"   UID: [cyan]{email.uid}[/cyan]")
        if flags:
            console.print(f"   Flags: {', '.join(flags)}")
        if hasattr(email, "snippet") and email.snippet:
            console.print(f"   Preview: {email.snippet[:100]}...")
        console.print()


@app.command()
def emails(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    folder: str = typer.Option("INBOX", "--folder", "-f", help="Folder name"),
    page: int = typer.Option(1, "--page", "-p", help="Page number"),
    page_size: int = typer.Option(10, "--size", "-s", help="Page size"),
    order: str = typer.Option("desc", "--order", "-o", help="Sort order: asc/desc"),
):
    """List emails with full content."""
    account_name = get_account_name(account_name)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description=f"Fetching emails from {folder}...", total=None)

        handler = dispatch_handler(account_name)
        response = asyncio.run(handler.get_emails(page=page, page_size=page_size, order=order, folder=folder))

    console.print(f"📧 [bold]Emails in {folder}[/bold] (Page {page}, Total: {response.total})")
    console.print("-" * 80)

    if not response.emails:
        console.print("[yellow]No emails found[/yellow]")
        return

    for i, email in enumerate(response.emails, 1):
        # Format size based on body length for EmailData
        size_kb = len(email.body) / 1024
        size_str = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb / 1024:.1f} MB"

        # Format flags
        flags = []
        if email.is_read:
            flags.append("📖 Read")
        else:
            flags.append("📨 Unread")
        if email.is_flagged:
            flags.append("🚩 Flagged")
        if email.is_answered:
            flags.append("↩️ Answered")
        if email.attachments:
            flags.append("📎 Attachments")

        console.print(f"{i}. [bold]{email.subject}[/bold]")
        console.print(f"   From: {email.sender}")
        console.print(f"   Date: {email.date.strftime('%Y-%m-%d %H:%M') if email.date else 'Unknown'}")
        console.print(f"   Size: {size_str}")
        console.print(f"   UID: [cyan]{email.uid}[/cyan]")
        if flags:
            console.print(f"   Flags: {', '.join(flags)}")
        if hasattr(email, "snippet") and email.snippet:
            console.print(f"   Preview: {email.snippet[:100]}...")
        console.print()


@app.command()
def search(
    query: str = typer.Argument(..., help="Search query (use quotes for exact phrases)"),
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    folder: str = typer.Option("INBOX", "--folder", "-f", help="Folder name"),
    page: int = typer.Option(1, "--page", "-p", help="Page number"),
    page_size: int = typer.Option(10, "--size", "-s", help="Page size"),
):
    """Search emails by content."""
    account_name = get_account_name(account_name)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description=f"Searching for '{query}'...", total=None)

        handler = dispatch_handler(account_name)
        response = asyncio.run(handler.get_emails(page=page, page_size=page_size, text=query, folder=folder))

    console.print(f"🔍 [bold]Search results for '{query}'[/bold] in {folder} (Total: {response.total})")
    console.print("-" * 80)

    if not response.emails:
        console.print("[yellow]No results found[/yellow]")
        return

    for i, email in enumerate(response.emails, 1):
        # Format size based on body length for EmailData
        size_kb = len(email.body) / 1024
        size_str = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb / 1024:.1f} MB"

        # Format flags
        flags = []
        if email.is_read:
            flags.append("📖 Read")
        else:
            flags.append("📨 Unread")
        if email.is_flagged:
            flags.append("🚩 Flagged")
        if email.is_answered:
            flags.append("↩️ Answered")
        if email.attachments:
            flags.append("📎 Attachments")

        console.print(f"{i}. [bold]{email.subject}[/bold]")
        console.print(f"   From: {email.sender}")
        console.print(f"   Date: {email.date.strftime('%Y-%m-%d %H:%M') if email.date else 'Unknown'}")
        console.print(f"   Size: {size_str}")
        console.print(f"   UID: [cyan]{email.uid}[/cyan]")
        if flags:
            console.print(f"   Flags: {', '.join(flags)}")
        if hasattr(email, "snippet") and email.snippet:
            console.print(f"   Preview: {email.snippet[:100]}...")
        console.print()


@app.command()
def page(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    page: int = typer.Option(1, "--page", "-p", help="Page number (starting from 1)"),
    page_size: int = typer.Option(10, "--size", "-s", help="Number of emails per page"),
    folder: str | None = typer.Option(None, "--folder", "-f", help="Folder name (default: all folders)"),
    subject: str | None = typer.Option(None, "--subject", help="Filter by subject"),
    from_address: str | None = typer.Option(None, "--from", help="Filter by sender address"),
    to_address: str | None = typer.Option(None, "--to", help="Filter by recipient address"),
    unread_only: bool = typer.Option(False, "--unread", help="Show only unread emails"),
    flagged_only: bool = typer.Option(False, "--flagged", help="Show only flagged emails"),
    order: str = typer.Option("desc", "--order", help="Sort order: 'asc' or 'desc'"),
    output_format: str = typer.Option("html", "--format", help="Output format: 'html' or 'markdown'"),
    truncate_body: int | None = typer.Option(None, "--truncate", help="Truncate body to N characters"),
    uid: list[str] = typer.Option(None, "--uid", help="Filter by specific UID (can be used multiple times)"),
):
    """Paginate emails with various filters."""
    account_name = get_account_name(account_name)

    # Validate that folder is specified when using UID filter
    if uid and not folder:
        console.print("[red]❌ Error: Folder must be specified when filtering by UID[/red]")
        console.print("[yellow]Use --folder option to specify the folder containing the emails[/yellow]")
        return

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description=f"Fetching emails from {account_name}...", total=None)

        # Import the MCP page_email function
        from mcp_email_server.app import page_email

        # Convert string UIDs to integers for MCP function
        uids_int = [int(uid_str) for uid_str in uid] if uid else None

        response = asyncio.run(
            page_email(
                account_name=account_name,
                page=page,
                page_size=page_size,
                folder=folder,
                subject=subject,
                from_address=from_address,
                to_address=to_address,
                unread_only=unread_only,
                flagged_only=flagged_only,
                order=order,
                output_format=output_format,
                truncate_body=truncate_body,
                uids=uids_int,
            )
        )

    console.print(
        f"📧 [bold]Emails from {account_name}[/bold] (Page {page}, Size: {page_size}, Total: {response.total})"
    )
    if folder:
        console.print(f"📁 Folder: {folder}")
    if uid:
        console.print(f"🔍 UIDs: {', '.join(map(str, uid))}")
    console.print("-" * 80)

    if not response.emails:
        if uid:
            console.print(f"[yellow]No emails found for UIDs: {', '.join(map(str, uid))}[/yellow]")
            console.print("[yellow]The emails may have been deleted or the UIDs are incorrect[/yellow]")
        else:
            console.print("[yellow]No emails found[/yellow]")
        return

    for i, email in enumerate(response.emails, 1):
        # Format size based on body length
        size_kb = len(email.body) / 1024
        size_str = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb / 1024:.1f} MB"

        # Format flags
        flags = []
        if email.is_read:
            flags.append("📖 Read")
        else:
            flags.append("📨 Unread")
        if email.is_flagged:
            flags.append("🚩 Flagged")
        if email.is_answered:
            flags.append("↩️ Answered")
        if email.attachments:
            flags.append("📎 Attachments")

        console.print(f"{i}. [bold]{email.subject}[/bold]")
        console.print(f"   From: {email.sender}")
        console.print(f"   Date: {email.date.strftime('%Y-%m-%d %H:%M') if email.date else 'Unknown'}")
        console.print(f"   Size: {size_str}")
        console.print(f"   UID: [cyan]{email.uid}[/cyan]")
        if flags:
            console.print(f"   {' | '.join(flags)}")

        # Show truncated body preview
        if email.body:
            preview = email.body[:200] + "..." if len(email.body) > 200 else email.body
            console.print(f"   Preview: {preview}")

        console.print()


@app.command()
def test(account_name: str | None = typer.Option(None, "--account", "-a", help="Account name")):
    """Test email server connection."""
    account_name = get_account_name(account_name)

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
        ) as progress:
            progress.add_task(description=f"Testing connection to {account_name}...", total=None)

            handler = dispatch_handler(account_name)
            # Simple connection test first
            success = asyncio.run(handler.test_connection())

            if success:
                folders = asyncio.run(handler.list_folders("*", include_stats=False))

                console.print("[green]✅ Connection test successful![/green]")
                console.print(f"   • Folders found: [bold]{len(folders)}[/bold]")

                if folders:
                    console.print("\n📂 Top folders:")
                    for folder in folders[:5]:
                        console.print(f"   • {folder['name']}")

                return True
            else:
                console.print("[red]❌ Connection test failed: Basic connection failed[/red]")
                return False

    except Exception as e:
        console.print(f"[red]❌ Connection test failed: {e}[/red]")
        return False


@app.command()
def show(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    folder: str = typer.Option(..., "--folder", "-f", help="Email folder (e.g., INBOX, Archive)"),
    uid: str = typer.Option(..., "--uid", "-u", help="Email UID"),
):
    """Show specific email by UID with markdown rendering."""
    import asyncio

    account_name = get_account_name(account_name)

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
        ) as progress:
            progress.add_task(description=f"Fetching email {uid} from {folder}...", total=None)

            # Import the MCP page_email function
            from mcp_email_server.app import page_email

            # Use page_email with UID filter to get specific email
            response = asyncio.run(
                page_email(
                    account_name=account_name,
                    folder=folder,
                    uids=[int(uid)],
                    output_format="markdown",
                )
            )

            if not response.emails:
                console.print(f"[red]❌ Email with UID {uid} not found in folder {folder}[/red]")
                return False

            email_data = response.emails[0]

            # Display email with rich formatting
            console.print("\n[bold cyan]📧 Email Details[/bold cyan]")
            console.print(f"[bold]From:[/bold] {email_data.sender}")
            console.print(f"[bold]Subject:[/bold] {email_data.subject}")
            console.print(f"[bold]Date:[/bold] {email_data.date.strftime('%Y-%m-%d %H:%M:%S')}")
            console.print(f"[bold]Folder:[/bold] {folder}")
            console.print(f"[bold]UID:[/bold] {uid}")

            if email_data.attachments:
                console.print(f"[bold]Attachments:[/bold] {', '.join(email_data.attachments)}")

            console.print("\n[bold cyan]📝 Content[/bold cyan]")
            console.print("─" * 80)

            # Render markdown content
            if email_data.body:
                markdown_content = Markdown(email_data.body)
                console.print(markdown_content)
            else:
                console.print("[italic]No content available[/italic]")

            console.print("─" * 80)

            return True

    except ValueError as e:
        console.print(f"[red]❌ Invalid UID format: {e}[/red]")
        return False
    except Exception as e:
        console.print(f"[red]❌ Error fetching email: {e}[/red]")
        return False


@app.command()
def stdio():
    """Run MCP server in stdio mode."""
    from mcp_email_server.app import mcp

    mcp.run(transport="stdio")


@app.command()
def sse(
    host: str = typer.Option("localhost", "--host", "-h", help="Host address"),
    port: int = typer.Option(9557, "--port", "-p", help="Port number"),
):
    """Run MCP server in SSE mode."""
    from mcp_email_server.app import mcp

    mcp.settings.host = host
    mcp.settings.port = port
    mcp.run(transport="sse")


@app.command()
def ui():
    """Launch web UI."""
    from mcp_email_server.ui import main as ui_main

    ui_main()


if __name__ == "__main__":
    app()
