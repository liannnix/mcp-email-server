import asyncio
import sys

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from mcp_email_server.config import get_settings
from mcp_email_server.emails.dispatcher import dispatch_handler

app = typer.Typer(help="MCP Email Server CLI", rich_markup_mode="rich")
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
        email_addr = account.email_address if hasattr(account, 'email_address') else 'N/A'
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
    """List all configured email accounts."""
    settings = get_settings()
    accounts = settings.get_accounts(masked=True)

    if not accounts:
        console.print("[yellow]No accounts configured[/yellow]")
        return

    table = Table(title="📧 Configured Email Accounts")
    table.add_column("Account", style="cyan", no_wrap=True)
    table.add_column("Email", style="green")
    table.add_column("IMAP Server", style="blue")
    table.add_column("SMTP Server", style="magenta")

    for account in accounts:
        table.add_row(
            account.account_name,
            account.email_address,
            f"{account.incoming.host}:{account.incoming.port}",
            f"{account.outgoing.host}:{account.outgoing.port}"
        )

    console.print(table)


@app.command()
def folders(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    pattern: str = typer.Option("*", "--pattern", "-p", help="IMAP folder pattern")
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
        folders = asyncio.run(handler.list_folders(pattern))

    if not folders:
        console.print("[yellow]No folders found[/yellow]")
        return

    table = Table(title=f"📁 Folders for {account_name}")
    table.add_column("Folder Name", style="cyan")
    table.add_column("Delimiter", style="blue", no_wrap=True)
    table.add_column("Flags", style="green")

    for folder in folders:
        flags = ", ".join(folder.get('flags', []))
        table.add_row(
            folder['name'],
            folder.get('delimiter', '/'),
            flags if flags else "None"
        )

    console.print(table)
    console.print(f"[dim]Total: {len(folders)} folders[/dim]")


@app.command()
def emails(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    folder: str = typer.Option("INBOX", "--folder", "-f", help="Folder name"),
    page: int = typer.Option(1, "--page", "-p", help="Page number"),
    page_size: int = typer.Option(10, "--size", "-s", help="Page size"),
    order: str = typer.Option("desc", "--order", "-o", help="Sort order: asc/desc")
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
        response = asyncio.run(handler.get_emails_metadata(
            page=page,
            page_size=page_size,
            order=order,
            folder=folder
        ))

    console.print(f"📧 [bold]Emails in {folder}[/bold] (Page {page}, Total: {response.total})")
    console.print("-" * 80)

    if not response.emails:
        console.print("[yellow]No emails found[/yellow]")
        return

    for i, email in enumerate(response.emails, 1):
        console.print(f"{i}. [bold]{email.subject}[/bold]")
        console.print(f"   From: {email.sender}")
        console.print(f"   Date: {email.date.strftime('%Y-%m-%d %H:%M') if email.date else 'Unknown'}")
        console.print(f"   UID: [cyan]{email.uid}[/cyan]")
        if hasattr(email, 'snippet') and email.snippet:
            console.print(f"   Preview: {email.snippet[:100]}...")
        console.print()


@app.command()
def search(
    query: str = typer.Argument(..., help="Search query"),
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name"),
    folder: str = typer.Option("INBOX", "--folder", "-f", help="Folder name"),
    page: int = typer.Option(1, "--page", "-p", help="Page number"),
    page_size: int = typer.Option(10, "--size", "-s", help="Page size")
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
        response = asyncio.run(handler.get_emails(
            page=page,
            page_size=page_size,
            text=query,
            folder=folder
        ))

    console.print(f"🔍 [bold]Search results for '{query}'[/bold] in {folder} (Total: {response.total})")
    console.print("-" * 80)

    if not response.emails:
        console.print("[yellow]No results found[/yellow]")
        return

    for i, email in enumerate(response.emails, 1):
        console.print(f"{i}. [bold]{email.subject}[/bold]")
        console.print(f"   From: {email.sender}")
        console.print(f"   Date: {email.date.strftime('%Y-%m-%d %H:%M') if email.date else 'Unknown'}")
        console.print(f"   UID: [cyan]{email.uid}[/cyan]")
        console.print()


@app.command()
def test(
    account_name: str | None = typer.Option(None, "--account", "-a", help="Account name")
):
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
            folders = asyncio.run(handler.list_folders("*"))
            metadata = asyncio.run(handler.get_emails_metadata(page=1, page_size=5))

        console.print("[green]✅ Connection test successful![/green]")
        console.print(f"   • Folders found: [bold]{len(folders)}[/bold]")
        console.print(f"   • Total emails: [bold]{metadata.total}[/bold]")
        console.print(f"   • Sample emails: [bold]{len(metadata.emails)}[/bold]")

        if folders:
            console.print("\n📂 Top folders:")
            for folder in folders[:5]:
                console.print(f"   • {folder['name']}")

        return True

    except Exception as e:
        console.print(f"[red]❌ Connection test failed: {e}[/red]")
        return False


@app.command()
def stdio():
    """Run MCP server in stdio mode."""
    from mcp_email_server.app import mcp
    mcp.run(transport="stdio")


@app.command()
def sse(
    host: str = typer.Option("localhost", "--host", "-h", help="Host address"),
    port: int = typer.Option(9557, "--port", "-p", help="Port number")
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


@app.command()
def reset():
    """Reset configuration."""
    from mcp_email_server.config import delete_settings
    delete_settings()
    console.print("✅ [green]Configuration reset[/green]")


if __name__ == "__main__":
    app()
