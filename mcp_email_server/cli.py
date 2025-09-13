import typer

from mcp_email_server.config import delete_settings

app = typer.Typer()


@app.command()
def stdio():
    from mcp_email_server.app import mcp

    mcp.run(transport="stdio")


@app.command()
def sse(
    host: str = "localhost",
    port: int = 9557,
):
    from mcp_email_server.app import mcp

    mcp.settings.host = host
    mcp.settings.port = port
    mcp.run(transport="sse")


@app.command()
def ui():
    from mcp_email_server.ui import main as ui_main

    ui_main()


@app.command()
def reset():
    delete_settings()
    typer.echo("✅ Config reset")


if __name__ == "__main__":
    import sys

    app(sys.argv[1:])
