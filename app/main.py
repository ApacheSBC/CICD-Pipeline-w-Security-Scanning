"""Local scanner-enforcement example. No shell execution or arbitrary file access."""
import click

# Synthetic, non-sensitive fixtures intentionally kept in memory.
_DOCUMENTS = {"welcome.txt": "Pipeline security demonstration.\n"}
_ACTIONS = {"status": "ready", "version": "1.0"}


def run_command(action):
    """Dispatch an allowlisted local action without invoking the operating system."""
    if action not in _ACTIONS:
        raise ValueError("Unsupported action")
    return _ACTIONS[action]


def read_file(filename):
    """Return a known synthetic document; never open a caller-supplied path."""
    if filename not in _DOCUMENTS:
        raise ValueError("Unknown document")
    return _DOCUMENTS[filename]


@click.group()
def cli():
    """Run the local CI security example."""


@cli.command()
@click.argument("action")
def command(action):
    try:
        click.echo(run_command(action))
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


@cli.command()
@click.argument("filename")
def read(filename):
    try:
        click.echo(read_file(filename), nl=False)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


if __name__ == "__main__":
    cli()
