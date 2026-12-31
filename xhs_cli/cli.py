"""Safe CLI. Write operations require explicit, interactive approval."""
import logging

import click

from . import __version__
from .commands import auth, creator, interactions, notifications, reading, social
from .policy import SafeGroup


@click.group(cls=SafeGroup)
@click.version_option(version=__version__, prog_name="xhs")
@click.option("--write", is_flag=True, help="Request interactive approval for a single write.")
@click.option("--allow-delete", is_flag=True, help="Additionally allow deletion review.")
def cli(write, allow_delete):
    """xhs — QR-only login. Read-only by default. Post previews locally."""
    logging.basicConfig(level=logging.CRITICAL)


# ─── Auth commands ───────────────────────────────────────────────────────────

cli.add_command(auth.login)
cli.add_command(auth.status)
cli.add_command(auth.logout)
cli.add_command(auth.whoami)

# ─── Reading commands ────────────────────────────────────────────────────────

cli.add_command(reading.search)
cli.add_command(reading.read)
cli.add_command(reading.comments)
cli.add_command(reading.sub_comments)
cli.add_command(reading.user)
cli.add_command(reading.user_posts)
cli.add_command(reading.feed)
cli.add_command(reading.hot)
cli.add_command(reading.topics)
cli.add_command(reading.search_user)

# ─── Interaction commands ────────────────────────────────────────────────────

cli.add_command(interactions.like)
cli.add_command(interactions.favorite)
cli.add_command(interactions.unfavorite)
cli.add_command(interactions.comment)
cli.add_command(interactions.reply)
cli.add_command(interactions.delete_comment)

# ─── Social commands ────────────────────────────────────────────────────────

cli.add_command(social.follow)
cli.add_command(social.unfollow)
cli.add_command(social.favorites)

# ─── Creator commands ───────────────────────────────────────────────────────

cli.add_command(creator.post)
cli.add_command(creator.my_notes)
cli.add_command(creator.delete)

# ─── Notification commands ──────────────────────────────────────────────────

cli.add_command(notifications.notifications)
cli.add_command(notifications.unread)

if __name__ == "__main__":
    cli()
