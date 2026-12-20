"""Runs the database migrations (Alembic) when the app starts.

AUTO_MIGRATE=false turns this off; then run `alembic upgrade head` yourself before deploying.
Alembic is imported only when needed, so tests and tools that never touch the database don't need it.
"""
import logging
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("migrations")


def _config():
    from alembic.config import Config
    cfg = Config(os.path.join(ROOT, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(ROOT, "migrations"))
    cfg.attributes["configure_logger"] = False       # keep the app's own logging setup
    return cfg


def run_migrations():
    """Bring the database up to date. Returns True if it ran."""
    if os.getenv("AUTO_MIGRATE", "true").strip().lower() in ("0", "false", "no", "off"):
        log.info("AUTO_MIGRATE is off: skipping migrations")
        return False
    from alembic import command
    command.upgrade(_config(), "head")
    return True


# END OF db_migrate.py