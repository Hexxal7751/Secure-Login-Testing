"""Alembic environment: connects with the same SUPABASE_URL the app uses."""
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

_url = os.getenv("SUPABASE_URL", "").strip()
for _old in ("postgres://", "postgresql://"):
    if _url.startswith(_old):
        _url = "postgresql+psycopg2://" + _url[len(_old):]
        break
config.set_main_option("sqlalchemy.url", _url.replace("%", "%%"))   # configparser treats % specially

target_metadata = None      # migrations are written as plain SQL


def run_migrations_offline():
    context.configure(url=_url, target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    engine = engine_from_config(config.get_section(config.config_ini_section, {}), prefix="sqlalchemy.",
                                poolclass=pool.NullPool, connect_args={"connect_timeout": 15})
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          transaction_per_migration=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()