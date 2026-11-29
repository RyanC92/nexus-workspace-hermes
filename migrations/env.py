import logging
from logging.config import fileConfig

from flask import current_app, has_app_context

from alembic import context

# Alembic Config object, which provides access to the values in alembic.ini.
config = context.config

# Interpret the config file for Python logging. disable_existing_loggers=False
# keeps application loggers alive when 'flask db upgrade' runs in-process
# (test fixtures, CLI shell); the default would silence app.* for the rest of
# the process.
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)
logger = logging.getLogger('alembic.env')


def _app_and_db():
    """Return (Flask app, Flask-SQLAlchemy db) for both entry points.

    'flask db' (Flask-Migrate) runs inside an application context. A plain
    'alembic -c alembic.ini ...' run has none, so import the app and push a
    context here. The database URL always comes from the app's DATABASE_URL,
    never from the committed ini file.
    """
    if has_app_context():
        app = current_app._get_current_object()
        return app, app.extensions['migrate'].db
    from app.main import app as flask_app
    from app.main import db as flask_db
    return flask_app, flask_db


app, target_db = _app_and_db()
if not has_app_context():
    _app_context = app.app_context()
    _app_context.push()

config.set_main_option(
    'sqlalchemy.url',
    target_db.engine.url.render_as_string(hide_password=False).replace('%', '%%'))
target_metadata = target_db.metadata


def run_migrations_offline():
    """Run migrations without a DBAPI connection (emit SQL)."""
    context.configure(
        url=config.get_main_option('sqlalchemy.url'),
        target_metadata=target_metadata,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    """Run migrations against the configured database."""
    def process_revision_directives(context, revision, directives):
        if getattr(config.cmd_opts, 'autogenerate', False):
            script = directives[0]
            if script.upgrade_ops.is_empty():
                directives[:] = []
                logger.info('No changes in schema detected.')

    migrate_extension = app.extensions.get('migrate')
    conf_args = dict(getattr(migrate_extension, 'configure_args', {}) or {})
    if conf_args.get('process_revision_directives') is None:
        conf_args['process_revision_directives'] = process_revision_directives

    with target_db.engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            **conf_args,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
