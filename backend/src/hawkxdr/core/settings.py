"""Configuration, read from environment variables only.

Each process loads just the settings it needs, so the API never holds the
migration (owner) credentials. A missing required variable raises at start-up.
"""

from typing import Literal

from pydantic import Field, RedisDsn, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class _EnvSettings(BaseSettings):
    # hide_input_in_errors: a start-up error must not print connection passwords.
    model_config = SettingsConfigDict(
        env_ignore_empty=True, extra="ignore", frozen=True, hide_input_in_errors=True
    )


class LoggingSettings(_EnvSettings):
    """Logging configuration."""

    log_level: LogLevel = "INFO"


class DatabaseSettings(LoggingSettings):
    """Runtime database access as the ``hawkxdr_app`` role."""

    database_url: SecretStr = Field(min_length=1)
    db_pool_size: int = Field(default=5, ge=1)
    db_max_overflow: int = Field(default=10, ge=0)


class ApiSettings(DatabaseSettings):
    """Settings for the HTTP API process."""

    redis_url: RedisDsn
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    readiness_timeout_seconds: float = Field(default=2.0, gt=0)
    shutdown_timeout_seconds: int = Field(default=20, ge=1)


class MigrationSettings(_EnvSettings):
    """Schema owner access, used only by Alembic."""

    migration_database_url: SecretStr = Field(min_length=1)
