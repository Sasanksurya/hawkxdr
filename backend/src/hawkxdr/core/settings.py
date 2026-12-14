"""Configuration, read from environment variables only.

Each process loads just the settings it needs, so the API never holds the
migration (owner) credentials. A missing required variable raises at start-up.
"""

import re
from typing import Literal

from pydantic import Field, RedisDsn, SecretStr, field_validator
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


class CryptoSettings(_EnvSettings):
    """The master key that encrypts stored signing secrets."""

    hawkxdr_master_key: SecretStr
    hawkxdr_master_key_version: int = Field(default=1, ge=1)

    @field_validator("hawkxdr_master_key")
    @classmethod
    def _is_256_bit_hex(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value.get_secret_value()):
            raise ValueError("must be 64 hexadecimal characters")
        return value

    @property
    def master_key(self) -> bytes:
        """The raw 32-byte key."""
        return bytes.fromhex(self.hawkxdr_master_key.get_secret_value())


class ApiSettings(DatabaseSettings, CryptoSettings):
    """Settings for the HTTP API process."""

    redis_url: RedisDsn
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    readiness_timeout_seconds: float = Field(default=2.0, gt=0)
    shutdown_timeout_seconds: int = Field(default=20, ge=1)
    redis_timeout_seconds: float = Field(default=2.0, gt=0)
    intake_max_body_bytes: int = Field(default=1_048_576, ge=1)
    intake_max_batch_events: int = Field(default=100, ge=1, le=1000)
    intake_max_attributes_bytes: int = Field(default=16_384, ge=2)
    signature_tolerance_seconds: int = Field(default=300, ge=1, le=3600)


class MigrationSettings(_EnvSettings):
    """Schema owner access, used by Alembic and partition maintenance."""

    migration_database_url: SecretStr = Field(min_length=1)
