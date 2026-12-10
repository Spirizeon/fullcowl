"""Typed, environment-driven configuration.

Every component in the production stack is configured here and nowhere else.
The settings object is intentionally boring: it is a boundary between the
deployment environment and the domain code.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="FULLCOWL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ------------------------------------------------------------------ core
    environment: Literal["development", "staging", "production"] = "production"
    debug: bool = False
    log_level: str = "INFO"
    public_base_url: str = "http://localhost:8000"

    # ------------------------------------------------------------- postgres
    database_url: str = "postgresql://fullcowl:fullcowl@postgres:5432/fullcowl"
    db_pool_min_size: int = 1
    db_pool_max_size: int = 10

    # ------------------------------------------------------------- temporal
    temporal_address: str = "temporal:7233"
    temporal_namespace: str = "default"
    temporal_task_queue: str = "fullcowl-cases"
    temporal_scan_task_queue: str = "fullcowl-scans"

    # ------------------------------------------------------------------ opa
    opa_url: str = "http://opa:8181"
    opa_decision_path: str = "fullcowl/decision"
    opa_timeout_seconds: float = 5.0

    # ------------------------------------------------------------ artifacts
    s3_endpoint: str = "http://minio:9000"
    s3_bucket: str = "fullcowl"
    s3_access_key: str = "fullcowl"
    s3_secret_key: SecretStr = SecretStr("fullcowl-secret")
    s3_region: str = "us-east-1"
    s3_secure: bool = False

    # ------------------------------------------------------------- scanners
    semgrep_bin: str = "semgrep"
    trivy_bin: str = "trivy"
    gitleaks_bin: str = "gitleaks"
    scanner_timeout_seconds: int = 900
    scanner_cache_dir: Path = Path("/var/cache/fullcowl/scanners")

    # -------------------------------------------------------------- sandbox
    sandbox_runtime: str = "runsc"
    sandbox_image: str = "ghcr.io/fullcowl/runner:0.2.0"
    sandbox_network: str = "none"
    sandbox_memory: str = "2g"
    sandbox_cpus: str = "2"
    sandbox_pids_limit: int = 256
    sandbox_timeout_seconds: int = 1800
    workspace_root: Path = Path("/var/lib/fullcowl/workspaces")

    # --------------------------------------------------------------- cosign
    cosign_bin: str = "cosign"
    cosign_key: Path | None = None
    cosign_pub: Path | None = None
    cosign_keyless: bool = False
    cosign_identity: str = ""
    cosign_oidc_issuer: str = ""
    attestation_type: str = "https://fullcowl.dev/attestation/v1"

    # --------------------------------------------------------------- github
    github_app_id: str = ""
    github_private_key_path: Path | None = None
    github_webhook_secret: SecretStr = SecretStr("")
    github_api_url: str = "https://api.github.com"
    github_bot_login: str = "fullcowl[bot]"

    # ------------------------------------------------------------------ oidc
    oidc_discovery_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr = SecretStr("")
    oidc_scopes: str = "openid email profile"
    session_secret: SecretStr = SecretStr("change-me")
    default_tenant: str = "default"
    api_token_pepper: SecretStr = SecretStr("change-me")

    # --------------------------------------------------------------- limits
    max_diff_lines: int = 200
    approval_timeout_days: int = 7
    max_case_attempts: int = 2

    # -------------------------------------------------------- observability
    otel_enabled: bool = True
    otel_endpoint: str = "http://otel-collector:4317"
    otel_service_name: str = "fullcowl"
    metrics_enabled: bool = True

    # ------------------------------------------------------------------ web
    cors_origins: str = ""

    @field_validator("workspace_root", "scanner_cache_dir", mode="after")
    @classmethod
    def _expand_path(cls, value: Path) -> Path:
        return value.expanduser()

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def oidc_scope_list(self) -> list[str]:
        return self.oidc_scopes.split()

    @property
    def database_dsn(self) -> str:
        # psycopg accepts the SQLAlchemy-style postgresql:// URL directly.
        return self.database_url

    def github_private_key(self) -> str:
        if not self.github_private_key_path:
            raise RuntimeError("FULLCOWL_GITHUB_PRIVATE_KEY_PATH is not configured")
        return self.github_private_key_path.read_text(encoding="utf-8")

    def ensure_directories(self) -> None:
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.scanner_cache_dir.mkdir(parents=True, exist_ok=True)

    def production_warnings(self) -> list[str]:
        warnings: list[str] = []
        if not self.is_production:
            return warnings
        if self.session_secret.get_secret_value() == "change-me":
            warnings.append("session secret is the default value")
        if self.api_token_pepper.get_secret_value() == "change-me":
            warnings.append("API token pepper is the default value")
        if not self.github_app_id:
            warnings.append("GitHub App is not configured; merge/attest will fail")
        if not self.cosign_keyless and not self.cosign_key:
            warnings.append("cosign is neither keyless nor configured with a key")
        if self.sandbox_runtime == "runc":
            warnings.append("sandbox_runtime=runc is not a security boundary; use runsc")
        return warnings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
