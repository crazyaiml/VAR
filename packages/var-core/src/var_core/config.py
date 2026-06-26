from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Infrastructure
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "var"
    postgres_user: str = "var"
    postgres_password: str = "change_me"

    redis_url: str = "redis://localhost:6379/0"

    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "change_me"

    # LLM
    anthropic_api_key: str = ""
    llm_provider: str = "anthropic"
    llm_base_url: str = ""

    # SCM
    github_app_id: str = ""
    github_app_private_key_path: str = ""
    bitbucket_username: str = ""
    bitbucket_app_password: str = ""

    # JIRA
    jira_base_url: str = ""
    jira_user_email: str = ""
    jira_api_token: str = ""
    jira_project_key: str = "SEC"

    # Notifications
    slack_webhook_url: str = ""
    syslog_host: str = "localhost"
    syslog_port: int = 514
    syslog_protocol: str = "udp"
    var_public_api_url: str = "http://localhost:8000"   # base URL for approval links in notifications

    # S3
    s3_endpoint_url: str = ""
    s3_bucket_evidence: str = "var-evidence"
    s3_bucket_logs: str = "var-logs"
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_region: str = "us-east-1"

    # Org
    org_scm_namespace: str = "bank-org"
    org_internal_pkg_prefixes: str = "com.bank,@bank"

    # Runtime
    log_level: str = "INFO"
    environment: str = "development"

    @property
    def postgres_dsn(self) -> str:
        return (
            f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def internal_pkg_prefixes(self) -> list[str]:
        return [p.strip() for p in self.org_internal_pkg_prefixes.split(",")]


settings = Settings()
