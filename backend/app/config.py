import os
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore')
    app_name: str = 'NOVA Identity'
    issuer: str = 'http://localhost:8000'
    database_url: str = 'sqlite:///./nova_identity.db'
    secret_key: str = 'CHANGE-ME-IN-PRODUCTION-TO-A-LONG-RANDOM-SECRET'
    jwt_private_key: str = ''
    jwt_public_key: str = ''
    access_token_minutes: int = 10
    refresh_token_days: int = 30
    admin_emails: str = ''
    admin_bootstrap_token: str = ''
    secure_cookies: bool = False
    cors_origins_raw: str = ''

    @property
    def cors_origins(self) -> list[str]:
        return [x.strip() for x in self.cors_origins_raw.split(',') if x.strip()]

    @property
    def admins(self) -> set[str]:
        return {x.strip().lower() for x in self.admin_emails.split(',') if x.strip()}

settings = Settings()
