import secrets
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Reads values from the .env file in the project root (see .env.example)."""

    model_config = SettingsConfigDict(env_file="../.env", extra="ignore")

    database_url: str = "postgresql+psycopg://hitl:hitl@localhost:5432/hitl"
    jwt_secret: str = "change-me"
    cors_origins: str = "http://localhost:5173"
    # Roles that must use two-step login (MFA). Everyone else can choose to.
    mfa_required_roles: str = "owner,soc_manager,admin,ml_engineer"
    # Folder with the trained models and baseline_metrics.json (written by ml/ids_ml/train.py)
    ml_models_dir: str = "../ml/models"
    # Folder with the CIC-IDS2017 CSV files, needed to retrain the model
    ml_data_dir: str = "../ml/data/cic2017/MachineLearningCVE"
    # Folder that holds the ids_ml package (Khalis's code), so the backend can import it
    ml_code_dir: str = "../ml"


settings = Settings()


# "change-me" is public in .env.example, so anyone could sign their own login token with it.
# Without a real JWT_SECRET in .env, a random one is made once and kept in backend/.jwt_secret
# (ignored by git), so logins survive restarts and every machine has its own secret.
SECRET_FILE = Path(__file__).resolve().parent.parent / ".jwt_secret"


def local_secret() -> str:
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text().strip()
    secret = secrets.token_urlsafe(32)
    SECRET_FILE.write_text(secret)
    return secret


if settings.jwt_secret in ("", "change-me"):
    settings.jwt_secret = local_secret()