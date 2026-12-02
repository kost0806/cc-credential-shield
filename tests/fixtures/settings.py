import os

DEBUG = False
SECRET_KEY = "Fixture-Py-Secret-131"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "PASSWORD": os.environ.get("DB_PASSWORD", "Fixture-Py-Default-132"),
        "HOST": "db",
    }
}
API_TOKEN = os.environ["API_TOKEN"]


def login(user, password):
    if not check_password(password, user.password_hash):
        raise ValueError("bad password")
    token = generate_token(user)
    return token


class Settings:
    password: str
    api_key: Optional[str] = None
