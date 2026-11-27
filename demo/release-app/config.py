import os


def get_api_token():
    return os.environ.get("APP_API_TOKEN")
