"""The first operator needs the code that the server writes in its log."""


def setup_code() -> str:
    from app.security import setup_code as code  # the fixtures import the application again
    return code()
