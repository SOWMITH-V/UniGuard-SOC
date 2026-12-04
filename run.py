"""Application startup script for local and cloud WSGI deployment."""

import os

from app.factory import create_app
from config.settings import get_config


config = get_config()
app = create_app(config)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    host = os.getenv("HOST", "127.0.0.1")
    app.run(
        host=host,
        port=port,
        debug=config.debug,
    )
