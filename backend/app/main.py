"""ASGI application entry point for Uvicorn/Gunicorn."""

from app.factory import create_app

app = create_app()
