import os

import psycopg
from fastapi import FastAPI, HTTPException

app = FastAPI(
    title="Educational SIEM API",
    version="0.1.0"
)


@app.get("/")
def root():
    return {
        "application": "Educational SIEM",
        "version": "0.1.0",
        "status": "running"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/health/db")
def database_health():
    try:
        with psycopg.connect(
            os.environ["DATABASE_URL"],
            connect_timeout=3
        ) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        )

    return {
        "status": "ok",
        "database": "connected"
    }
