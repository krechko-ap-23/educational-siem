import os

from app.version import APP_VERSION

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from pathlib import Path
from fastapi.staticfiles import StaticFiles

from app.routes import router
from app.ingest import router as ingest_router
from app.ui import router as ui_router

app = FastAPI(
    title="Educational SIEM API",
    version=APP_VERSION,
)

app.include_router(router)
app.include_router(ingest_router)
app.include_router(ui_router)

app.mount(
    "/ui/static",
    StaticFiles(
        directory=Path(__file__).resolve().parent / "static",
        follow_symlink=False,
    ),
    name="ui-static",
)

@app.exception_handler(SQLAlchemyError)
async def database_error_handler(
    request: Request,
    exc: SQLAlchemyError,
):
    return JSONResponse(
        status_code=503,
        content={"detail": "Database operation unavailable"},
    )


@app.get("/")
def root():
    return {
        "application": "Educational SIEM",
        "version": APP_VERSION,
        "status": "running",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/health/db")
def database_health():
    try:
        with psycopg.connect(
            os.environ["DATABASE_URL"],
            connect_timeout=3,
        ) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable",
        ) from None

    return {
        "status": "ok",
        "database": "connected",
    }
