"""Accès à la base SQLite de BanqueAtlas."""
import os
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "common" / "schema.sql"
DEFAULT_DB_PATH = ROOT / "data" / "banqueatlas.db"


def db_path() -> Path:
    """Chemin de la base ; modifiable par la variable d'environnement BANQUEATLAS_DB."""
    return Path(os.environ.get("BANQUEATLAS_DB", DEFAULT_DB_PATH))


def get_connection(path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or db_path())
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
