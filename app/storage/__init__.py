"""Optional local SQLite persistence."""

from app.storage.sqlite_store import list_recent_analyses, record_analysis_run

__all__ = ["record_analysis_run", "list_recent_analyses"]
