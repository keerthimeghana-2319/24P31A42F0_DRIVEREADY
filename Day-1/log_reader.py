"""
Day-1 Module 1: Log File Reader & Validator
Reads CSV or TXT log files safely with path, extension, and encoding checks.
"""

from pathlib import Path
from typing import List, Tuple

SUPPORTED_EXTENSIONS = {".csv", ".txt"}


class LogFileError(Exception):
    """Raised when a log file fails validation or cannot be read."""


def validate_log_path(file_path: Path) -> Path:
    """Verify that the target path exists, is a regular file, is .csv/.txt, and is non-empty."""
    path = Path(file_path).expanduser()
    if not path.exists():
        raise LogFileError(f"Log file not found: {path}")
    if not path.is_file():
        raise LogFileError(f"Path is not a regular file: {path}")
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise LogFileError(
            f"Unsupported file extension '{path.suffix}'. Allowed: {', '.join(sorted(SUPPORTED_EXTENSIONS))}."
        )
    if path.stat().st_size == 0:
        raise LogFileError(f"Log file is empty: {path}")
    return path


def read_log_lines(file_path: Path) -> Tuple[str, List[str]]:
    """
    Validate and read lines from a CSV or TXT log file.
    Returns (file_extension, list_of_lines).
    """
    validated = validate_log_path(file_path)
    try:
        content = validated.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogFileError(f"Unable to decode '{validated.name}' as UTF-8: {exc}") from exc
    except OSError as exc:
        raise LogFileError(f"Unable to read '{validated.name}': {exc}") from exc

    lines = content.splitlines()
    if not any(line.strip() for line in lines):
        raise LogFileError(f"Log file '{validated.name}' contains no readable data.")
    return validated.suffix.lower(), lines
