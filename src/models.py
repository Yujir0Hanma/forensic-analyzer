from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

@dataclass
class FileInfo:
    """Class for storing file analysis results"""
    path: Path
    file_type: str
    md5: str
    sha256: str
    size: int
    created: datetime
    modified: datetime

@dataclass
class SearchResult:
    """Class for storing pattern search results"""
    path: Path
    pattern_type: str
    found_value: str
    line_number: int
    context: str  # Added to show surrounding context