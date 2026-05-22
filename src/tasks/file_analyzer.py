import hashlib
import mimetypes
import filetype
from pathlib import Path
from datetime import datetime
from typing import List
import logging
from ..models import FileInfo


class FileAnalyzer:
    def __init__(self, logger: logging.Logger):
        self.logger = logger
        mimetypes.init()

    def analyze_directory(self, directory: Path) -> List[FileInfo]:
        """Analyze all files in a directory recursively"""
        self.logger.info(f"Starting file analysis in {directory}")
        results = []
        try:
            for file_path in directory.rglob('*'):
                if file_path.is_file():
                    try:
                        file_info = self._analyze_file(file_path)
                        results.append(file_info)
                    except Exception as e:
                        self.logger.error(f"Error processing {file_path}: {e}")
        except Exception as e:
            self.logger.error(f"Error accessing directory {directory}: {e}")

        self.logger.info(f"Completed analysis of {len(results)} files")
        return results

    def _analyze_file(self, file_path: Path) -> FileInfo:
        """Analyze a single file"""
        # Get file type
        file_type = mimetypes.guess_type(str(file_path))[0]
        if file_type is None:
            kind = filetype.guess(str(file_path))
            file_type = kind.mime if kind else 'application/octet-stream'

        # Calculate hashes
        md5, sha256 = self._calculate_hashes(file_path)

        # Get file stats
        stats = file_path.stat()

        return FileInfo(
            path=file_path,
            file_type=file_type,
            md5=md5,
            sha256=sha256,
            size=stats.st_size,
            created=datetime.fromtimestamp(stats.st_birthtime),
            modified=datetime.fromtimestamp(stats.st_mtime)
        )

    def _calculate_hashes(self, file_path: Path) -> tuple[str, str]:
        """Calculate MD5 and SHA256 hashes for a file"""
        md5_hash = hashlib.md5()
        sha256_hash = hashlib.sha256()

        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                md5_hash.update(chunk)
                sha256_hash.update(chunk)

        return md5_hash.hexdigest(), sha256_hash.hexdigest()