from pathlib import Path
from typing import List, Dict
import logging
from ..models import FileInfo


class DuplicateFinder:
    def __init__(self, logger: logging.Logger):
        self.logger = logger

    def find_duplicates(self, file_info_list: List[FileInfo]) -> Dict[str, List[Path]]:
        """Find duplicate files based on hash values"""
        self.logger.info("Starting duplicate file analysis")
        duplicates = {}
        hash_map = {}

        for file_info in file_info_list:
            # Use SHA256 for duplicate detection
            if file_info.sha256 in hash_map:
                if file_info.sha256 not in duplicates:
                    duplicates[file_info.sha256] = [hash_map[file_info.sha256]]
                duplicates[file_info.sha256].append(file_info.path)
            else:
                hash_map[file_info.sha256] = file_info.path

        self.logger.info(f"Found {len(duplicates)} groups of duplicate files")
        return duplicates