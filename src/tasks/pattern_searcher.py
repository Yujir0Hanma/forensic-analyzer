from pathlib import Path
from typing import List, Dict, Pattern
import logging
from ..models import FileInfo, SearchResult


class PatternSearcher:
    def __init__(self, patterns: Dict[str, Pattern], logger: logging.Logger):
        self.patterns = patterns
        self.logger = logger

    def search_files(self, file_info_list: List[FileInfo], context_lines: int = 2) -> List[SearchResult]:
        """Search for patterns in text files with context"""
        self.logger.info("Starting pattern search")
        results = []

        for file_info in file_info_list:
            if self._is_text_file(file_info.file_type):
                try:
                    results.extend(self._search_file(file_info, context_lines))
                except Exception as e:
                    self.logger.error(f"Error searching {file_info.path}: {e}")

        self.logger.info(f"Found {len(results)} pattern matches")
        return results

    def _is_text_file(self, mime_type: str) -> bool:
        """Check if file is likely to be text-based"""
        text_types = {'text/', 'application/json', 'application/xml', 'application/javascript'}
        return any(mime_type.startswith(text_type) for text_type in text_types)

    def _search_file(self, file_info: FileInfo, context_lines: int) -> List[SearchResult]:
        """Search a single file for patterns with context"""
        results = []

        try:
            with open(file_info.path, 'r', encoding='utf-8') as f:
                lines = f.readlines()

            for i, line in enumerate(lines, 1):
                for pattern_name, pattern in self.patterns.items():
                    matches = pattern.finditer(line)
                    for match in matches:
                        start = max(0, i - context_lines - 1)
                        end = min(len(lines), i + context_lines)
                        context = ''.join(lines[start:end])

                        results.append(SearchResult(
                            path=file_info.path,
                            pattern_type=pattern_name,
                            found_value=match.group(),
                            line_number=i,
                            context=context.strip()
                        ))
        except UnicodeDecodeError:
            self.logger.warning(f"File {file_info.path} appears to be binary despite MIME type")

        return results