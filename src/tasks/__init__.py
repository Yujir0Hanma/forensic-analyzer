"""
Task modules for different forensic analysis operations
"""
from .file_analyzer import FileAnalyzer
from .pattern_searcher import PatternSearcher
from .duplicate_finder import DuplicateFinder

__all__ = [
    'FileAnalyzer',
    'PatternSearcher',
    'DuplicateFinder'
]