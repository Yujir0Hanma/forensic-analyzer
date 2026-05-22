from pathlib import Path
from dataclasses import dataclass
from typing import Dict, Pattern
import re


@dataclass
class Config:
    """Configuration settings for the forensic analyzer"""
    PATTERNS: Dict[str, Pattern] = None
    OUTPUT_DIR: Path = Path("output")

    def __post_init__(self):
        self.PATTERNS = {
            'email': re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
            'ip': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
            'credit_card': re.compile(r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b'),
            'url': re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')
        }
        self.OUTPUT_DIR.mkdir(exist_ok=True)