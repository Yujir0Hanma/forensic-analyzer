import logging
from rich.logging import RichHandler
from pathlib import Path

def setup_logger(output_dir: Path) -> logging.Logger:
    """Configure and return a logger with both file and console handlers"""
    logger = logging.getLogger("forensic_analyzer")
    logger.setLevel(logging.INFO)

    # Rich console handler
    console_handler = RichHandler(rich_tracebacks=True)
    console_handler.setLevel(logging.INFO)
    logger.addHandler(console_handler)

    # File handler
    log_file = output_dir / "analysis.log"
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(logging.DEBUG)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger