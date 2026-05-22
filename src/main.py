import logging
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict

import pandas as pd
import typer
from rich.console import Console
from rich.logging import RichHandler

from src import Config
from src.tasks import FileAnalyzer, PatternSearcher, DuplicateFinder
from src.utils import logger

app = typer.Typer()
console = Console()


# Analysis Manager

class AnalysisManager:
    def __init__(self, base_output_dir: Path | str = "forensic_analyses"):
        self.base_output_dir = Path(base_output_dir)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.current_analysis_dir = self.base_output_dir / self.timestamp
        self.setup_directories()

    def setup_directories(self):
        self.dirs = {
            "root": self.current_analysis_dir,
            "reports": self.current_analysis_dir / "reports",
            "logs": self.current_analysis_dir / "logs",
            "temp": self.current_analysis_dir / "temp",
        }
        for d in self.dirs.values():
            d.mkdir(parents=True, exist_ok=True)

    def get_log_path(self) -> Path:
        return self.dirs["logs"] / "analysis.log"

    def get_report_path(self, name: str) -> Path:
        return self.dirs["reports"] / f"{name}.csv"

    def save_report(self, df: pd.DataFrame, name: str):
        path = self.get_report_path(name)
        df.to_csv(path, index=False)
        console.print(f"[green]Saved report:[/green] {path}")

    def create_summary(self, stats: Dict):
        summary_path = self.dirs["reports"] / "analysis_summary.txt"
        with open(summary_path, "w") as f:
            f.write("Forensic Analysis Summary\n")
            f.write(f"Generated: {datetime.now()}\n")
            f.write("=" * 50 + "\n\n")

            for section, data in stats.items():
                f.write(f"\n{section}\n")
                f.write("-" * len(section) + "\n")
                for k, v in data.items():
                    f.write(f"{k}: {v}\n")

        console.print(f"[green]Saved summary:[/green] {summary_path}")

    def cleanup(self):
        if self.dirs["temp"].exists():
            shutil.rmtree(self.dirs["temp"])


# Logger

def setup_logger(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("forensic_analyzer")
    logger.setLevel(logging.INFO)

    logger.addHandler(RichHandler(rich_tracebacks=True))
    fh = logging.FileHandler(log_path)
    fh.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    logger.addHandler(fh)

    return logger


# Risk Classification

def forensic_classification(file_type: str, size: int) -> str:
    if file_type and "executable" in file_type.lower():
        return "High Risk – Executable file"
    elif size > 10 * 1024 * 1024:
        return "Medium Risk – Large file"
    else:
        return "Normal – No immediate forensic concern"


# Forensic Timeline Summary

def generate_timeline_summary(df: pd.DataFrame) -> str:
    if "modified" not in df.columns:
        return "Timeline analysis unavailable."

    df["modified"] = pd.to_datetime(df["modified"], errors="coerce")
    df.dropna(subset=["modified"], inplace=True)

    if df.empty:
        return "No valid timestamp data available."

    recent_cutoff = datetime.now() - timedelta(days=1)
    recent = df[df["modified"] >= recent_cutoff]

    if not recent.empty:
        return f"Recent suspicious activity detected. {len(recent)} file(s) modified in the last 24 hours."
    else:
        return "No recent modification activity detected. Artifacts appear historical."


# Duplicate File Interpretation

def interpret_duplicates(duplicates: dict) -> list[str]:
    interpretations = []

    if not duplicates:
        return ["No duplicate files detected."]

    for _, files in duplicates.items():
        if len(files) > 1:
            exts = {Path(f).suffix.lower() for f in files}
            if ".exe" in exts:
                interpretations.append(
                    "Duplicate executable files detected across multiple locations. Possible malware propagation."
                )
            else:
                interpretations.append(
                    "Duplicate files detected across directories. Possible unauthorized copying."
                )

    return interpretations


# MAIN ANALYSIS COMMAND

@app.command()
def analyze(
    directory: Path = typer.Argument(..., exists=True, file_okay=False),
    output_dir: Path = typer.Option("forensic_analyses"),
    context_lines: int = typer.Option(2),
):
    analysis_mgr = AnalysisManager(output_dir)
    logger = setup_logger(analysis_mgr.get_log_path())

    try:
        # File Analysis
        file_analyzer = FileAnalyzer(logger)
        file_info_list = file_analyzer.analyze_directory(directory)

        df_files = pd.DataFrame([
            {
                "path": str(f.path),
                "file_type": f.file_type,
                "size": f.size,
                "md5": f.md5,
                "sha256": f.sha256,
                "created": f.created,
                "modified": f.modified,
                "forensic_risk": forensic_classification(f.file_type, f.size),
            }
            for f in file_info_list
        ])
        analysis_mgr.save_report(df_files, "file_analysis")

        # Pattern search
        with console.status("Searching for patterns..."):
            pattern_searcher = PatternSearcher(Config().PATTERNS, logger)
            search_results = pattern_searcher.search_files(file_info_list, context_lines)

        if search_results:
            df_patterns = pd.DataFrame([{
                'path': str(s.path),
                'pattern_type': s.pattern_type,
                'found_value': s.found_value,
                'line_number': s.line_number,
                'context': s.context,
                'forensic_significance': "Potential sensitive information exposure"
            } for s in search_results])
        else:
            df_patterns = pd.DataFrame([{
                'path': 'N/A',
                'pattern_type': 'None',
                'found_value': 'None',
                'line_number': 'N/A',
                'context': 'No sensitive patterns detected',
                'forensic_significance': 'No evidence of sensitive data exposure'
            }])

        analysis_mgr.save_report(df_patterns, 'pattern_search')


        # Duplicate Detection
        duplicate_finder = DuplicateFinder(logger)
        duplicates = duplicate_finder.find_duplicates(file_info_list)

        # Processed Interpretations
        timeline_summary = generate_timeline_summary(df_files)
        duplicate_interpretations = interpret_duplicates(duplicates)

        # Summary
        stats = {
            "File Analysis": {
                "Total files analyzed": len(file_info_list),
                "High-risk executable files": sum(
                    1 for f in file_info_list if f.file_type and "executable" in f.file_type.lower()
                ),
                "Large files (>10MB)": sum(f.size > 10 * 1024 * 1024 for f in file_info_list),
            },
            "Forensic Timeline Summary": {
                "Interpretation": timeline_summary
            },
            "Duplicate File Interpretation": {
                f"Finding {i+1}": text
                for i, text in enumerate(duplicate_interpretations)
            },
        }

        analysis_mgr.create_summary(stats)
        analysis_mgr.cleanup()

        console.print("[green]Analysis completed successfully![/green]")

    except Exception as e:
        logger.error(e, exc_info=True)
        raise typer.Exit(1)


if __name__ == "__main__":
    app()