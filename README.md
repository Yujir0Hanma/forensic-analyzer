# Forensic Analysis Tool

A modular Python tool for digital forensics analysis, focusing on file analysis, pattern detection, and duplicate identification. This tool was developed as part of the "Digital forensics" course project.

## Features

- **File Analysis**
  - Recursive directory scanning
  - File type detection using signatures
  - MD5 and SHA256 hash calculation
  - File metadata extraction (creation/modification times)

- **Pattern Search**
  - Email addresses
  - IP addresses
  - Credit card numbers
  - URLs
  - Contextual line capture around matches

- **Duplicate Detection**
  - SHA256-based file comparison
  - Duplicate file grouping
  - Storage space analysis

## Project Structure

```
project/
├── src/
│   ├── __init__.py
│   ├── main.py          # Main script entry point
│   ├── config.py        # Configuration settings
│   ├── models.py        # Data models
│   ├── utils/           # Utility functions
│   │   ├── __init__.py
│   │   └── logger.py
│   └── tasks/           # Core functionality modules
│       ├── __init__.py
│       ├── file_analyzer.py
│       ├── pattern_searcher.py
│       └── duplicate_finder.py
└── tests/               # Test suite
    ├── __init__.py
    └── test_tasks.py
```

## Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd <repository-name>
```

2. Create and activate a virtual environment:
```bash
python -m venv .venv
# On Windows:
.venv\Scripts\activate

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

Basic usage:
```bash
python -m src.main "path/to/analyze"
```

With custom options:
```bash
python -m src.main "path/to/analyze" --output "custom/output/dir" --context 4
```

### Command Line Options

- `directory`: Path to the directory to analyze (required)
- `--output`, `-o`: Custom output directory (default: "forensic_analyses")
- `--context`, `-c`: Number of context lines around pattern matches (default: 2)

### Output Structure

Each analysis run creates a timestamped directory with the following structure:
```
forensic_analyses/
└── YYYYMMDD_HHMMSS/
    ├── logs/
    │   └── analysis.log         # Detailed execution log
    ├── reports/
    │   ├── file_analysis.csv    # File analysis results
    │   ├── pattern_search.csv   # Pattern detection results
    │   ├── duplicates.csv       # Duplicate file listings
    │   └── analysis_summary.txt # Human-readable summary
    ├── extracted_files/         # Any extracted content
    └── temp/                    # Temporary files (cleaned after analysis)
```

## Report Formats

### File Analysis Report
- Path
- File type
- MD5 hash
- SHA256 hash
- File size
- Creation time
- Modification time

### Pattern Search Report
- File path
- Pattern type
- Found value
- Line number
- Context (surrounding lines)

### Duplicates Report
- File paths
- SHA256 hash
- Group information

## Development

### Adding New Features

1. Create new task modules in `src/tasks/`
2. Update `models.py` if new data structures are needed
3. Add configuration in `config.py`
4. Update main script to incorporate new functionality

### Running Tests

```bash
pytest tests/
```