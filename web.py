from flask import Flask, request, send_file
import subprocess
import sys
from pathlib import Path
import pandas as pd
from collections import Counter
import uuid
import shutil
from datetime import datetime, timedelta

from fpdf import FPDF
import matplotlib.pyplot as plt

#setup flask app

app = Flask(__name__)

UPLOAD_DIR = Path("web_uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

OUTPUT_DIR = Path("outputs")
OUTPUT_DIR.mkdir(exist_ok=True)

FORENSIC_DIR = Path("forensic_analyses")

#html template

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Digital Forensic Risk Analysis</title>

    <!-- DataTables CSS -->
    <link rel="stylesheet"
          href="https://cdn.datatables.net/1.13.6/css/jquery.dataTables.min.css">

    <!-- jQuery -->
    <script src="https://code.jquery.com/jquery-3.7.0.min.js"></script>

    <!-- DataTables JS -->
    <script src="https://cdn.datatables.net/1.13.6/js/jquery.dataTables.min.js"></script>

    <style>
        body {{ font-family: Arial, sans-serif; background: #f4f6f9; padding: 30px; }}
        .container {{ max-width: 1200px; margin: auto; }}
        .box {{ background: white; padding: 20px; border-radius: 8px; margin-bottom: 25px; }}
        .cards {{ display: flex; gap: 20px; margin-bottom: 25px; }}
        .card {{ flex: 1; padding: 20px; background: white; border-radius: 8px; }}
        .high {{ color: #dc3545; }}
        .medium {{ color: #f39c12; }}
        .normal {{ color: #28a745; }}

        table.dataTable thead th {{
            background-color: #f1f1f1;
        }}
    </style>
</head>

<body>

<div class="container">
<h1>Digital Forensic Risk Analysis</h1>

<div class="box">
<form method="post" enctype="multipart/form-data">
<input type="file" name="folder" webkitdirectory multiple required>
<br><br>
<button type="submit">Analyze Folder</button>
</form>
</div>

{content}
</div>

</body>
</html>
"""


def generate_timeline_summary(df):
    df["modified"] = pd.to_datetime(df["modified"], errors="coerce")
    df = df.dropna(subset=["modified"])

    if df.empty:
        return "No valid timestamp data was available for forensic timeline analysis."

    start = df["modified"].min()
    end = df["modified"].max()
    span = (end - start).total_seconds()

    return (
        f"File modification activity spans from {start} to {end} "
        f"(approximately {round(span, 2)} seconds). "
        f"{len(df)} files show closely aligned timestamps, indicating bulk file operations "
        f"such as extraction, copying, or automated system activity rather than targeted malicious modification."
    )

def render_interactive_table(title, df, table_id):
    if df.empty:
        return f"<div class='box'><h3>{title}</h3><p>No files detected.</p></div>"

    rows = ""
    for _, r in df.iterrows():
        rows += f"""
        <tr>
            <td>{Path(r['path']).name}</td>
            <td>{r['file_type']}</td>
            <td>{r['size']}</td>
            <td>{r['modified']}</td>
            <td style="font-size:11px;">{r['sha256']}</td>
        </tr>
        """

    return f"""
    <div class="box">
        <h3>{title}</h3>
        <table id="{table_id}" class="display">
            <thead>
                <tr>
                    <th>File</th>
                    <th>Type</th>
                    <th>Size</th>
                    <th>Modified</th>
                    <th>SHA256</th>
                </tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>
    </div>

    <script>
    $(document).ready(function() {{
        $('#{table_id}').DataTable({{
            pageLength: 10,
            lengthMenu: [10, 25, 50, 100],
            order: [[3, 'desc']]
        }});
    }});
    </script>
    """

def render_pattern_table(df):
    if df.empty:
        return "<div class='box'><h3>Pattern Matches</h3><p>No sensitive patterns detected.</p></div>"

    rows = ""
    for _, r in df.iterrows():
        rows += f"""
        <tr>
            <td>{Path(r['path']).name}</td>
            <td>{r['pattern_type']}</td>
            <td>{r['found_value']}</td>
            <td>{r['line_number']}</td>
        </tr>
        """

    return f"""
    <div class="box">
        <h3>Sensitive Pattern Matches</h3>
        <table id="patternTable" class="display">
            <thead>
                <tr>
                    <th>File</th>
                    <th>Pattern Type</th>
                    <th>Matched Value</th>
                    <th>Line</th>
                </tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>
    </div>

    <script>
    $(document).ready(function() {{
        $('#patternTable').DataTable({{
            pageLength: 10,
            order: [[3, 'asc']]
        }});
    }});
    </script>
    """


#pdf generation

class PDFReport(FPDF):
    def header(self):
        self.set_font("Arial", "B", 16)
        self.cell(0, 12, "Digital Forensic Analysis Report", ln=1, align="C")
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Arial", "I", 8)
        self.cell(0, 10, f"Generated on {datetime.now()}", 0, 0, "C")


def write_paragraph(pdf, text, size=11):
    pdf.set_font("Arial", "", size)
    pdf.multi_cell(pdf.w - 2 * pdf.l_margin, 7, str(text))
    pdf.ln(2)


def add_file_evidence(pdf, title, df):
    pdf.add_page()
    pdf.set_font("Arial", "B", 13)
    pdf.cell(0, 8, title, ln=1)
    pdf.ln(2)

    if df.empty:
        write_paragraph(pdf, "No files detected under this category.")
        return

    pdf.set_font("Arial", "B", 9)
    pdf.cell(50, 8, "File", 1)
    pdf.cell(45, 8, "Type", 1)
    pdf.cell(25, 8, "Size", 1)
    pdf.cell(40, 8, "Modified", 1)
    pdf.ln()

    pdf.set_font("Arial", "", 9)

    for _, r in df.iterrows():
        pdf.cell(50, 8, Path(r["path"]).name[:30], 1)
        pdf.cell(45, 8, str(r["file_type"])[:25], 1)
        pdf.cell(25, 8, str(r["size"]), 1)
        pdf.cell(40, 8, str(r["modified"]), 1)
        pdf.ln()

        pdf.set_font("Arial", "I", 8)
        write_paragraph(pdf, f"SHA256: {r['sha256']}", 8)
        pdf.set_font("Arial", "", 9)


def add_duplicates(pdf, df):
    pdf.add_page()
    pdf.set_font("Arial", "B", 13)
    pdf.cell(0, 8, "Duplicate File Evidence", ln=1)
    pdf.ln(3)

    dup_groups = df[df.duplicated("sha256", keep=False)].groupby("sha256")

    if dup_groups.ngroups == 0:
        write_paragraph(pdf, "No duplicate files were detected.")
        return

    for sha, group in dup_groups:
        pdf.set_font("Arial", "B", 10)
        write_paragraph(pdf, "SHA256:")
        pdf.set_font("Arial", "", 9)
        write_paragraph(pdf, sha)

        for _, r in group.iterrows():
            write_paragraph(pdf, f"File: {Path(r['path']).name}", 9)

        pdf.ln(3)

def add_pattern_evidence(pdf, df):
    pdf.add_page()
    pdf.set_font("Arial", "B", 13)
    pdf.cell(0, 8, "Sensitive Pattern Findings", ln=1)
    pdf.ln(3)

    if df.empty:
        write_paragraph(pdf, "No sensitive patterns were detected.")
        return

    pdf.set_font("Arial", "B", 9)
    pdf.cell(50, 8, "File", 1)
    pdf.cell(40, 8, "Pattern", 1)
    pdf.cell(30, 8, "Line", 1)
    pdf.ln()

    pdf.set_font("Arial", "", 9)
    for _, r in df.iterrows():
        pdf.cell(50, 8, Path(r["path"]).name[:30], 1)
        pdf.cell(40, 8, r["pattern_type"][:20], 1)
        pdf.cell(30, 8, str(r["line_number"]), 1)
        pdf.ln()

        pdf.set_font("Arial", "I", 8)
        write_paragraph(pdf, f"Matched Value: {r['found_value']}", 8)
        pdf.set_font("Arial", "", 9)

def generate_pdf(df, high_df, medium_df, pattern_df, timeline, chart_path):
    pdf = PDFReport()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    write_paragraph(pdf, f"Total Files Analyzed: {len(df)}")

    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "Forensic Timeline Summary", ln=1)
    write_paragraph(pdf, timeline)

    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 8, "Risk-Based Interpretation", ln=1)

    write_paragraph(
        pdf,
        "High Risk Files are executable files capable of executing code on the system. "
        "Such files are commonly associated with malware or unauthorized software and "
        "should be preserved for deeper forensic examination."
    )

    write_paragraph(
        pdf,
        "Medium Risk Files are unusually large files that may indicate data aggregation, "
        "staging, or potential data exfiltration."
    )

    add_file_evidence(pdf, "High Risk File Evidence", high_df)
    add_file_evidence(pdf, "Medium Risk File Evidence", medium_df)
    add_duplicates(pdf, df)
    add_pattern_evidence(pdf, pattern_df)

    pdf.add_page()
    pdf.image(str(chart_path), w=170)

    out = OUTPUT_DIR / "forensic_report.pdf"
    pdf.output(str(out))
    return out

#flask 

@app.route("/", methods=["GET", "POST"])
def index():
    content = ""

    if request.method == "POST":
        files = request.files.getlist("folder")

        session_dir = UPLOAD_DIR / str(uuid.uuid4())
        session_dir.mkdir(parents=True)

        for f in files:
            p = session_dir / f.filename
            p.parent.mkdir(parents=True, exist_ok=True)
            f.save(p)

        subprocess.run([sys.executable, "-m", "src.main", str(session_dir)])

        latest = max(FORENSIC_DIR.iterdir(), key=lambda x: x.stat().st_mtime)
        df = pd.read_csv(latest / "reports" / "file_analysis.csv")

        #pattern

        pattern_df = pd.read_csv(latest / "reports" / "pattern_search.csv")
        content += render_pattern_table(pattern_df)

        high_df = df[df["forensic_risk"].str.contains("High Risk", na=False)]
        medium_df = df[df["forensic_risk"].str.contains("Medium Risk", na=False)]

        risk_counts = Counter(df["forensic_risk"])
        high = sum(v for k, v in risk_counts.items() if "High Risk" in k)
        medium = sum(v for k, v in risk_counts.items() if "Medium Risk" in k)
        normal = len(df) - high - medium

        timeline = generate_timeline_summary(df)

        plt.figure()
        plt.bar(["High Risk", "Medium Risk", "Normal"], [high, medium, normal],
                color=["red", "orange", "green"])
        chart_path = OUTPUT_DIR / "risk_chart.png"
        plt.savefig(chart_path)
        plt.close()

        content += render_interactive_table(
            "High Risk Files",
            high_df,
            "highRiskTable"
        )

        content += render_interactive_table(
            "Medium Risk Files",
            medium_df,
            "mediumRiskTable"
        )

        content += render_pattern_table(pattern_df)

        generate_pdf(df, high_df, medium_df, pattern_df, timeline, chart_path)

        content = f"""
        <div class="cards">
            <div class="card"><b>Total</b><br>{len(df)}</div>
            <div class="card high"><b>High Risk</b><br>{high}</div>
            <div class="card medium"><b>Medium Risk</b><br>{medium}</div>
            <div class="card normal"><b>Normal</b><br>{normal}</div>
        </div>

        <div class="box">
            <a href="/download"><button>Download PDF Report</button></a>
        </div>
        """

        shutil.rmtree(session_dir)

    return HTML.format(content=content)


@app.route("/download")
def download():
    return send_file(OUTPUT_DIR / "forensic_report.pdf", as_attachment=True)


if __name__ == "__main__":
    app.run(debug=True)
