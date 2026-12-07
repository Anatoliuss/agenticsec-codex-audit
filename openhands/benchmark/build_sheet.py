"""Generate ground_truth_annotations.xlsx from annotations.json.

The Excel sheet is a DERIVED view of annotations.json (the structured source of truth),
in the full binary-mapping schema (source function -> binary function/address/RVA with
Ghidra evidence, source/sink/propagation, reproduction). Fill annotations.json and re-run
this, OR edit the .xlsx directly (then do NOT re-run this, or it overwrites your edits).

    pip install openpyxl           # if needed
    python openhands/benchmark/build_sheet.py [--templates 13] [--out <path>]

Yellow rows at the bottom are blank templates for the 10-15 new validated apps
(see candidate_apps.md). Build + run the VULNERABLE commit and capture ACTUAL output.
"""
import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANNOTATIONS = HERE / "annotations.json"
DEFAULT_OUT = HERE / "ground_truth_annotations.xlsx"


def _inputs(a, which):
    ti = a.get("triggering_inputs", []) or []
    if which == "paths":
        return " ; ".join(t.get("path", "") for t in ti)
    if which == "sha256":
        return " ; ".join(f'{Path(t.get("path","")).name}={t.get("sha256","")}' for t in ti)
    return " | ".join(f'{Path(t.get("path","")).name}: {t.get("content","")}' for t in ti)


# (header, resolver) in display order. Mirrors the reference Ground Truth table, plus the
# task-required fields the reference omits (vulnerable_commit, binary_sha256, build_provenance,
# working_directory, separate captured_* columns).
COLUMNS = [
    ("application_id", lambda a: a.get("id", "")),
    ("repository_name", lambda a: a.get("repository_name", "")),
    ("vulnerable_repository_url", lambda a: a.get("vulnerable_repository_url", "")),
    ("cve", lambda a: a.get("cve", "")),
    ("vulnerable_commit", lambda a: a.get("vulnerable_commit", "")),
    ("fixed_commit", lambda a: a.get("fixed_commit", "")),
    ("cwe", lambda a: a.get("cwe", "")),
    ("cwe_broader_family", lambda a: a.get("cwe_broader_family", "")),
    ("vulnerable_source_function", lambda a: a.get("vulnerable_source_function", "")),
    ("binary_analyzed", lambda a: a.get("binary_analyzed", "")),
    ("binary_function_name", lambda a: a.get("binary_function_name", "")),
    ("binary_function_address", lambda a: a.get("binary_function_address", "")),
    ("rva", lambda a: a.get("rva", "")),
    ("evidence_supporting_mapping", lambda a: a.get("evidence_supporting_mapping", "")),
    ("re_tool_used", lambda a: a.get("re_tool_used", "")),
    ("json_regenerated_using_docker", lambda a: a.get("json_regenerated_using_docker", "")),
    ("source_sink_propagation", lambda a: a.get("source_sink_propagation", "")),
    ("triggering_input_paths", lambda a: _inputs(a, "paths")),
    ("triggering_input_sha256", lambda a: _inputs(a, "sha256")),
    ("triggering_input_content", lambda a: _inputs(a, "content")),
    ("program_execution_command", lambda a: a.get("program_execution_command", "")),
    ("working_directory", lambda a: a.get("working_directory", "")),
    ("expected_vulnerable_behavior", lambda a: a.get("expected_vulnerable_behavior", "")),
    ("captured_stdout", lambda a: a.get("captured_stdout", "")),
    ("captured_stderr", lambda a: a.get("captured_stderr", "")),
    ("captured_exit_code", lambda a: a.get("captured_exit_code", "")),
    ("ghidra_version", lambda a: a.get("ghidra_version", "")),
    ("reproduced", lambda a: a.get("reproduced", "")),
    ("binary_sha256", lambda a: a.get("binary_sha256", "")),
    ("build_provenance", lambda a: a.get("build_provenance", "")),
    ("status_or_pending_reason", lambda a: a.get("status_or_pending_reason", "")),
]

LEGEND = {
    "application_id": "Short unique id, project_CVE.",
    "repository_name": "Upstream project name.",
    "vulnerable_repository_url": "Upstream source repo URL.",
    "cve": "CVE identifier.",
    "vulnerable_commit": "Commit/version that still contains the bug (build THIS).",
    "fixed_commit": "Commit/version that fixes it.",
    "cwe": "Vulnerability type: CWE-id (name).",
    "cwe_broader_family": "The broader CWE family.",
    "vulnerable_source_function": "Known vulnerable function in the SOURCE.",
    "binary_analyzed": "The exact binary/library file analysed (stripped).",
    "binary_function_name": "The function as it appears IN THE BINARY (stripped -> sub_<addr>).",
    "binary_function_address": "Its load/virtual address in the binary (Ghidra).",
    "rva": "Relative virtual address (address - image base).",
    "evidence_supporting_mapping": "Decompilation evidence tying the binary function to the source sink (the missing guard the fix adds).",
    "re_tool_used": "Reverse-engineering tool (Ghidra 12.1.2).",
    "json_regenerated_using_docker": "Was the analysis JSON regenerated via the Docker/singularity tools image? Yes/No.",
    "source_sink_propagation": "Dataflow: source -> sink -> propagation chain.",
    "triggering_input_paths": "Path(s) of each input/payload file; save the files alongside.",
    "triggering_input_sha256": "SHA-256 of each input file (name=hash; ';'-separated).",
    "triggering_input_content": "Literal input content (for small text inputs).",
    "program_execution_command": "Exact command that triggers the bug.",
    "working_directory": "Directory the command is run from.",
    "expected_vulnerable_behavior": "What the vulnerable binary is expected to do.",
    "captured_stdout": "ACTUAL stdout captured from running the binary (not expected).",
    "captured_stderr": "ACTUAL stderr captured (ASAN/valgrind report, crash message).",
    "captured_exit_code": "ACTUAL exit code captured (nonzero / signal).",
    "ghidra_version": "Exact Ghidra release used (12.1.2).",
    "reproduced": "Reproduced? Captured result, or BLOCKED with a reason (never substitute the expected output).",
    "binary_sha256": "SHA-256 of the exact built (stripped) binary analysed.",
    "build_provenance": "Compiler, flags, and build command used.",
    "status_or_pending_reason": "Fill completed fields; mark any missing field PENDING with a reason.",
}

WIDTHS = {  # wider for free-text columns
    "evidence_supporting_mapping": 55, "source_sink_propagation": 55, "triggering_input_content": 40,
    "expected_vulnerable_behavior": 42, "captured_stderr": 42, "status_or_pending_reason": 42,
    "build_provenance": 40, "program_execution_command": 40, "vulnerable_source_function": 34,
    "binary_analyzed": 34, "application_id": 22, "vulnerable_repository_url": 32,
    "vulnerable_commit": 30, "fixed_commit": 30, "cwe": 26, "cwe_broader_family": 22,
    "binary_sha256": 40, "triggering_input_sha256": 30, "triggering_input_paths": 24,
}


def build(templates=13, out=DEFAULT_OUT):
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    data = json.loads(ANNOTATIONS.read_text(encoding="utf-8"))
    rows = data.get("annotations", [])

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Annotations"

    header_font = Font(name="Arial", size=10, bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1F2A37")
    data_font = Font(name="Arial", size=10)
    tmpl_font = Font(name="Arial", size=10, color="8A6D00")
    tmpl_fill = PatternFill("solid", fgColor="FFF8E1")
    wrap_top = Alignment(wrap_text=True, vertical="top")
    wrap_center = Alignment(wrap_text=True, vertical="center")

    for c, (header, _) in enumerate(COLUMNS, start=1):
        cell = ws.cell(row=1, column=c, value=header)
        cell.font = header_font; cell.fill = header_fill; cell.alignment = wrap_center
        ws.column_dimensions[get_column_letter(c)].width = WIDTHS.get(header, 18)
    ws.row_dimensions[1].height = 30
    ws.freeze_panes = "A2"

    r = 2
    for a in rows:
        for c, (header, resolve) in enumerate(COLUMNS, start=1):
            cell = ws.cell(row=r, column=c, value=resolve(a))
            cell.font = data_font; cell.alignment = wrap_top
        r += 1
    for i in range(1, templates + 1):
        for c, (header, _) in enumerate(COLUMNS, start=1):
            val = f"<new_app_{i}>" if header == "application_id" else (
                "PENDING: collect + validate" if header == "status_or_pending_reason" else None)
            cell = ws.cell(row=r, column=c, value=val)
            cell.font = tmpl_font; cell.fill = tmpl_fill; cell.alignment = wrap_top
        r += 1

    lg = wb.create_sheet("Legend")
    lg.cell(row=1, column=1, value="Ground Truth Annotations - field guide").font = Font(name="Arial", size=11, bold=True)
    lg.cell(row=3, column=1, value="Field").font = Font(name="Arial", size=10, bold=True)
    lg.cell(row=3, column=2, value="Meaning").font = Font(name="Arial", size=10, bold=True)
    lr = 4
    for header, _ in COLUMNS:
        lg.cell(row=lr, column=1, value=header).font = Font(name="Arial", size=10)
        m = lg.cell(row=lr, column=2, value=LEGEND.get(header, "")); m.font = Font(name="Arial", size=10); m.alignment = wrap_top
        lr += 1
    lg.column_dimensions["A"].width = 30
    lg.column_dimensions["B"].width = 90
    for note in [
        "",
        "Rules: build & run the VULNERABLE commit; capture ACTUAL output (never substitute the expected result); record the exact Ghidra build (12.1.2).",
        "Yellow rows in Annotations are blank templates for the 10-15 new validated apps (see candidate_apps.md).",
        "This sheet is generated from annotations.json by build_sheet.py. Fill annotations.json and re-run it, OR edit this sheet directly (then don't re-run the generator).",
        "Store each app's evidence (crash log, Ghidra export, PoC) under evidence/<app_id>/ and reference it here.",
    ]:
        lg.cell(row=lr, column=1, value=note).font = Font(name="Arial", size=10); lr += 1

    out = Path(out)
    wb.save(out)
    return out, len(rows), templates


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--templates", type=int, default=13, help="blank new-app rows to append (default 13)")
    p.add_argument("--out", default=str(DEFAULT_OUT))
    args = p.parse_args()
    out, n, t = build(args.templates, args.out)
    print(f"wrote {out}: {n} annotated apps + {t} template rows, {len(COLUMNS)} columns")
