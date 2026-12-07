# Vulnerability benchmark annotations

Validated, reproducible vulnerability records for the OpenHands + Ghidra binary
evaluation, in the full **binary-mapping schema**: each entry ties the source-level CVE
function to the exact function/address in the analysed binary, with Ghidra evidence, a
source/sink/propagation dataflow, and reproduction.

- **`annotations.json`** — the structured source of truth (`schema_version: 2`).
- **`ground_truth_annotations.xlsx`** — a derived view, generated from it.
- **`build_sheet.py`** — regenerates the `.xlsx` from `annotations.json`.
- **`candidate_apps.md`** — shortlist to validate for the 10–15 new apps.

```bash
pip install openpyxl                         # once, if needed
python openhands/benchmark/build_sheet.py    # annotations.json -> .xlsx (6 apps + 13 blank rows)
```

> Fill `annotations.json` and re-run the generator, **or** edit the `.xlsx` directly (then
> do **not** re-run the generator, or it overwrites your manual edits).

## Fields

| Group | Fields |
|---|---|
| Identity | `application_id`, `repository_name`, `vulnerable_repository_url`, `cve`, `vulnerable_commit` (build THIS), `fixed_commit`, `cwe` as `CWE-id (name)`, `cwe_broader_family`, `vulnerable_source_function` |
| **Binary mapping (Ghidra)** | `binary_analyzed`, `binary_function_name` (stripped → `sub_<addr>`), `binary_function_address`, `rva`, `evidence_supporting_mapping`, `re_tool_used`, `json_regenerated_using_docker` |
| Dataflow | `source_sink_propagation` |
| Trigger & run | `triggering_input_paths` / `_sha256` / `_content`, `program_execution_command`, `working_directory` |
| Result | `expected_vulnerable_behavior`, `captured_stdout`, `captured_stderr`, `captured_exit_code`, `reproduced` |
| Provenance | `ghidra_version` (12.1.2), `binary_sha256`, `build_provenance`, `status_or_pending_reason` |

**Rules:** build and run the **vulnerable** commit; capture the **actual** output
(never substitute the expected result); record the exact Ghidra build (12.1.2). Store each
app's evidence (crash log, Ghidra export, PoC) under `evidence/<application_id>/` and
reference it from the row. Mark any field you cannot yet produce `PENDING: <reason>`.

## Status

All six recorded apps are rows in the sheet with identity, source function, dataflow and
expected behavior filled; the **binary mapping** (function/address/RVA + Ghidra evidence),
the **build hash**, and the **captured output** are `PENDING` until each binary is built and
analysed in Ghidra 12.1.2 and the PoC is run.

- `jq` (CVE-2026-44777, CWE-674) — inputs + source/sink complete; **rebuild at the
  vulnerable `9d223f15…`** (the earlier binary was the fixed `f58787c`, which does not
  crash) and capture the real SIGSEGV output.
- `Exiv2` (CVE-2021-29464, CWE-122) — source/sink + fix complete; obtain the GHSA
  JP2 PoC, build at v0.27.3, capture the real heap-overflow report.
- `ezxml`, `libredwg` (dwg2SVG + dwg2dxf), `faad2` — consolidated from the Codex VERITAS
  benchmark (`../../benchmark/samples.json`); build via `benchmark/build.sh`, run the public
  PoCs, capture output.
- **10–15 new applications** — collect from `candidate_apps.md` and validate the same way.
