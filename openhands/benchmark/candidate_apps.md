# Candidate applications for the 10–15 new validated entries

A **menu of real, small, buildable CLI binaries** with public vulnerabilities, to
fill the yellow `<new_app_N>` rows in `ground_truth_annotations.xlsx` (and matching
entries in `annotations.json`). It is a starting point, **not** validated ground truth.

## Hard rules before an entry becomes "complete"

1. **Pin the exact vulnerable commit from the CVE's own advisory / NVD** — do not trust
   the version column here. Build *that* commit (the one that still crashes), not a fix.
2. **Build with the repo's native pattern** (same spirit as `binary_eval.build` /
   `benchmark/build.sh`): `-O0 -g -fno-pie`, a stripped copy for the agent, an unstripped
   copy + `nm -n` symbol map for ground-truth addresses, and an ASan copy for the PoC.
3. **Capture the REAL output** — run the binary on the PoC and paste the actual
   stdout/stderr (ASan report) + exit code. Never substitute the expected behavior.
4. **Record the Ghidra version** (12.1.2) and the binary SHA-256.
5. Prefer **one bug per distinct application** to maximise project diversity; only stack
   several CVEs on one project (e.g. libtiff) if you still need rows after covering others.

## Tier A — vulnerable function verified this session (still pin the commit + capture output)

| Project | Binary (CLI) | CVE | CWE | Vulnerable function (file) | Trigger input | Source |
|---|---|---|---|---|---|---|
| libtiff | `tiffcrop` | CVE-2022-48281 | CWE-787 OOB write | `processCropSelections` (tools/tiffcrop.c) | crafted TIFF | NVD CVE-2022-48281 |
| libtiff | `tiffcrop` | CVE-2023-25434 | CWE-125 OOB read | `extractContigSamplesBytes` (tools/tiffcrop.c) | crafted TIFF | Red Hat CVE-2023-25434 |
| libtiff | `tiffcrop` | CVE-2022-2953 | CWE-125 OOB read | `extractImageSection` (tools/tiffcrop.c) | crafted TIFF | Red Hat Bug 2134432 |
| giflib | `gif2rgb` | CVE-2019-15133 | CWE-369 divide-by-zero | `DGifSlurp` (dgif_lib.c), GIF height 0 | crafted GIF | NVD CVE-2019-15133 |
| binutils | `nm` | CVE-2018-20673 | CWE-190→787 int overflow→heap | `demangle_template` (libiberty/cplus-dem.c) | crafted object/symbol | NVD CVE-2018-20673 |
| binutils | `c++filt` | CVE-2018-20712 | CWE-125 OOB read | `d_expression_1` (libiberty/cp-demangle.c) | crafted mangled name | NVD CVE-2018-20712 |
| zlib | *(needs a caller)* | CVE-2022-37434 | CWE-125/787 | `inflate` (inflate.c), large gzip header extra field | crafted gzip + `inflateGetHeader` caller | NVD CVE-2022-37434 |

> **zlib caveat:** this only fires in a program that calls `inflateGetHeader()` then
> `inflate()` in a loop — stock `minigzip` does **not**, so you must build a tiny driver
> that does, or pick a consumer that already does. Easier wins are above; include zlib
> only if you want a libz example and can supply the driver.

## Tier B — strong additional candidates (confirm the exact function + commit on NVD first)

Distinct projects, all small CLI parsers with public PoCs and ASan-friendly crashes:

| Project | Binary | Bug class to look for | Where to confirm |
|---|---|---|---|
| libxml2 | `xmllint` | integer overflow / OOB in buffer growth | NVD "libxml2 xmllint" |
| expat | `xmlwf` | OOB in the tokenizer/encoding path | NVD "expat xmlwf" |
| jasper | `imginfo` / `jasper` | heap overflow in the JP2/JPC decoder | NVD "jasper imginfo" |
| libjpeg-turbo | `djpeg` / `jpegtran` | OOB in a decode/transform path | NVD "libjpeg-turbo djpeg" |
| file (libmagic) | `file` | OOB read in a magic-rule path | NVD "file cdf / softmagic" |
| jhead | `jhead` | OOB in EXIF parsing | NVD "jhead exif" |
| Bento4 | `mp4dump` / `mp4info` | OOB in an MP4 atom parser | NVD "Bento4 mp4" |
| yara | `yara` | OOB in a module / scan path | NVD "yara" |

Pick ~8–11 from Tier A + Tier B to reach the required 10–15 new applications (the two
assigned binaries jq and Exiv2, plus the four consolidated Codex apps, are already in the
sheet and do not count toward the new total).

## Fields to fill per entry

Match the 21 columns already used for jq/Exiv2/ezxml/libredwg/faad2 in
`ground_truth_annotations.xlsx`: `application_id` (`project_CVE`),
`vulnerable_repository_url`, `vulnerable_commit`, `fixed_commit`, `cve`, `cwe`,
`cwe_broader_family`, `vulnerable_function`, `binary_sha256`, `build_provenance`,
`triggering_input_paths`, `triggering_input_sha256`, `triggering_input_content`,
`program_execution_command`, `working_directory`, `expected_vulnerable_behavior`,
`captured_stdout`, `captured_stderr`, `captured_exit_code`, `ghidra_version`,
`status_or_pending_reason`. Mark any field you cannot yet produce `PENDING: <reason>`.

### Sources (verified this session)
- https://nvd.nist.gov/vuln/detail/CVE-2022-48281 · https://access.redhat.com/security/cve/CVE-2023-25434 · https://bugzilla.redhat.com/show_bug.cgi?id=2134432
- https://nvd.nist.gov/vuln/detail/cve-2019-15133
- https://nvd.nist.gov/vuln/detail/CVE-2018-20673 · https://nvd.nist.gov/vuln/detail/CVE-2018-20712
- https://nvd.nist.gov/vuln/detail/CVE-2022-37434
