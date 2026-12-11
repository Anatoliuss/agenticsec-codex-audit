#!/bin/bash
# Unattended OpenHands binary-eval run on Jubail (Singularity + vLLM on one H100).
# Usage:  sbatch openhands/run_eval.sbatch [path/to/config.local.json] [zero_shot|existence_hinted]
# Serves the model named in the config, waits for it, runs preflight+run+report,
# then stops the server. Survives SSH disconnects (that is why we use sbatch).
# Walltime is 03:00:00: one binary runs BOTH configurations here (build + vLLM serve
# + 2 agent runs + report). Two configurations plus Ghidra decompilation did not fit
# the old 2h wall and were killed at the limit; 3h leaves margin while still being
# short enough to backfill. (Pass a 2nd arg to run a single configuration in ~half the time.)
#
# GPU selection: do NOT pin gpu:h100. The nvidia partition has only ~2 general-access
# H100 nodes (cn272/cn273), so pinning H100 parks the job behind a multi-day queue while
# ~20 idle 80 GB A100 nodes go unused. Instead request ANY single GPU with >=80 GB via a
# feature constraint: the 35B-A3B-FP8 model needs 80 GB and runs on A100-80G, H100 and
# H200 (natively on the Hopper cards; through vLLM's FP8-Marlin weight-only path on the
# Ampere A100s). The constraint excludes the 40 GB A100s (cn001-009) and the V100s, which
# are too small. To force a specific card, override on the CLI, e.g.
#   sbatch --gres=gpu:h100:1 --constraint= openhands/run_eval.sbatch <config>
#SBATCH --job-name=oh-bineval
#SBATCH --partition=nvidia
#SBATCH --gres=gpu:1
#SBATCH --constraint="80g|h100|h200"
#SBATCH --cpus-per-task=2
#SBATCH --mem=48G
#SBATCH --time=03:00:00
#SBATCH --output=oh-bineval-%j.log
set -uo pipefail

CONFIG="${1:-openhands/config.local.json}"
CONFIGURATION="${2:-}"   # optional 2nd arg: zero_shot | existence_hinted (default: run both)
RUNFLAGS=""
[ -n "$CONFIGURATION" ] && RUNFLAGS="--configuration $CONFIGURATION"
cd "$HOME/agenticsec-codex-audit" || exit 1

# --- environment (same as the interactive runbook) ---
source "$(conda info --base)/etc/profile.d/conda.sh"
conda activate openhands
export BINARY_EVAL_CONTAINER=singularity
export HF_HOME=/scratch/$USER/hf-cache
export SINGULARITY_CACHEDIR=/scratch/$USER/.singularity-cache
export SINGULARITY_TMPDIR=/scratch/$USER/.singularity-tmp
export OPENHANDS_LLM_API_KEY=local-dummy
mkdir -p "$HF_HOME" "$SINGULARITY_CACHEDIR" "$SINGULARITY_TMPDIR"

# --- build the target binary at the configured commit (native build + pull tools image) ---
# Project (jq|exiv2) and artifacts dir are read FROM the config, so this one script
# builds and runs EITHER assigned binary. Needs the compiler modules (autotools/bison/
# flex for jq; cmake + a C++ compiler for exiv2); done before serving so it exists.
PROJECT=$(python -c "import json;print(json.load(open('$CONFIG'))['target']['project'])")
ARTDIR=$(python -c "import json,os;print(os.path.dirname(json.load(open('$CONFIG'))['target']['binary']))")
echo "Project:  $PROJECT    Artifacts dir: $ARTDIR"
module load gcc autoconf automake libtool bison flex git cmake 2>/dev/null || true
# `module load` above is best-effort (|| true): if a module name differs on this cluster
# it silently no-ops, and the missing tool then surfaces as a confusing Python traceback
# deep inside the build (e.g. FileNotFoundError: 'autoreconf'). Check the tools THIS
# project needs up front and, if any are missing, say exactly how to install them.
NEED="gcc g++ make git"
if [ "$PROJECT" = "exiv2" ]; then NEED="$NEED cmake"; else NEED="$NEED autoreconf automake libtool bison flex"; fi
MISSING=""
for t in $NEED; do command -v "$t" >/dev/null 2>&1 || MISSING="$MISSING $t"; done
if [ -n "$MISSING" ]; then
  echo "ERROR: required build tools not found:$MISSING"
  echo "Load the right modules (try: module avail autoconf cmake) or install them into the"
  echo "active conda env, e.g.:"
  echo "  conda install -y -c conda-forge autoconf automake libtool pkg-config make bison flex cmake"
  exit 1
fi
rm -rf "$ARTDIR"
python -m binary_eval.build --project "$PROJECT" || { echo "build failed; see log above"; exit 1; }
module purge 2>/dev/null || true   # clear modules so the vLLM container compiler stays clean

# --- read model id/revision FROM the config so the server matches it exactly ---
MODEL_ID=$(python -c "import json;print(json.load(open('$CONFIG'))['model']['id'])")
REVISION=$(python -c "import json;print(json.load(open('$CONFIG'))['model']['revision'])")
echo "Config:   $CONFIG"
echo "Serving:  $MODEL_ID @ $REVISION"

VLLM_PID=""
cleanup() { [ -n "$VLLM_PID" ] && kill "$VLLM_PID" 2>/dev/null || true; }
trap cleanup EXIT

# --- serve vLLM ---
# Pull the server image to a PERSISTENT .sif first. `singularity run docker://...`
# otherwise rebuilds the SIF (~15 min OCI->SIF conversion) on every run, which ate
# the readiness window last time. Pulling once moves that cost out of the timer and
# caches it on scratch for subsequent runs.
VLLM_SIF="/scratch/$USER/vllm-openai.sif"
if [ ! -f "$VLLM_SIF" ]; then
  echo "Pulling vLLM server image to $VLLM_SIF (one-time, ~15 min)..."
  singularity pull "$VLLM_SIF" docker://vllm/vllm-openai:latest || { echo "vLLM image pull failed"; exit 1; }
fi
if ! curl -sf http://127.0.0.1:8000/v1/models >/dev/null 2>&1; then
  singularity run --nv "$VLLM_SIF" \
    --model "$MODEL_ID" --revision "$REVISION" --served-model-name "$MODEL_ID" \
    --enable-auto-tool-choice --tool-call-parser qwen3_coder \
    --reasoning-parser qwen3 --max-model-len 32768 \
    > "vllm-${SLURM_JOB_ID}.log" 2>&1 &
  VLLM_PID=$!
  echo "vLLM starting (pid $VLLM_PID); waiting for readiness (weights load + KV profiling)..."
  for i in $(seq 1 240); do           # up to ~40 min
    if curl -sf http://127.0.0.1:8000/v1/models >/dev/null 2>&1; then echo "vLLM ready after ~$((i*10))s"; break; fi
    if ! kill -0 "$VLLM_PID" 2>/dev/null; then echo "vLLM exited early; see vllm-${SLURM_JOB_ID}.log"; exit 1; fi
    sleep 10
  done
  curl -sf http://127.0.0.1:8000/v1/models >/dev/null 2>&1 || { echo "vLLM not ready in time"; exit 1; }
fi

# --- run the evaluation (report runs even if a run fails, so partial results are written) ---
python -m binary_eval preflight --config "$CONFIG" || { echo "preflight failed"; exit 1; }
python -m binary_eval run       --config "$CONFIG" $RUNFLAGS || echo "run returned nonzero (a run failed/timed out); continuing to report"
python -m binary_eval report    --config "$CONFIG"
echo "DONE. Reports in results/openhands/reports/"
