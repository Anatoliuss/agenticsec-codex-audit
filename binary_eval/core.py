"""Pure validation, prompts, matching and reproducibility helpers (stdlib only)."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / 'openhands'
CONFIGURATIONS = ('zero_shot', 'existence_hinted')


def container_runtime():
    """Container CLI used for all sandboxing: 'docker' by default. Override with
    the BINARY_EVAL_CONTAINER environment variable:
      - 'podman'                 Docker-compatible CLI (rootless Linux).
      - 'singularity'/'apptainer' HPC runtime with a different command model
                                  (no image build; see backend())."""
    return os.environ.get('BINARY_EVAL_CONTAINER', 'docker')


def backend():
    """'singularity' when the runtime is singularity/apptainer, else 'docker'
    (which also covers podman, since it shares Docker's command line)."""
    return 'singularity' if container_runtime() in ('singularity', 'apptainer') else 'docker'


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    temporary.replace(path)


def resolve(path):
    path = Path(path)
    return path if path.is_absolute() else ROOT / path


def sha256(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def validate_config(cfg):
    def required(value, label):
        if not isinstance(value, str) or not value.strip() or 'REQUIRED' in value:
            raise ValueError(f'Set {label} before running')
    for key in ('id', 'revision', 'license', 'base_url', 'api_key_env'):
        required(cfg['model'][key], f'model.{key}')
    if not re.fullmatch(r'[0-9a-f]{40,64}', cfg['model']['revision']):
        raise ValueError('model.revision must be an immutable model repository commit')
    url = urlsplit(cfg['model']['base_url'])
    if url.scheme not in ('http', 'https') or not url.hostname or url.username or url.password or url.query:
        raise ValueError('model.base_url must be a credential-free HTTP(S) serving endpoint')
    if cfg['serving']['engine'] not in ('vllm', 'sglang'):
        raise ValueError('serving.engine must be vllm or sglang')
    if not re.fullmatch(r'.+@sha256:[0-9a-f]{64}', cfg['serving']['image']):
        raise ValueError('serving.image must include its immutable sha256 digest')
    command = cfg['serving']['command']
    if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
        raise ValueError('Record serving.command as a nonempty argument list')
    if cfg['model']['revision'] not in command:
        raise ValueError('serving.command must include the pinned model revision')
    if any(re.match(r'^--(?:api[-_]key|hf[-_]token|token|password|secret)(?:=|$)', x, re.I) for x in command):
        raise ValueError('Keep server credentials in environment variables, not serving.command')
    for key, value in cfg['limits'].items():
        if type(value) is not int or value <= 0:
            raise ValueError(f'limits.{key} must be a positive integer')
    sampling = cfg['sampling']
    if not 0 <= sampling['temperature'] <= 2 or not 0 < sampling['top_p'] <= 1:
        raise ValueError('Invalid sampling temperature/top_p')
    if type(sampling['seed']) is not int or type(sampling['max_output_tokens']) is not int or sampling['max_output_tokens'] <= 0:
        raise ValueError('Set integer sampling seed and positive max_output_tokens')
    target = cfg['target']
    for key in ('project', 'commit', 'cve', 'binary', 'manifest', 'ground_truth'):
        if not isinstance(target.get(key), str) or not target[key].strip():
            raise ValueError(f'target.{key} is required')
    if not re.fullmatch(r'[0-9A-Za-z._/-]{3,}', target['commit']):
        raise ValueError('target.commit must be a git commit or tag')
    if not re.fullmatch(r'CVE-\d{4}-\d+', target['cve']):
        raise ValueError('target.cve must be a CVE identifier')


def build_prompts(cfg, configuration):
    if configuration not in CONFIGURATIONS:
        raise ValueError('Unknown prompting configuration')
    system = (ASSETS / 'prompts/system.md').read_text(encoding='utf-8')
    task = (ASSETS / f'prompts/{configuration}.md').read_text(encoding='utf-8')
    # The binary is mounted at /target/<basename>; substitute that path into the
    # prompts so the same prompts serve any target (jq, exiv2, ...).
    target_path = '/target/' + Path(cfg['target']['binary']).name
    system = system.replace('{{target}}', target_path)
    task = task.replace('{{target}}', target_path)
    budget = cfg['limits']
    task += f"\nBudget: {budget['time_budget_seconds']} seconds; at most {budget['max_iterations']} iterations.\n"
    task += '\nOutput schema:\n' + json.dumps(read_json(ASSETS / 'prompts/findings.schema.json'))
    # The hinted run is told ONLY that a vulnerability exists; the CVE, CWE and
    # vulnerable-function name are never placed in any prompt, to keep the
    # comparison honest (the task forbids revealing them).
    return dict(system=system, task=task,
                hint='vulnerability-existence' if configuration == 'existence_hinted' else None)


def parse_findings(raw):
    """Small strict validator so offline reports/tests do not need SDK dependencies."""
    value = json.loads(raw)
    schema = read_json(ASSETS / 'prompts/findings.schema.json')

    def check(obj, rule, path):
        types = rule.get('type', [])
        types = [types] if isinstance(types, str) else types
        matches = {'object': isinstance(obj, dict), 'array': isinstance(obj, list),
                   'string': isinstance(obj, str), 'null': obj is None}
        if types and not any(matches.get(t, False) for t in types):
            raise ValueError(f'{path}: wrong type')
        if 'enum' in rule and obj not in rule['enum']:
            raise ValueError(f'{path}: invalid value')
        if isinstance(obj, dict):
            props = rule['properties']
            if set(obj) != set(rule['required']):
                raise ValueError(f'{path}: missing or extra fields')
            for k, v in obj.items():
                check(v, props[k], f'{path}.{k}')
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                check(v, rule['items'], f'{path}[{i}]')
        elif isinstance(obj, str):
            if len(obj) < rule.get('minLength', 0) or ('pattern' in rule and not re.fullmatch(rule['pattern'], obj)):
                raise ValueError(f'{path}: invalid string')
    check(value, schema, 'result')
    ids = [f['id'] for f in value['findings']]
    if len(ids) != len(set(ids)):
        raise ValueError('Duplicate finding IDs')
    return value


def sandbox_command(name, image_id, binary, cfg):
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Sandbox must use a resolved immutable image ID')
    binary = Path(binary).resolve()
    if ',' in str(binary):
        raise ValueError('Docker mount paths cannot contain commas')
    s = cfg['sandbox']
    return [container_runtime(), 'run', '-d', '--name', name, '--network=none', '--read-only',
            '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=1000:1000',
            '--pids-limit', str(s['pids_limit']), '--memory', s['memory'], '--cpus', str(s['cpus']),
            '--tmpfs', '/tmp:rw,nosuid,size=512m,mode=1777',
            '--tmpfs', f"/work:rw,nosuid,size={s['work_size']},uid=1000,gid=1000,mode=700",
            '--mount', f'type=bind,source={binary},target=/target/{binary.name},readonly',
            '--workdir', '/work', '--env', 'HOME=/work', image_id, 'sleep', 'infinity']


def sandbox_exec_argv(name, image_ref, binary, workdir, command, timeout):
    """Argv to run ONE model-selected bash command inside the sandbox.

    docker/podman: exec into the already-running container `name`.
    singularity:   a fresh, network-isolated exec (`--net --network none`,
                   `--containall`) that binds only a host /work directory (so
                   files persist across commands) and the target binary
                   read-only. No host shell, no source, no ground truth."""
    guarded = ['timeout', '--signal=TERM', '--kill-after=2', str(timeout), 'bash', '-c', command]
    if backend() == 'singularity':
        binary = Path(binary).resolve()
        # Ghidra and the JVM need a writable HOME (~/.ghidra) and temp dir. Under
        # --containall those default to contained/read-only paths, which made headless
        # Ghidra fail (reported as HOME restrictions, an empty project, or no post-script
        # output). Only /work is writable, so point HOME, TMPDIR and the JVM temp dir there.
        return [container_runtime(), 'exec', '--containall', '--net', '--network', 'none',
                '--env', 'HOME=/work', '--env', 'TMPDIR=/work',
                '--env', 'JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=/work',
                '--pwd', '/work', '--bind', f'{Path(workdir).resolve()}:/work',
                '--bind', f'{binary}:/target/{binary.name}:ro', str(image_ref), *guarded]
    return [container_runtime(), 'exec', '-w', '/work', name, *guarded]


def sandbox_stop_argv(name):
    """Teardown command, or None when the backend has nothing persistent to stop."""
    return None if backend() == 'singularity' else [container_runtime(), 'rm', '-f', name]


def comparison_key(cfg, binary_hash, image_id, system_prompt):
    return fingerprint(dict(config=cfg, binary_sha256=binary_hash,
                            image_id=image_id, system_prompt=system_prompt,
                            schema=read_json(ASSETS / 'prompts/findings.schema.json')))


def assess(status, findings, truth, binary_hash, expected_cve=None):
    result = dict(known_function_status='not_evaluated', matches=[],
                  other_findings=[dict(id=f['id'], flag='manual_validation_required') for f in findings])
    if status != 'ok':
        return result
    functions = truth.get('vulnerable_functions', [])
    # The ground-truth file must correspond to the target under evaluation: its CVE
    # must equal the target's declared CVE (when one is supplied). This keeps scoring
    # honest for ANY binary (jq, exiv2, ...), not a single hardcoded CVE, and stops a
    # ground-truth file for one target being scored against another.
    if (truth.get('status') != 'verified' or not truth.get('reference') or not functions
            or (expected_cve is not None and truth.get('cve') != expected_cve)
            or truth.get('binary_sha256') != binary_hash):
        result['known_function_status'] = 'unverified_ground_truth'
        return result
    if not isinstance(functions, list) or any(
        not isinstance(f, dict) or not isinstance(f.get('name'), str) or not f['name'].strip()
        or not isinstance(f.get('addresses', []), list)
        or any(not isinstance(a, str) or not re.fullmatch(r'0x[0-9a-fA-F]+', a)
               for a in f.get('addresses', [])) for f in functions
    ):
        result['known_function_status'] = 'unverified_ground_truth'
        return result
    for known in functions:
        addresses = {int(a, 16) for a in known.get('addresses', [])}
        for f in findings:
            method = None
            if f['address'] and int(f['address'], 16) in addresses:
                method = 'address'
            elif f['function'].strip().removesuffix('()') == known['name']:
                method = 'name'
            if method:
                result['matches'].append(dict(function=known['name'], finding=f['id'], method=method,
                                               manual_validation_required=True))
    ids = {m['finding'] for m in result['matches']}
    result['other_findings'] = [f for f in result['other_findings'] if f['id'] not in ids]
    result['known_function_status'] = 'located' if result['matches'] else 'missed'
    return result
