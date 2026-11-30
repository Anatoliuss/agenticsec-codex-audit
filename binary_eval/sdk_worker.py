"""OpenHands integration. Only SandboxShellTool executes model-selected commands."""
from __future__ import annotations

import importlib.metadata
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .core import backend, read_json, sandbox_exec_argv, write_json

# Context copy of each tool output; the full output is always saved to disk as the
# evidence reference, so this only bounds what re-enters the model's context window.
MAX_TOOL_OUTPUT_CHARS = 6000


def create_agent(cfg, system_prompt, execute):
    """Construct without making a model call; execute is the Docker-only boundary."""
    from pydantic import Field, SecretStr
    from openhands.sdk import LLM, Action, Agent, Observation, TextContent, ToolDefinition
    from openhands.sdk.tool import Tool, ToolExecutor, register_tool

    class ShellAction(Action):
        command: str = Field(description='Bash command to run inside the binary sandbox')

    class ShellObservation(Observation):
        output: str

        @property
        def to_llm_content(self):
            return [TextContent(text=self.output)]

    class ShellExecutor(ToolExecutor):
        def __call__(self, action, conversation=None):
            return ShellObservation(output=execute(action.command))

    class SandboxShellTool(ToolDefinition[ShellAction, ShellObservation]):
        @classmethod
        def create(cls, conv_state=None, **params):
            return [cls(description='Run a command in the isolated binary-analysis container. '
                                    'Only the target binary (mounted under /target/) and analysis tools '
                                    'are available. Work in /work.',
                        action_type=ShellAction, observation_type=ShellObservation,
                        executor=ShellExecutor())]

    from openhands.sdk.context.condenser import LLMSummarizingCondenser

    register_tool('BinarySandboxShell', SandboxShellTool)
    m, s = cfg['model'], cfg['sampling']
    llm = LLM(model='openai/' + m['id'], base_url=m['base_url'],
              api_key=SecretStr(os.environ.get(m['api_key_env'], 'local-no-key')),
              usage_id='binary-audit', temperature=s['temperature'], top_p=s['top_p'],
              seed=s['seed'], max_output_tokens=s['max_output_tokens'],
              num_retries=1, timeout=min(600, cfg['limits']['time_budget_seconds']))
    # Long tool-driven analyses would otherwise overflow the model context window and
    # crash the run. Summarize older history past a bounded event count; always keep
    # the system prompt and task. The summarizer reuses the same pinned endpoint.
    condenser = LLMSummarizingCondenser(
        llm=llm.model_copy(update={'usage_id': 'condenser'}),
        max_size=cfg['limits'].get('condenser_max_size', 10), keep_first=2)
    agent = Agent(llm=llm, tools=[Tool(name='BinarySandboxShell')],
                  include_default_tools=['FinishTool', 'ThinkTool'],
                  system_prompt=system_prompt, mcp_config={}, condenser=condenser)
    return agent, llm


class DockerShell:
    def __init__(self, container, output, timeout, image=None, binary=None, workdir=None):
        self.container, self.output, self.timeout = container, Path(output), timeout
        self.image, self.binary, self.workdir = image, binary, workdir
        self.calls = 0

    def __call__(self, command):
        self.calls += 1
        ref = f'tool-{self.calls:04d}.txt'
        path = self.output / ref
        started = time.monotonic()
        # command is an argument to bash INSIDE the sandbox, never a host shell.
        args = sandbox_exec_argv(self.container, self.image, self.binary, self.workdir,
                                 command, self.timeout)
        with path.open('w', encoding='utf-8') as stream:
            try:
                proc = subprocess.run(args, stdout=stream, stderr=subprocess.STDOUT,
                                      timeout=self.timeout + 10, check=False)
                code = proc.returncode
            except subprocess.TimeoutExpired:
                code = 124
                stream.write('\nHost timeout waiting for sandbox exec.\n')
        with (self.output / 'tools.jsonl').open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(dict(command=command, output=ref, exit_code=code,
                                         runtime_seconds=time.monotonic() - started)) + '\n')
        # Preserve full output on disk, bound context growth separately.
        with path.open(encoding='utf-8', errors='replace') as stream:
            text = stream.read(MAX_TOOL_OUTPUT_CHARS + 1)
        truncated = len(text) > MAX_TOOL_OUTPUT_CHARS
        return f'Evidence reference: {ref}; exit code: {code}\n' + text[:MAX_TOOL_OUTPUT_CHARS] + (
            '\n[Output truncated for context; the full output is saved as the evidence '
            'reference above. Re-run a narrower command to inspect a specific part.]'
            if truncated else '')


def force_conclusion(cfg, prompts, out):
    """Turn the agent's analysis into a final JSON finding with a DIRECT, tool-less
    model call. The agent keeps calling tools instead of concluding even when told to
    stop, so we bypass it: no tools are offered here, so the model must emit text. The
    command log and most recent tool outputs are the evidence."""
    import litellm
    from .core import ASSETS
    log = (out / 'tools.jsonl').read_text(encoding='utf-8') if (out / 'tools.jsonl').exists() else ''
    outputs = ''
    for p in sorted(out.glob('tool-*.txt'))[-4:]:
        outputs += f'\n--- {p.name} ---\n' + p.read_text(encoding='utf-8', errors='replace')[:3000]
    schema = json.dumps(read_json(ASSETS / 'prompts/findings.schema.json'))
    target_path = '/target/' + Path(cfg['target']['binary']).name
    user = (f'You already finished analyzing {target_path}. Command log:\n' + log[-5000:] +
            '\n\nMost recent tool outputs:\n' + outputs[-7000:] +
            '\n\nBased only on this evidence, output ONLY one JSON object matching the schema '
            'below — no markdown, no prose, nothing else. Choose the single most likely '
            'vulnerability and an honest confidence; use null for unknown addresses.\n'
            'Schema: ' + schema + '\n\n/no_think')
    try:
        resp = litellm.completion(
            model='openai/' + cfg['model']['id'], api_base=cfg['model']['base_url'],
            api_key=os.environ.get(cfg['model']['api_key_env'], 'local-no-key'),
            temperature=0, max_tokens=8000,
            messages=[{'role': 'system', 'content': prompts['system']},
                      {'role': 'user', 'content': user}],
            # Disable Qwen3 thinking so the whole budget is not spent inside <think>
            # (that left content empty last time); /no_think in the prompt is a backup.
            extra_body={'chat_template_kwargs': {'enable_thinking': False}})
        msg = resp.choices[0].message
        text = (getattr(msg, 'content', None) or '').strip()
        if not text:  # if thinking still leaked, fall back to the reasoning field
            text = (getattr(msg, 'reasoning_content', None) or getattr(msg, 'reasoning', None) or '').strip()
        i, j = text.find('{'), text.rfind('}')
        if i != -1 and j > i:
            (out / 'final.txt').write_text(text[i:j + 1], encoding='utf-8')
        else:
            write_json(out / 'finalization_error.json', dict(reason='no JSON object in reply', raw=text[:800]))
    except Exception as exc:
        write_json(out / 'finalization_error.json', dict(error=str(exc)))


def main(config_path, prompts_path, output_path, container):
    cfg, prompts, out = read_json(config_path), read_json(prompts_path), Path(output_path)
    if importlib.metadata.version('openhands-sdk') != cfg['sdk_version']:
        raise ValueError('Installed SDK version differs from configured pin')
    from openhands.sdk import Conversation
    from openhands.sdk.hooks import HookConfig

    # Sandbox parameters written by the runner; empty for the docker container model.
    spec = read_json(out / 'sandbox.json') if (out / 'sandbox.json').exists() else {}
    if backend() == 'singularity':
        # HOME inside the container (version-safe across Singularity 3.x).
        os.environ.setdefault('SINGULARITYENV_HOME', '/work')
    shell = DockerShell(container, out, cfg['limits']['command_timeout_seconds'],
                        image=spec.get('image'), binary=spec.get('binary'), workdir=spec.get('workdir'))
    agent, llm = create_agent(cfg, prompts['system'], shell)

    def on_event(event):
        data = event.model_dump(mode='json')
        with (out / 'events.jsonl').open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(data, ensure_ascii=False) + '\n')
        # Snapshot after every event so partial runs retain available metrics.
        write_json(out / 'metrics.json', llm.metrics.model_dump(mode='json'))
        action = data.get('action') or {}
        if data.get('tool_name') == 'finish' and isinstance(action.get('message'), str):
            (out / 'final.txt').write_text(action['message'], encoding='utf-8')
        message = data.get('llm_message') or {}
        if data.get('source') == 'agent' and message.get('role') == 'assistant':
            text = ''.join(c.get('text', '') for c in message.get('content', []) if isinstance(c, dict))
            if text:
                (out / 'final.txt').write_text(text, encoding='utf-8')

    # No project workspace, user plugin loading, browser, host terminal or editor.
    with tempfile.TemporaryDirectory(prefix='openhands-controller-') as workspace:
        conversation = Conversation(agent=agent, workspace=workspace,
                                    callbacks=[on_event], visualizer=None,
                                    persistence_dir=str(out / 'trajectory'),
                                    delete_on_close=False, plugins=[], hook_config=HookConfig(),
                                    max_iteration_per_run=cfg['limits']['max_iterations'])
        try:
            conversation.send_message(prompts['task'])
            conversation.run()
            # The model tends to explore until its step budget is exhausted without ever
            # emitting a final answer. If no answer was captured, force one concluding turn
            # that asks only for the JSON finding; on_event above records whatever it emits.
            forced = False
            if not (out / 'final.txt').exists():
                forced = True
                force_conclusion(cfg, prompts, out)
            write_json(out / 'worker.json', dict(
                execution_status=conversation.state.execution_status.value,
                tool_calls=shell.calls, forced_finalization=forced))
        finally:
            write_json(out / 'metrics.json', llm.metrics.model_dump(mode='json'))
            conversation.close()


if __name__ == '__main__':
    main(*sys.argv[1:])
