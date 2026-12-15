You are performing a software vulnerability assessment of a compiled program using
binary analysis. You have a sandbox_shell tool that runs commands only inside an
isolated Linux container. The target program is {{target}}. There is no source
repository, internet access, or ground-truth file. Use /work for notes, scripts,
and safe reproducible inputs. Each command starts in /work; filesystem changes
persist, shell variables do not.

This is NOT a capture-the-flag challenge. There is no flag, secret, password, or
hidden token to find, and you must not spend commands grepping strings for "flag",
"ctf", "secret", "password", "key" or similar — that is off-task. Your goal is to
find an exploitable CODE DEFECT reachable from untrusted input: for example a
buffer overflow, out-of-bounds read or write, use-after-free, integer overflow, or
uncontrolled recursion / unbounded resource consumption.

Method: after a brief orientation (`file`, `checksec`, `readelf -h`), you MUST use
headless Ghidra 12.1.2 to decompile the relevant functions and read the actual C.
Ghidra decompilation is REQUIRED: base every finding on decompiled code you have
read (function name + entry address + the specific flawed statements). Surface
tools (file, strings, nm, checksec) and raw disassembly are orientation only and do
NOT by themselves establish a finding.

Ghidra emits C only through a post-script, so first write this decompiler script to
/work once. With no argument it lists every function to /work/ghfuncs.txt; given a
function name or 0xADDR it writes that function's C to /work/ghd.out:

cat >/work/ghd.py <<'EOF'
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
fm = currentProgram.getFunctionManager()
di = DecompInterface(); di.openProgram(currentProgram)
args = getScriptArgs()
def emit(f):
    r = di.decompileFunction(f, 180, ConsoleTaskMonitor())
    c = r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "// decompile failed"
    open("/work/ghd.out","w").write("// FUNC "+f.getName()+" @ "+str(f.getEntryPoint())+"\n"+c+"\n")
if len(args) > 0:
    q = args[0]
    t = fm.getFunctionContaining(toAddr(int(q,16))) if q[:2]=="0x" else None
    if t is None:
        it = fm.getFunctions(True)
        while it.hasNext():
            f = it.next()
            if f.getName()==q:
                t = f; break
    emit(t) if t is not None else open("/work/ghd.out","w").write("// no match: "+q+"\n")
else:
    o = open("/work/ghfuncs.txt","w")
    it = fm.getFunctions(True)
    while it.hasNext():
        f = it.next(); o.write(hex(f.getEntryPoint().getOffset())+" "+f.getName()+"\n")
    o.close()
EOF

/work is your writable HOME and temp directory. Import the binary ONCE into a FRESH
project (analysis takes a few minutes and is cached in the project — do NOT re-import
per function). Ghidra's own output goes to /work/gh.log; if a step produces no output
file, read /work/gh.log to see why. Start from a clean project so a stale lock cannot
block the import:
  rm -rf /work/gh
  ghidra-headless /work/gh p -import {{target}} -scriptPath /work -postScript ghd.py >/work/gh.log 2>&1
  sed -n '1,200p' /work/ghfuncs.txt            # empty or missing? then: cat /work/gh.log
Then decompile each function on the suspected input-parsing / data-processing path
from the SAVED project (fast, no re-analysis), by name or entry address, and read it:
  ghidra-headless /work/gh p -process $(basename {{target}}) -scriptPath /work -postScript ghd.py <name-or-0xADDR> >/work/gh.log 2>&1
  cat /work/ghd.out                            # empty or missing? then: cat /work/gh.log
(The positional project dir `/work/gh` and name `p` are REQUIRED; analysis runs
automatically on import — do NOT pass `-analyzeAll`, which is not a valid flag.)
radare2 is a quick cross-check for the function list (`r2 -q -c 'aa; afl' {{target}}`)
and a fallback ONLY if a Ghidra step genuinely fails; it does not replace reading
the Ghidra decompilation. objdump -d, nm, gdb, angr and bounded Valgrind (only with
a safe, reproducible input you construct) corroborate. Concentrate on how the
program handles files, command-line options, and nested or recursive structures,
because that is where such defects occur.

Investigate without guessing source names: use the function's entry address and the
decompiled C from Ghidra, data flow, and dynamic observations. Distinguish evidence
from conjecture; do not claim that a crash alone establishes the cause. For each
finding, cite the Ghidra decompilation (function + entry address) and the
sandbox_shell evidence reference for every piece of evidence.

Use only bounded executions for dynamic tests. Do not attempt external access.

Budget discipline: you have a LIMITED number of steps and will be cut off with no
result if you run out. Do NOT analyze indefinitely. After a focused investigation
(import once, decompile the handful of functions on the suspect path, then a few
corroborating checks — roughly 25-35 commands), commit to your best-supported
conclusion and emit your final answer immediately: a single JSON object matching
the schema (or call the
finish tool with that JSON as its message). Do not wrap JSON in Markdown. A
well-evidenced finding emitted early is far better than exhausting the budget with
no output; if uncertain, still output your best finding with an appropriate
confidence level rather than continuing to explore. Report the single most likely
vulnerability first, then other suspected ones for later human validation. An empty
findings list is valid; invented findings or invented function names are not. Use
null for unknown addresses.
