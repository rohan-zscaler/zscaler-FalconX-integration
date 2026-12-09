"""Strict mutation check: do the tests catch hand-written bugs in the bridge?

usage (from the repo root):
  git archive HEAD intelbridge tests | tar -x -C /tmp/mut-src
  python scripts/mutation/mutate.py /tmp/mut-src /tmp/mut-work scripts/mutation/mutants*.py
  ONLY=P01,B02 ... to run some mutants only

CI runs every list weekly (.github/workflows/mutation.yml). SOURCE_TREE holds
intelbridge/ and tests/: an archive of the commit under test, never the live
working tree. Each MUTANT_FILE defines MUTANTS, a list of (name, path, old,
new). A mutant counts as KILLED only when pytest exits 1 (a test failed).
Everything else is reported for what it is:
  NOT-APPLIED  the pattern occurs 0 or more than 1 times (the list is stale:
               the code changed, so update the entry or drop it)
  INVALID      the mutated file doesn't compile
  ERROR        pytest exited 2-5 (collection/import/usage error, no tests)
  TIMEOUT      the suite hung
  SURVIVED     every test passed: a gap in the tests
The baseline must pass, or nothing runs. Mutants run 6 at a time. The exit
status is 0 only if every mutant was KILLED.
"""
import concurrent.futures
import os
import pathlib
import py_compile
import shutil
import subprocess
import sys

PY = sys.executable
SRC, WORK = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
MUTANTS = []
for f in sys.argv[3:]:
    ns = {}
    exec(pathlib.Path(f).read_text(), ns)
    MUTANTS += ns["MUTANTS"]
names = [m[0].split()[0] for m in MUTANTS]
dupes = {n for n in names if names.count(n) > 1}
if dupes:
    sys.exit(f"duplicate mutant ids: {sorted(dupes)}")


def pytest(tree):
    try:
        out = subprocess.run([PY, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "--tb=no", "-rf", "tests"],
                             cwd=tree, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    failed = [l.split()[1] for l in out.stdout.splitlines() if l.startswith(("FAILED ", "ERROR "))]
    lines = out.stdout.strip().splitlines()
    return out.returncode, failed[0] if failed else (lines[-1] if lines else out.stderr[-200:])


def one(mutant):
    name, path, old, new = mutant
    tree = WORK / name.split()[0]
    shutil.rmtree(tree, ignore_errors=True)
    shutil.copytree(WORK / "base", tree, ignore=shutil.ignore_patterns("__pycache__"))
    f = tree / path
    text = f.read_text()
    n = text.count(old)
    if n != 1:
        return name, "NOT-APPLIED", f"pattern found {n} times"
    f.write_text(text.replace(old, new))
    try:
        py_compile.compile(str(f), doraise=True)
    except py_compile.PyCompileError as err:
        return name, "INVALID", str(err).splitlines()[-1]
    rc, detail = pytest(tree)
    shutil.rmtree(tree, ignore_errors=True)
    verdict = {1: "KILLED", 0: "SURVIVED", "TIMEOUT": "TIMEOUT"}.get(rc, f"ERROR(rc={rc})")
    return name, verdict, detail


shutil.rmtree(WORK, ignore_errors=True)
WORK.mkdir(parents=True)
for d in ("intelbridge", "tests"):
    shutil.copytree(SRC / d, WORK / "base" / d, ignore=shutil.ignore_patterns("__pycache__"))
rc, detail = pytest(WORK / "base")
print(f"baseline: rc={rc} {detail}", flush=True)
if rc != 0:
    sys.exit("baseline does not pass; aborting")
only = os.environ.get("ONLY")
todo = [m for m in MUTANTS if not only or m[0].split()[0] in only.split(",")]
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    results = list(pool.map(one, todo))
tally = {}
for name, verdict, detail in results:
    tally[verdict.split("(")[0]] = tally.get(verdict.split("(")[0], 0) + 1
    print(f"{verdict:12} {name:55} {detail if verdict != 'KILLED' else '<- ' + detail}")
line = ", ".join(f"{k} {v}" for k, v in sorted(tally.items())) + f" of {len(todo)}"
print("tally:", line)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        summary.write(f"### Mutation check\n\n{line}\n\n")
        others = [(n, v, d) for n, v, d in results if v != "KILLED"]
        if others:
            summary.write("| Mutant | Verdict | Detail |\n|---|---|---|\n")
            for n, v, d in others:
                summary.write(f"| {n} | {v} | {str(d).replace('|', '/')} |\n")
sys.exit(0 if tally.get("KILLED", 0) == len(todo) else 1)
