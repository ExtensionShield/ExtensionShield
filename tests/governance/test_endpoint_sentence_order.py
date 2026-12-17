"""The external endpoints sentence names the same files in every process.

It names up to three of the files with an endpoint finding. They are taken in
sorted path order, so the sentence does not depend on how a set of file names
iterates, which changes with the process's hash seed.
"""

import os
import subprocess
import sys

from extension_shield.governance.schemas import Facts, ManifestFacts, SastFinding, SecurityFindings
from extension_shield.governance.signal_extractor import SignalExtractor, SignalType

FILES = ["src/z.js", "lib/m.js", "a.js", "src/b.js", "vendor/q.js", "k.js", "src/a.js", "y.js"]


def _sentence(files):
    facts = Facts(
        scan_id="s",
        extension_id="e",
        manifest=ManifestFacts(name="n", version="1", manifest_version=3),
        security_findings=SecurityFindings(
            sast_findings=[
                SastFinding(
                    file_path=path,
                    finding_type="banking.third_party.external_api_calls",
                    description="fetch",
                )
                for path in files
            ]
        ),
    )
    signals = [
        s for s in SignalExtractor().extract(facts).signals if s.type == SignalType.ENDPOINT_FOUND
    ]
    assert len(signals) == 1
    return signals[0].description


def test_the_sentence_names_the_first_three_files_in_sorted_order():
    assert _sentence(FILES) == "External endpoints detected in 8 file(s): a.js, k.js, lib/m.js..."
    assert _sentence(reversed(FILES)) == _sentence(FILES)


def test_the_count_and_the_dots_are_kept():
    assert (
        _sentence(["b.js", "a.js", "b.js"])
        == "External endpoints detected in 2 file(s): a.js, b.js"
    )
    assert (
        _sentence(["c.js", "b.js", "a.js"])
        == "External endpoints detected in 3 file(s): a.js, b.js, c.js"
    )


def test_the_sentence_is_the_same_under_any_hash_seed():
    code = (
        "import sys; sys.path[:0] = [p for p in sys.argv[1:] if p];"
        "from tests.governance.test_endpoint_sentence_order import FILES, _sentence;"
        "print(_sentence(FILES))"
    )
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    seen = set()
    for seed in ("1", "2", "3"):
        env = dict(os.environ, PYTHONHASHSEED=seed, PYTHON_DOTENV_DISABLED="1")
        out = subprocess.run(
            [sys.executable, "-c", code, root],
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
            env=env,
            cwd=root,
        )
        seen.add(out.stdout.strip().splitlines()[-1])
    assert seen == {"External endpoints detected in 8 file(s): a.js, k.js, lib/m.js..."}
