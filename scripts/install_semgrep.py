"""Install the pinned native Semgrep scanner from its official release wheel."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen
import zipfile

VERSION = "1.182.1"

# The scanner uses Semgrep's native CLI for local rules and needs only the
# binary and its linked libraries. Release wheel hashes also cover those files.
WHEELS = {
    ("Darwin", "x86_64"): (
        "https://files.pythonhosted.org/packages/37/7e/20dafdcb0a7d11d6a5017601a3737ea3b4bea5628711db7fddde3f5ff3de/semgrep-1.182.1-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-macosx_10_14_x86_64.whl",
        "1db6d5becbb60d697a312fce6ec7e00cfde4eff1d221cce7ce85c49df55240eb",
    ),
    ("Darwin", "arm64"): (
        "https://files.pythonhosted.org/packages/ad/be/e93f291ccda669ae3be90e2716cd812b43d3fa1772f0c4a4f961abe6baad/semgrep-1.182.1-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-macosx_11_0_arm64.whl",
        "89fe0afe240455800f806145f5679707892ea9bbd442a56eab1ea0b25a95f4c6",
    ),
    ("Linux", "aarch64"): (
        "https://files.pythonhosted.org/packages/f3/48/2a0fb9d839570da42817aca2dc913f5cb13a42c4259331870339ca82b212/semgrep-1.182.1-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl",
        "3fdfbd68ac5eeead60983dbcd539428bbc40d01f805e0569301068d06be7eaa3",
    ),
    ("Linux", "x86_64"): (
        "https://files.pythonhosted.org/packages/92/11/1bfd4abd746509ad90726397dd8e0d9e1150378ac329821757ea56d4ea4c/semgrep-1.182.1-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_x86_64.whl",
        "bba25e5a38db5061d725c0920699ecee3e8137026427e722a271bd9bb8d25a40",
    ),
}
WHEEL_BIN = PurePosixPath(f"semgrep-{VERSION}.data/purelib/semgrep/bin")
WHEEL_LICENSE = PurePosixPath(f"semgrep-{VERSION}.dist-info/licenses/LICENSE")
LAUNCHER = """#!/bin/sh
set -eu
export SEMGREP_SEND_METRICS=off
export SEMGREP_ENABLE_VERSION_CHECK=false
scanner_dir=$(dirname "$0")/.extensionshield-semgrep/${version}
exec "$scanner_dir/osemgrep" --experimental "$@"
"""


def install(bin_dir: Path) -> None:
    """Install the native scanner alongside the project's Python interpreter."""
    if sys.prefix == sys.base_prefix:
        raise SystemExit("Run this installer through the project virtual environment.")
    target = (platform.system(), platform.machine())
    if target not in WHEELS:
        raise SystemExit(
            "Use the ExtensionShield Docker image or configure SEMGREP_BIN on this platform."
        )

    url, digest = WHEELS[target]
    destination = bin_dir / ".extensionshield-semgrep" / VERSION
    destination.parent.mkdir(parents=True, exist_ok=True)
    marker = destination / "wheel-sha256"
    if destination.exists():
        if (
            not marker.is_file()
            or marker.read_text().strip() != digest
            or not (destination / "osemgrep").is_file()
        ):
            raise SystemExit(
                "The native Semgrep install is inconsistent. Recreate the virtual environment."
            )
    else:
        with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
            temporary = Path(tmp)
            wheel = temporary / "semgrep.whl"
            with urlopen(url, timeout=60) as response, wheel.open("wb") as output:
                shutil.copyfileobj(response, output)
            with wheel.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                    raise SystemExit("Semgrep release wheel SHA-256 mismatch")

            runtime = temporary / "runtime"
            runtime.mkdir()
            with zipfile.ZipFile(wheel) as archive:
                for info in archive.infolist():
                    member = PurePosixPath(info.filename)
                    if member == WHEEL_BIN / "semgrep-core":
                        output_path = runtime / "osemgrep"
                    elif member.parent == WHEEL_BIN / "libs" and not info.is_dir():
                        output_path = runtime / "libs" / member.name
                        output_path.parent.mkdir(exist_ok=True)
                    elif member == WHEEL_LICENSE:
                        output_path = runtime / "LICENSE"
                    else:
                        continue
                    with archive.open(info) as source, output_path.open("wb") as output:
                        shutil.copyfileobj(source, output)
                    if output_path.name != "LICENSE":
                        output_path.chmod(0o755)
            binary = runtime / "osemgrep"
            completed = subprocess.run(
                [str(binary), "--experimental", "--version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if completed.stdout.strip() != VERSION:
                raise SystemExit("Semgrep native version does not match the pinned release")
            (runtime / "wheel-sha256").write_text(digest + "\n")
            runtime.replace(destination)

    with tempfile.NamedTemporaryFile(mode="w", dir=bin_dir, delete=False) as output:
        launcher = Path(output.name)
        output.write(LAUNCHER.replace("${version}", VERSION))
    launcher.chmod(0o755)
    os.replace(launcher, bin_dir / "semgrep")
    print(f"Installed native Semgrep {VERSION} (wheel sha256 {digest})")


if __name__ == "__main__":
    install(Path(sys.executable).parent)
