"""Build one portable agent distribution; pip selects drivers for the target OS."""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import tempfile
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[2]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="adpct-agent-build-") as temporary:
        staging = pathlib.Path(temporary)
        wheels = staging / "wheels"
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
                        "--wheel-dir", str(wheels), str(root / "src/discovery-core"),
                        str(root / "connector-agent")], check=True)
        (staging / "install.sh").write_text(
            '#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\n'
            'python3 -m venv .venv\n'
            '.venv/bin/python -m pip install --find-links wheels "adpct-connector-agent[${ADPCT_MODULES:-windows,unix,databases,metrics}]==2.0.0"\n'
            'printf "%s\\n" "Run .venv/bin/adpct-agent with CONSOLE_URL and your enrollment configuration."\n'
        )
        (staging / "install.ps1").write_text(
            '$ErrorActionPreference = "Stop"\nSet-Location $PSScriptRoot\n'
            'py -3 -m venv .venv\nif ($LASTEXITCODE -ne 0) { throw "Python 3.11+ is required" }\n'
            '$modules = if ($env:ADPCT_MODULES) { $env:ADPCT_MODULES } else { "windows,unix,databases,metrics" }\n'
            '& .venv\\Scripts\\python.exe -m pip install --find-links wheels "adpct-connector-agent[$modules]==2.0.0"\n'
            'if ($LASTEXITCODE -ne 0) { throw "Agent installation failed" }\n'
            'Write-Output "Run .venv\\Scripts\\adpct-agent.exe with CONSOLE_URL and your enrollment configuration."\n'
        )
        with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(staging.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(staging))
    print(args.output)


if __name__ == "__main__":
    main()
