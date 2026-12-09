
import subprocess
import json
from pathlib import Path


def run_volatility(memory_file, plugin):

    # Check whether memory image exists
    memory_file = Path(memory_file)

    if not memory_file.is_file():
        raise FileNotFoundError(
            f"Memory image not found: {memory_file}"
        )

    # Allow only approved analysis plugins
    allowed_plugins = {
        "windows.info",
        "windows.pslist",
        "windows.pstree",
        "windows.psscan",
        "windows.netscan",
        "windows.malfind"
    }

    if plugin not in allowed_plugins:
        raise ValueError("Invalid Volatility plugin")

    # Build Volatility command
    command = [
        "vol",
        "-q",
        "-f", str(memory_file.resolve()),
        "-r", "json",
        plugin
    ]

    # Execute command
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=600,
        check=False
    )

    # Handle errors
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr or "Volatility analysis failed"
        )

    # Convert JSON output into Python data
    try:
        return json.loads(result.stdout)

    except json.JSONDecodeError as error:
        raise ValueError(
            "Unable to read Volatility JSON output"
        ) from error
