import os
import subprocess
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

COLLECTOR_SCRIPT = (
    BASE_DIR / "scripts" / "collect_windows_logs.ps1"
)

WINDOWS_LOG_PATH = (
    Path.home()
    / "SentinelLog-Private"
    / "windows_events.csv"
)


def get_dataset_timestamp():
    try:
        return WINDOWS_LOG_PATH.stat().st_mtime_ns
    except OSError:
        return None


def collect_windows_logs():

    if os.name != "nt":
        return False, "Windows log collection requires Windows."

    if not COLLECTOR_SCRIPT.is_file():
        return False, "Collection script not found."

    previous_timestamp = get_dataset_timestamp()

    script_path = str(COLLECTOR_SCRIPT).replace("'", "''")

    command = f"""
    $ErrorActionPreference = 'Stop'

    try {{
        $script = '{script_path}'
        $arguments = '-NoProfile -File "' + $script + '"'

        $process = Start-Process `
            -FilePath 'powershell.exe' `
            -ArgumentList $arguments `
            -Verb RunAs `
            -Wait `
            -PassThru

        exit $process.ExitCode
    }}
    catch {{
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 2
    }}
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=120
        )

    except subprocess.TimeoutExpired:
        return False, (
            "Collection timed out. Check whether the "
            "elevated collection process is still running "
            "before retrying."
        )

    except OSError:
        return False, "Unable to launch Windows PowerShell."

    if result.returncode == 2:
        return False, "Permission was declined or elevation failed."

    if result.returncode != 0:
        return False, "Windows security log collection failed."

    current_timestamp = get_dataset_timestamp()

    if current_timestamp is None:
        return False, "Collection completed but the dataset was not found."

    if current_timestamp == previous_timestamp:
        return False, "Collection completed but the dataset was not refreshed."

    return True, "Windows security logs refreshed successfully."
