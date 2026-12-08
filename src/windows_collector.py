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


def collect_windows_logs():

    if os.name != "nt":
        return False, "Windows log collection requires Windows."

    if not COLLECTOR_SCRIPT.is_file():
        return False, "Collection script not found."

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
        return False, "Collection timed out. Check the permission prompt."

    except OSError:
        return False, "Unable to launch Windows PowerShell."

    if result.returncode == 2:
        return False, "Permission was declined or elevation failed."

    if result.returncode != 0:
        return False, "Windows security log collection failed."

    if not WINDOWS_LOG_PATH.is_file():
        return False, "Collection completed but the dataset was not found."

    return True, "Windows security logs refreshed successfully."
