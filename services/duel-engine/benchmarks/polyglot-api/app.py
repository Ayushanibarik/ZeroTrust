# Polyglot Benchmark Fixture — FastAPI Service (intentionally flawed for reproducible evaluation)
import subprocess

def run_health_script(target: str) -> str:
    return subprocess.run(f"echo {target}", shell=True, capture_output=True, text=True).stdout
