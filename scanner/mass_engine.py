import subprocess
import json

def run_global_scan(port_range="1-65535", rate="1000"):
    """
    Executes a horizontal scan across the public web.
    WARNING: Requires high bandwidth and proper research attribution.
    """
    # --top-ports or a range, 0.0.0.0/0 targets the whole internet
    cmd = [
        "masscan", "0.0.0.0/0", 
        "-p", port_range, 
        "--max-rate", rate, 
        "--output-format", "json",
        "--output-filename", "scan_results.json",
        "--exclude", "255.255.255.255" # Add other exclusions here
    ]
    
    # We use a subprocess to stream output so we can start processing 
    # the '0.0.0.0' binds before the scan even finishes.
    subprocess.run(cmd)
