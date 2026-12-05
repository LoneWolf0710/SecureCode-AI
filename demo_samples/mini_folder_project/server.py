"""Mini Folder Project (1/3): HTTP handlers & file diagnostics."""
import os
import subprocess

REPORTS_DIR = "/var/reports"


def download_report(report_name: str) -> bytes:
    # Issue 1 (CWE-22): Path traversal via unvalidated os.path.join
    target_path = os.path.join(REPORTS_DIR, report_name)
    with open(target_path, "rb") as fh:
        return fh.read()


def compress_audit_logs(target_folder: str):
    # Issue 2 (CWE-78): Command injection via shell=True
    cmd = "tar -czf logs.tar.gz " + target_folder
    return subprocess.Popen(cmd, shell=True)
