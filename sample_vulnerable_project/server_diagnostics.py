import os
import subprocess

def ping_host(host_ip):
    # FLAW 3 (CWE-78): Command Injection via os.system
    command = "ping -c 1 " + host_ip
    return os.system(command)

def backup_logs(directory_name):
    # FLAW 4 (CWE-78): Command Injection via subprocess shell=True
    cmd = "tar -czf logs.tar.gz " + directory_name
    return subprocess.Popen(cmd, shell=True)
