"""Start one part of the scan. usage: run.py plan | fetch | secrets | sast | sca | container | iac | report"""
import importlib, os, sys
from common import GATES, OUT

if __name__ == "__main__":
    part = sys.argv[1]
    sys.stdout.reconfigure(errors="replace", line_buffering=True)
    if part in GATES:   # the gate folder next to common/, for example secrets/scan.py
        sys.path.insert(1, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), part))
        os.makedirs(OUT, exist_ok=True)
        importlib.import_module("scan").scan()
    else:
        getattr(importlib.import_module(part), part)()
