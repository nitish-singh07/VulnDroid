# pipeline.py

from androguard.misc import AnalyzeAPK
from analyzers.manifest import analyze_manifest
from analyzers.components import analyze_components
from analyzers.bytecode import scan_bytecode
from analyzers.correlator import correlate
from writer import write_report

def run_pipeline(apk_path: str, report_path: str):
    apk, dex_list, analysis = AnalyzeAPK(apk_path)

    manifest   = analyze_manifest(apk)
    components = analyze_components(apk)
    bytecode   = scan_bytecode(analysis)
    risks      = correlate(manifest, components, bytecode)

    write_report(manifest, components, bytecode, risks, report_path)
    return risks