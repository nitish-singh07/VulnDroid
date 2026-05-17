# analyzers/correlator.py

def correlate(manifest, components, bytecode):
    risks = []

    # Rule 1: Exported activity + no permission = attack surface
    for activity in components["exported_activities"]:
        risks.append({
            "severity": "HIGH",
            "type": "Exposed Component",
            "detail": f"{activity} is exported with no permission requirement",
            "evidence": activity
        })

    # Rule 2: Deep link + exported activity = potential auth bypass
    if components["deep_links"] and components["exported_activities"]:
        risks.append({
            "severity": "HIGH",
            "type": "Deep Link Attack Surface",
            "detail": "Custom scheme deep links exist with exported activities — parameter tampering possible",
            "evidence": components["deep_links"]
        })

    # Rule 3: WebView JS + addJavascriptInterface = high XSS risk
    if bytecode["webview_js_enabled"] and bytecode["webview_add_javascript_interface"]:
        risks.append({
            "severity": "CRITICAL",
            "type": "WebView XSS Bridge",
            "detail": "JavaScript enabled AND addJavascriptInterface used — JS bridge exposed",
            "evidence": bytecode["webview_add_javascript_interface"]
        })

    # Rule 4: Exported provider with no permissions
    for provider in components["exported_providers"]:
        if not provider["read_permission"] and not provider["write_permission"]:
            risks.append({
                "severity": "CRITICAL",
                "type": "Unprotected Content Provider",
                "detail": f"{provider['name']} exported with no read/write permissions",
                "evidence": provider["name"]
            })

    # Rule 5: Debuggable + any sensitive data
    if manifest["debuggable"]:
        risks.append({
            "severity": "CRITICAL",
            "type": "Debuggable Build",
            "detail": "Application is debuggable — full ADB access possible on device",
            "evidence": "AndroidManifest.xml"
        })

    # Rule 6: cleartext + network calls
    if manifest["cleartext_traffic"]:
        risks.append({
            "severity": "HIGH",
            "type": "Cleartext Traffic Allowed",
            "detail": "usesCleartextTraffic=true — HTTP traffic unencrypted",
            "evidence": "AndroidManifest.xml"
        })

    # Rule 7: Runtime exec = RCE surface
    if bytecode["runtime_exec"]:
        risks.append({
            "severity": "CRITICAL",
            "type": "Runtime Command Execution",
            "detail": "Runtime.exec() calls found — potential command injection surface",
            "evidence": bytecode["runtime_exec"]
        })

    return sorted(risks, key=lambda x: x["severity"])