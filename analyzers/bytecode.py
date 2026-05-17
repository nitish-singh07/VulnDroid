# analyzers/bytecode.py

def scan_bytecode(analysis):
    findings = {
        "webview_js_enabled": [],
        "webview_add_javascript_interface": [],
        "webview_load_url": [],
        "shared_preferences_write": [],
        "hardcoded_strings": [],
        "ssl_bypass_patterns": [],
        "pending_intent_misuse": [],
        "reflection_usage": [],
        "runtime_exec": [],
        "crypto_weak": [],
    }

    PATTERNS = {
        "webview_js_enabled": "setJavaScriptEnabled",
        "webview_add_javascript_interface": "addJavascriptInterface",
        "ssl_bypass_patterns": "checkServerTrusted",
        "pending_intent_misuse": "getBroadcast",
        "runtime_exec": "Ljava/lang/Runtime;->exec",
        "crypto_weak": "DES",
    }

    for cls in analysis.get_classes():
        for method in cls.get_methods():
            for _, call, _ in method.get_xref_to():
                method_name = call.name
                for key, pattern in PATTERNS.items():
                    if pattern in method_name:
                        findings[key].append({
                            "class": cls.name,
                            "method": method.name,
                            "called": call.name,
                        })

    # String scanning for hardcoded secrets
    for string in analysis.get_strings():
        s = str(string.get_value())
        if any(kw in s.lower() for kw in [
            "api_key", "secret", "password", "token",
            "firebase", "aws", "bearer", "private_key"
        ]):
            findings["hardcoded_strings"].append(s)

    return findings