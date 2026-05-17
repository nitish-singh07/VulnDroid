# analyzers/manifest.py

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_CONTACTS",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.PROCESS_OUTGOING_CALLS",
}


def _get_app_attr(apk, attr_name):
    """
    Safely read an attribute from the <application> tag
    via the raw XML tree — works across all Androguard versions.
    """
    try:
        xml = apk.get_android_manifest_xml()
        app_node = xml.find("application")
        if app_node is None:
            return None
        # Attributes are namespaced in the manifest XML
        ns = "http://schemas.android.com/apk/res/android"
        value = app_node.get(f"{{{ns}}}{attr_name}")
        # Fallback: try without namespace (some Androguard builds strip it)
        if value is None:
            value = app_node.get(attr_name)
        return value
    except Exception:
        return None


def analyze_manifest(apk):
    debuggable      = _get_app_attr(apk, "debuggable")
    allow_backup    = _get_app_attr(apk, "allowBackup")
    cleartext       = _get_app_attr(apk, "usesCleartextTraffic")
    network_config  = _get_app_attr(apk, "networkSecurityConfig")

    return {
        "package":       apk.get_package(),
        "min_sdk":       apk.get_min_sdk_version(),
        "target_sdk":    apk.get_target_sdk_version(),
        "debuggable":    debuggable == "true",
        "allow_backup":  allow_backup != "false",   # default is TRUE — dangerous
        "cleartext_traffic": cleartext == "true",
        "network_security_config": network_config is not None,
        "dangerous_permissions": [
            p for p in apk.get_permissions()
            if p in DANGEROUS_PERMISSIONS
        ],
        "custom_permissions": list(apk.get_declared_permissions()),
    }