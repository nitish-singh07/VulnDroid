# analyzers/components.py

NS = "http://schemas.android.com/apk/res/android"


def _attr(node, name):
    """Read a namespaced attribute, fallback to bare name."""
    return node.get(f"{{{NS}}}{name}") or node.get(name)


def _is_exported(node, has_intent_filter):
    """
    Resolve exported status correctly.
    Android rule:
      - If exported attribute is explicitly set → use it
      - If NOT set but has an intent-filter → implicitly exported
      - If NOT set and no intent-filter → implicitly NOT exported
    """
    val = _attr(node, "exported")
    if val == "true":
        return True
    if val == "false":
        return False
    return has_intent_filter  # implicit rule


def _parse_intent_filters(node):
    """Extract actions, categories, and data from intent-filter children."""
    filters = []
    for ifilter in node.findall("intent-filter"):
        actions    = [_attr(a, "name") for a in ifilter.findall("action")]
        categories = [_attr(c, "name") for c in ifilter.findall("category")]
        data       = [
            {
                "scheme": _attr(d, "scheme"),
                "host":   _attr(d, "host"),
                "path":   _attr(d, "path"),
                "port":   _attr(d, "port"),
            }
            for d in ifilter.findall("data")
        ]
        filters.append({
            "actions":    actions,
            "categories": categories,
            "data":       data,
        })
    return filters


def analyze_components(apk):
    xml = apk.get_android_manifest_xml()

    exported_activities = []
    exported_services   = []
    exported_receivers  = []
    exported_providers  = []
    deep_links          = []

    # ── Activities ──────────────────────────────────────────────────────────
    for node in xml.findall(".//activity") + xml.findall(".//activity-alias"):
        name    = _attr(node, "name")
        filters = _parse_intent_filters(node)
        perm    = _attr(node, "permission")

        if _is_exported(node, bool(filters)):
            exported_activities.append({
                "name":           name,
                "permission":     perm,
                "intent_filters": filters,
            })

            # Collect deep links from this activity's filters
            for f in filters:
                for d in f["data"]:
                    scheme = d.get("scheme")
                    if scheme and scheme not in ("http", "https"):
                        deep_links.append({
                            "scheme":     scheme,
                            "host":       d.get("host"),
                            "path":       d.get("path"),
                            "component":  name,
                        })

    # ── Services ────────────────────────────────────────────────────────────
    for node in xml.findall(".//service"):
        name    = _attr(node, "name")
        filters = _parse_intent_filters(node)
        perm    = _attr(node, "permission")

        if _is_exported(node, bool(filters)):
            exported_services.append({
                "name":           name,
                "permission":     perm,
                "intent_filters": filters,
            })

    # ── Broadcast Receivers ─────────────────────────────────────────────────
    for node in xml.findall(".//receiver"):
        name    = _attr(node, "name")
        filters = _parse_intent_filters(node)
        perm    = _attr(node, "permission")

        if _is_exported(node, bool(filters)):
            exported_receivers.append({
                "name":           name,
                "permission":     perm,
                "intent_filters": filters,
            })

    # ── Content Providers ───────────────────────────────────────────────────
    # Providers: default exported=true for targetSdk < 17, false otherwise.
    # We flag any explicitly exported OR any with no explicit false.
    for node in xml.findall(".//provider"):
        name        = _attr(node, "name")
        exported    = _attr(node, "exported")
        read_perm   = _attr(node, "readPermission")
        write_perm  = _attr(node, "writePermission")
        authorities = _attr(node, "authorities")

        if exported == "false":
            continue  # explicitly not exported

        exported_providers.append({
            "name":             name,
            "authorities":      authorities,
            "read_permission":  read_perm,
            "write_permission": write_perm,
            "unprotected":      not read_perm and not write_perm,
        })

    return {
        "exported_activities": exported_activities,
        "exported_services":   exported_services,
        "exported_receivers":  exported_receivers,
        "exported_providers":  exported_providers,
        "deep_links":          deep_links,
    }