# report/writer.py

def write_report(manifest, components, bytecode, risks, output_path):
    lines = []
    lines.append(f"# Attack Surface Report — {manifest['package']}\n")
    lines.append(f"**Min SDK:** {manifest['min_sdk']} | **Target SDK:** {manifest['target_sdk']}\n")

    lines.append("## Flags")
    lines.append(f"- Debuggable: {manifest['debuggable']}")
    lines.append(f"- Allow Backup: {manifest['allow_backup']}")
    lines.append(f"- Cleartext Traffic: {manifest['cleartext_traffic']}\n")

    lines.append("## Dangerous Permissions")
    for p in manifest["dangerous_permissions"]:
        lines.append(f"- {p}")

    lines.append("\n## Exported Components")
    for a in components["exported_activities"]:
        lines.append(f"- [Activity] {a}")
    for p in components["exported_providers"]:
        perm = p['read_permission'] or "NONE"
        lines.append(f"- [Provider] {p['name']} (readPermission: {perm})")

    lines.append("\n## Deep Links")
    for dl in components["deep_links"]:
        lines.append(f"- {dl['scheme']}://{dl['host']}{dl['path'] or ''}")

    lines.append("\n## Bytecode Findings")
    for key, hits in bytecode.items():
        if hits:
            lines.append(f"- {key}: {len(hits)} occurrence(s)")

    lines.append("\n## Correlated Risks")
    for risk in risks:
        lines.append(f"### [{risk['severity']}] {risk['type']}")
        lines.append(f"{risk['detail']}")
        lines.append(f"**Evidence:** `{risk['evidence']}`\n")

    with open(output_path, "w") as f:
        f.write("\n".join(lines))