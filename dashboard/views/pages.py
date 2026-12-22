import csv
import io
import json

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.components.charts import activity, chart_donut, network, style, table, trend, visibility_chart
from dashboard.components.ui import format_time, service_card, source_rows


def heading(title, description):
    st.title(title)
    st.caption(description)


def command(api):
    summary = api.get("/dashboard/summary")
    live = api.scope == "live"
    metrics = (
        [
            ("Observed peer routes", summary["active_routes"]),
            ("BGP updates · 1h", summary["events_last_hour"]),
            ("Monitored services", summary["monitored_services"]),
            ("Open incidents", summary["open_incidents"]),
        ]
        if live
        else [
            ("Monitored services", summary["monitored_services"]),
            ("Open incidents", summary["open_incidents"]),
            ("High severity", summary["high_severity"]),
            ("Routing anomalies", summary["anomalies"]),
        ]
    )
    for col, (label, val) in zip(st.columns(4), metrics):
        col.metric(label, f"{val:,}" if isinstance(val, int) else val, border=True)
    if live:
        st.caption(
            "Latest update · "
            + format_time(summary.get("latest_timestamp"))
            + "   |   Latest route state · "
            + format_time(summary.get("latest_route_timestamp"))
        )
    st.subheader("Service health")
    services = summary["services"]
    columns = st.columns(min(3, max(1, len(services))))
    if not services:
        st.info("No endpoints configured in this data scope.")
    for i, service in enumerate(services):
        with columns[i % len(columns)].container(border=True):
            service_card(service)
    left, right = st.columns([1.65, 1])
    with left.container(border=True):
        st.subheader("BGP activity")
        st.caption("Captured update messages · recent observations")
        activity(summary["events"], live=live)
    with right.container(border=True):
        if live:
            st.subheader("RPKI origin security")
            rpki_summary = api.get("/rpki/summary")
            chart_donut(
                rpki_summary["counts"],
                "command-rpki",
                {"Valid": "#188263", "Invalid": "#C84E62", "Not Found": "#B46D13", "Unknown": "#738299"},
            )
            st.caption("Current observed prefix-origin pairs")
        else:
            st.subheader("Incident severity")
            chart_donut(
                summary["severity_distribution"],
                "command-severity",
                {"High": "#C84E62", "Medium": "#B46D13", "Low": "#2859C5"},
            )
    left, right = st.columns([1.6, 1])
    with left.container(border=True):
        st.subheader("Recent routing messages" if live else "Recent incidents")
        if live:
            table(
                summary["events"][:10], ["timestamp", "prefix", "origin", "event_type", "collector", "source"]
            )
            st.subheader("Open incidents")
        table(
            summary["incidents"], ["category", "severity", "confidence", "status", "service_id", "timestamp"]
        )
    with right.container(border=True):
        st.subheader("Collection sources")
        source_rows(summary["sources"])


def bgp(api):
    heading("BGP monitor", "Control-plane updates by observed collector and peer")
    coverage = api.get("/bgp/visibility")
    updates, state, anomaly = st.tabs(["Update stream", "Route visibility", "Anomalies"])
    with updates:
        a, b, c = st.columns(3)
        prefix = a.text_input("Exact prefix", placeholder="1.1.1.0/24")
        asn = b.text_input("Origin ASN", placeholder="13335")
        kind = c.selectbox("Event type", ["All", "announcement", "withdrawal"])
        provenance = (
            st.selectbox("Collector feed", ["All", "RIS Live", "RIPEstat BGP Updates"])
            if api.scope == "live"
            else "All"
        )
        events = api.get(
            "/bgp/events",
            prefix=prefix or None,
            asn=int(asn) if asn.isdecimal() else None,
            event_type=None if kind == "All" else kind,
            source=None if provenance == "All" else provenance,
            limit=500,
        )
        for col, label, value in zip(
            st.columns(3),
            ["Captured updates", "Announcements", "Withdrawals"],
            [
                len(events),
                sum(e["event_type"] == "announcement" for e in events),
                sum(e["event_type"] == "withdrawal" for e in events),
            ],
        ):
            col.metric(label, value, border=True)
        activity(events, live=api.scope == "live")
        table(
            events,
            ["timestamp", "collector", "peer", "event_type", "prefix", "origin", "path", "source"],
            height=470,
        )
    with state:
        st.subheader("Peer route visibility")
        st.caption(
            "RIPEstat looking-glass observations provide a current route-state snapshot; arrivals in a snapshot are excluded from the update count."
        )
        visibility_chart(coverage)
        table(coverage, ["prefix", "origin", "peers", "collectors", "latest", "sources"])
        state_prefix = st.text_input("Filter peer state by exact prefix", key="state-prefix")
        table(
            api.get("/bgp/routes", prefix=state_prefix or None, limit=500),
            [
                "prefix",
                "collector",
                "peer",
                "asn",
                "path",
                "status",
                "observation_kind",
                "source",
                "timestamp",
                "route_updated_at",
            ],
            height=420,
        )
        st.subheader("Configured monitoring prefixes")
        table(api.get("/bgp/prefixes"), ["prefix", "origins", "enabled"])
    with anomaly:
        table(
            api.get("/bgp/anomalies", limit=500),
            ["timestamp", "category", "prefix", "asn", "severity", "explanation", "source"],
            height=450,
        )


def graph_page(api):
    heading("Network graph", "Observed control-plane relationships and inferred service dependencies")
    snapshots = api.get("/graph/snapshots")
    snapshot = st.selectbox("Observation snapshot", ["Current"] + snapshots)
    g = api.get("/graph", snapshot=None if snapshot == "Current" else snapshot)
    a, b, c = st.columns(3)
    a.metric("Nodes", len(g["nodes"]), border=True)
    b.metric("Relationships", len(g["edges"]), border=True)
    c.metric(
        "Observed adjacencies", sum(e["relation"] == "OBSERVED_AS_ADJACENCY" for e in g["edges"]), border=True
    )
    types = sorted({n["type"] for n in g["nodes"]})
    selected = st.multiselect("Node types", types, default=types)
    query = st.text_input("Find ASN, prefix, host or service")
    matches = [n["id"] for n in g["nodes"] if query.lower() in (n["id"] + " " + n["label"]).lower()]
    lookup = {n["id"]: n["label"] for n in g["nodes"]}
    preferred = next(
        (n["id"] for n in g["nodes"] if n["type"] in {"Application", "API Service"} and n["id"] in matches),
        None,
    )
    default_focus = (
        matches.index(preferred) + 1 if preferred and api.scope == "live" and len(g["nodes"]) > 140 else 0
    )
    focus = st.selectbox(
        "Inspect node",
        ["None"] + matches,
        index=default_focus,
        format_func=lambda key: (
            lookup.get(key, key) + (f" · {key}" if key in lookup and lookup[key] != key else "")
        ),
    )
    radius = (
        st.slider("Relationship depth", 1, 4, 4 if focus == preferred and api.scope == "live" else 2)
        if focus != "None"
        else 2
    )
    if focus != "None":
        st.json(next(n for n in g["nodes"] if n["id"] == focus))
    network(g, selected, focus, radius)
    st.caption(
        "AS adjacencies are observed routing relationships. Potential impact is inferred from dependencies."
    )
    if len(snapshots) > 1:
        with st.expander("Compare snapshots"):
            before = st.selectbox("Before", snapshots, key="before")
            after = st.selectbox("After", snapshots, index=len(snapshots) - 1, key="after")
            old, new = api.get("/graph", snapshot=before), api.get("/graph", snapshot=after)

            def rel(item):
                return {(e["source_id"], e["target_id"], e["relation"]) for e in item["edges"]}

            table(
                [
                    {"change": "Added", "from": a, "to": b, "relationship": r}
                    for a, b, r in sorted(rel(new) - rel(old))
                ]
                + [
                    {"change": "Removed", "from": a, "to": b, "relationship": r}
                    for a, b, r in sorted(rel(old) - rel(new))
                ]
            )
    with st.expander("Relationship evidence"):
        table(g["edges"])


def rpki(api):
    heading("RPKI security", "Route origin authorization and snapshot provenance")
    summary = api.get("/rpki/summary")
    for col, (label, count) in zip(st.columns(4), summary["counts"].items()):
        col.metric(label, count, border=True)
    left, right = st.columns([1.5, 1])
    with left.container(border=True):
        st.subheader("Origin authorization")
        chart_donut(
            summary["counts"],
            "rpki-status",
            {"Valid": "#188263", "Invalid": "#C84E62", "Not Found": "#B46D13", "Unknown": "#738299"},
        )
    with right.container(border=True):
        st.subheader("Validator snapshot")
        st.write(summary["source"] or "Unavailable")
        st.caption(format_time(summary["snapshot"]))
        if summary.get("snapshot_count") is not None:
            st.metric("Validated ROA payloads", f"{summary['snapshot_count']:,}")
        if summary.get("freshness_seconds") is not None:
            st.write(f"{summary['freshness_seconds'] // 60} min since validator generation")
        if summary.get("coverage"):
            st.caption("Covered monitored prefixes")
            st.write(", ".join(summary["coverage"]))
    current, history, vrps = st.tabs(["Route validations", "Event-time history", "Validated ROA payloads"])
    with current:
        statuses = ["All", "Valid", "Invalid", "Not Found", "Unknown"]
        selected = st.selectbox("Validation status", statuses)
        records = api.get("/rpki/current")
        table(
            [r for r in records if selected == "All" or r["status"] == selected],
            ["prefix", "asn", "status", "reason", "snapshot", "source", "checked_at"],
            height=450,
        )
    with history:
        table(
            api.get("/rpki/validations", limit=500),
            ["timestamp", "prefix", "asn", "status", "validation_kind", "reason", "snapshot", "source"],
            height=400,
        )
    with vrps:
        table(
            api.get("/rpki/vrps", limit=500),
            ["prefix", "asn", "max_length", "timestamp", "source"],
            height=400,
        )
    st.caption(
        "Origin validation assesses prefix and origin authorization. It cannot establish an AS path or malicious intent."
    )


def services(api):
    heading("Service health", "DNS, HTTPS, TLS and network latency")
    items = api.get("/services")
    if not items:
        st.info("No services configured.")
        return
    names = {x["id"]: x["name"] for x in items}
    chosen = st.selectbox("Service", list(names), format_func=names.get)
    detail = api.get(f"/services/{chosen}")
    latest = detail["latest"]
    with st.container(border=True):
        service_card(detail)
    for col, label, value in zip(
        st.columns(4),
        ["Availability", "DNS", "HTTP response", "TLS"],
        [
            detail["health"],
            latest.get("dns_status", "Unknown"),
            latest.get("http_status") or "—",
            latest.get("tls_status", "Unknown"),
        ],
    ):
        col.metric(label, value, border=True)
    checks = api.get(f"/services/{chosen}/health")
    a, b = st.columns(2)
    with a:
        trend(checks, "latency_ms", "Response latency (ms)")
    with b:
        trend(checks, "dns_ms", "DNS latency (ms)")
    if latest:
        st.subheader("Connection details")
        for col, label, value in zip(
            st.columns(4),
            ["TCP connect", "TLS handshake", "HTTP response", "Certificate validity"],
            [
                f"{latest.get('tcp_ms', '—')} ms",
                f"{latest.get('tls_ms', '—')} ms",
                f"{latest.get('http_ms', '—')} ms",
                f"{latest['tls_days_remaining']} days"
                if latest.get("tls_days_remaining") is not None
                else "—",
            ],
        ):
            col.metric(label, value, border=True)
        st.caption(
            "Resolved addresses · "
            + ", ".join(latest.get("addresses", []))
            + " | TLS expiry · "
            + str(latest.get("tls_expiry_utc", latest.get("tls_expires", "—")))
        )
    table(
        checks,
        [
            "timestamp",
            "vantage",
            "dns_status",
            "addresses",
            "http_status",
            "available",
            "tls_status",
            "tls_expires",
            "tcp_ms",
            "tls_ms",
            "http_ms",
            "latency_ms",
            "error",
        ],
    )


def cloud(api):
    heading("Cloud infrastructure", "Read-only AWS instance status and dependency evidence")
    resources = api.get("/cloud/resources")
    if not resources:
        st.info("No cloud resources configured.")
        return
    for resource in resources:
        with st.expander(resource["name"], expanded=resource == resources[0]):
            st.caption(
                f"{resource.get('provider')} · {resource.get('region')} · {resource.get('service_id')}"
            )
            checks = api.get(f"/cloud/resources/{resource['id']}/health")
            if checks:
                latest = checks[0]
                for col, key in zip(st.columns(3), ["state", "instance_status", "system_status"]):
                    col.metric(key.replace("_", " ").title(), latest.get(key, "Unknown"))
                trend(checks, "cpu_pct", "CPU utilization (%)", key=resource["id"])
            table(checks)


def incidents(api, role):
    heading("Incident investigation", "Evidence-supported attribution and analyst workflow")
    a, b = st.columns(2)
    severity = a.selectbox("Severity", ["All", "High", "Medium", "Low"])
    state = b.selectbox(
        "Status", ["All", "Open", "Investigating", "Acknowledged", "Resolved", "False Positive"]
    )
    items = api.get(
        "/incidents",
        severity=None if severity == "All" else severity,
        status=None if state == "All" else state,
    )
    table(items, ["title", "category", "severity", "confidence", "status", "timestamp"])
    if not items:
        return
    names = {i["id"]: i["title"] for i in items}
    key = st.selectbox("Investigate incident", list(names), format_func=names.get)
    item = api.get(f"/incidents/{key}")
    st.subheader(item["title"])
    for col, label, value in zip(
        st.columns(3),
        ["Severity", "Evidence score", "Status"],
        [item["severity"], f"{item['confidence']} / 100", item["status"]],
    ):
        col.metric(label, value, border=True)
    st.caption(item["confidence_explanation"])
    st.write("Verified probe disruption: " + ("Yes" if item["verified_disruption"] else "Unconfirmed"))
    st.subheader("Evidence contributions")
    table(item["evidence"], ["category", "points", "reason", "observations"])
    st.subheader("Recommended investigation")
    for step in item["recommendations"]:
        st.markdown("- " + step)
    if role == "analyst":
        a, b = st.columns([2, 1])
        new = a.selectbox(
            "Update status",
            ["Open", "Investigating", "Acknowledged", "Resolved", "False Positive"],
            index=["Open", "Investigating", "Acknowledged", "Resolved", "False Positive"].index(
                item["status"]
            ),
        )
        if b.button("Save status", key="status", use_container_width=True):
            api.patch(f"/incidents/{key}/status", {"status": new})
            st.rerun()
        with st.form("note"):
            note = st.text_area("Investigation note")
            if st.form_submit_button("Add note") and note.strip():
                api.post(f"/incidents/{key}/notes", {"text": note})
                st.rerun()
    st.subheader("Investigation notes")
    table(item["notes"], ["timestamp", "actor", "text"])
    with st.expander("Status and evidence history"):
        table(item["status_history"])
        table(item["evidence_history"])
    st.download_button(
        "Export incident JSON",
        json.dumps(item, indent=2),
        file_name="incident-" + key + ".json",
        mime="application/json",
    )


def replay(api, role):
    heading("Incident replay", "Curated historical-style synthetic scenarios with a virtual clock")
    choices = api.get("/replay/scenarios")
    mode = st.radio(
        "Synthetic scenario mode",
        ["historical", "lab"],
        horizontal=True,
        format_func=lambda value: "Historical replay" if value == "historical" else "Synthetic lab replay",
    )
    lookup = {x["id"]: x for x in choices}
    a, b = st.columns([2, 1])
    choice = a.selectbox("Scenario", list(lookup), format_func=lambda k: lookup[k]["name"])
    speed = b.select_slider("Playback speed", options=[0.25, 0.5, 1, 2, 4, 10, 25, 100], value=4)
    st.write(lookup[choice]["description"])
    if role == "analyst" and st.button("Start replay", type="primary"):
        session = api.post("/replay/sessions", {"scenario": choice, "speed": speed, "mode": mode})
        st.session_state["replay_id"] = session["id"]
    sessions = api.get("/replay/sessions")
    if not sessions:
        return
    ids = [s["id"] for s in sessions]
    selected = st.selectbox(
        "Replay session",
        ids,
        index=ids.index(st.session_state["replay_id"]) if st.session_state.get("replay_id") in ids else 0,
        format_func=lambda k: next(
            s["scenario"] + " · " + s["state"] + " · " + k[:8] for s in sessions if s["id"] == k
        ),
    )

    @st.fragment(run_every=1)
    def player():
        session = api.get(f"/replay/sessions/{selected}")
        st.progress(
            session["position"] / max(session["total"], 1),
            text=f"{session['position']} / {session['total']} observations · {session['state']}",
        )
        st.caption(f"Virtual event clock {session['virtual_time']} · {session['speed']}×")
        if role == "analyst":
            cols = st.columns(5)
            for col, action in zip(cols, ["pause", "resume", "stop", "reset"]):
                if col.button(action.title(), key=action):
                    api.post(f"/replay/sessions/{selected}/{action}")
                    st.rerun(scope="fragment")
            if cols[4].button("Set speed"):
                api.post(f"/replay/sessions/{selected}/speed", {"speed": speed})
                st.rerun(scope="fragment")
        from dashboard.api_client import Client

        scoped = Client(api.token, session["scope"])
        incidents = scoped.get("/incidents")
        st.write("Expected classification: " + str(session["expected"] or "Normal operation"))
        st.write("Detected classification: " + str(incidents[0]["category"] if incidents else "No incident"))
        table(incidents, ["title", "severity", "confidence", "status"])
        table(scoped.get("/bgp/events"), ["timestamp", "event_type", "prefix", "origin", "path"])
        if st.button("Inspect replay in dashboard"):
            st.session_state["pending_scope"] = session["scope"]
            st.rerun()

    player()


def reports(api):
    heading("Reports", "Export incident evidence and inspect reproducible evaluation")
    rows = api.get("/reports/incidents", limit=500)
    table(rows, ["title", "category", "severity", "confidence", "status", "timestamp"])

    def safe(value):
        s = str(value or "")
        return "'" + s if s.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else s

    buffer = io.StringIO()
    fields = ["id", "title", "category", "severity", "confidence", "status", "timestamp"]
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: safe(row.get(k)) for k in fields})
    a, b = st.columns(2)
    a.download_button("Download CSV", buffer.getvalue(), "incidents.csv", "text/csv")
    b.download_button("Download JSON", json.dumps(rows, indent=2), "incidents.json", "application/json")
    st.subheader("Synthetic detection evaluation")
    evaluation = api.get("/reports/evaluation")
    if "metrics" in evaluation:
        data = pd.DataFrame(evaluation["metrics"]).T.reset_index(names="Approach")
        table(data.to_dict("records"))
        fig = px.bar(
            data,
            x="Approach",
            y=["precision", "recall", "f1"],
            barmode="group",
            color_discrete_sequence=["#2859C5", "#7955AE", "#188263"],
        )
        st.plotly_chart(style(fig), use_container_width=True)
        with st.expander("Scenario outcomes"):
            table(evaluation["outcomes"])
    else:
        st.info(evaluation.get("detail", "Evaluation unavailable"))


def settings_page(api, role):
    heading("Settings", "Authorized targets, thresholds and monitoring source availability")
    config = api.get("/settings")
    for k, v in config.items():
        if k not in {"services", "prefixes"}:
            st.write(f"**{k.replace('_', ' ').title()}** · {v}")
    st.subheader("Monitored service definitions")
    table(config["services"], ["id", "name", "url", "enabled", "health", "source"])
    if role == "analyst" and api.scope == "live" and config["services"]:
        names = {service["id"]: service["name"] for service in config["services"]}
        selected_service = st.selectbox("Manage approved monitor", list(names), format_func=names.get)
        a, b = st.columns(2)
        if a.button("Resume monitor"):
            api.patch(f"/settings/services/{selected_service}", {"enabled": True})
            st.rerun()
        if b.button("Pause monitor"):
            api.patch(f"/settings/services/{selected_service}", {"enabled": False})
            st.rerun()
    st.subheader("Routing baselines")
    table(config["prefixes"], ["prefix", "origins", "enabled"])
    if role == "analyst" and api.scope == "live":
        with st.form("public-prefix"):
            prefix = st.text_input("Public CIDR prefix", placeholder="8.8.8.0/24")
            origin_text = st.text_input(
                "Expected origin ASNs (optional, comma-separated)", placeholder="13335"
            )
            enabled = st.checkbox("Enable monitoring", value=True)
            if st.form_submit_button("Save public prefix"):
                try:
                    origins = [int(value.strip()) for value in origin_text.split(",") if value.strip()]
                    api.post("/settings/prefixes", {"prefix": prefix, "origins": origins, "enabled": enabled})
                    st.rerun()
                except ValueError:
                    st.error("Enter comma-separated integer ASNs.")
    if role == "analyst" and api.scope == "live" and config["prefixes"]:
        baselines = {p["prefix"]: p for p in config["prefixes"]}
        selected = st.selectbox("Configured prefix", list(baselines))
        with st.form("origin-baseline"):
            text = st.text_input(
                "Authorized origins (comma-separated)",
                value=", ".join(map(str, baselines[selected]["origins"])),
            )
            enabled = st.checkbox("Active subscription", value=baselines[selected].get("enabled", True))
            if st.form_submit_button("Save authorized origins"):
                try:
                    origins = [int(value.strip()) for value in text.split(",") if value.strip()]
                except ValueError:
                    st.error("Enter comma-separated integer ASNs.")
                else:
                    api.post(
                        "/settings/prefixes", {"prefix": selected, "origins": origins, "enabled": enabled}
                    )
                    st.rerun()
    st.subheader("Source health")
    table(api.get("/sources/status"))


def network_lab(api, role):
    heading("Network laboratory", "Test incident detection and recovery against the local HTTP service.")
    from dashboard.api_client import Client

    lab = Client(api.token, "lab")
    state = lab.get("/lab/state")
    if not state.get("enabled"):
        st.info(state["detail"])
        return
    if role == "analyst":
        fault_labels = {
            "healthy": "Restore healthy",
            "http_503": "HTTP 503 outage",
            "latency": "High latency",
            "disconnect": "Connection failure",
        }
        with st.form("set-lab-fault"):
            st.subheader("Test configuration")
            scenario, timing = st.columns(2)
            fault = scenario.selectbox("Controlled fault", list(fault_labels), format_func=fault_labels.get)
            duration = timing.select_slider("Fault duration (seconds)", [15, 30, 60, 120, 300], value=60)
            if st.form_submit_button("Apply fault", type="primary", icon=":material/play_arrow:"):
                lab.post("/lab/fault", {"fault": fault, "duration": duration})
                st.rerun()

    @st.fragment(run_every=4)
    def telemetry():
        state = lab.get("/lab/state")
        active_fault = {"healthy": "Healthy", "http_503": "HTTP 503 outage", "latency": "High latency",
                        "disconnect": "Connection failure"}.get(state["fault"], state["fault"])
        st.subheader("Test results")
        st.caption(f"Current condition · {active_fault}")
        if state.get("expires_at"):
            st.caption("Automatic restore · " + format_time(state["expires_at"]))
        if state.get("service"):
            overview, incidents = st.columns([1, 1.6])
            with overview.container(border=True, key="panel_lab_service"):
                service_card(state["service"])
            with incidents.container(border=True, key="panel_lab_incidents"):
                st.subheader("Correlated lab incidents")
                table(lab.get("/incidents"), ["title", "severity", "confidence", "status", "timestamp"], height=180)
            history = lab.get("/services/lab-http/health", limit=100)
            trend(history, "latency_ms", "Measured loopback latency (ms)")
            table(
                history, ["timestamp", "fault", "http_status", "available", "latency_ms", "error"], height=300
            )
        else:
            st.info("Waiting for the first laboratory service observation.")
        if st.button("Open laboratory scope"):
            st.session_state["pending_scope"] = "lab"
            st.rerun()

    telemetry()
