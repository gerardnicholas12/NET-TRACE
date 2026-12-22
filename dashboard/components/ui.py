from html import escape

import streamlit as st

from backend.database import parse_time


def format_time(value):
    if not value:
        return "—"
    try:
        return parse_time(value).strftime("%d %b %Y · %H:%M:%S UTC")
    except (ValueError, TypeError):
        return str(value)


def tone(value):
    normalized = str(value).lower()
    if normalized in {
        "healthy",
        "available",
        "running",
        "valid",
        "streaming",
        "connected",
        "fixture ready",
        "ok",
        "completed",
    }:
        return "healthy"
    if normalized in {"high", "invalid", "degraded", "gap", "failed", "fault injected"}:
        return "danger"
    if normalized in {"partial", "medium", "stale", "investigating", "open", "connecting", "not found"}:
        return "warning"
    if normalized in {"acknowledged", "resolved", "observed", "live"}:
        return "info"
    return ""


def badge(value):
    color = tone(value)
    return f'<span class="nt-badge {color}"><i class="nt-dot {color}"></i>{escape(str(value))}</span>'


def brand():
    st.markdown(
        '<div class="nt-brand"><span class="nt-logo">◈</span><div>'
        '<div class="nt-brandname">NET-TRACE</div>'
        '<div class="nt-branddesc">Network Security Intelligence</div></div></div>',
        unsafe_allow_html=True,
    )


def scope_indicator(scope):
    if scope == "live":
        label, color = "LIVE DATA", "live"
    elif scope == "lab":
        label, color = "LOCAL NETWORK LAB · REAL HTTP", "info"
    elif scope == "lab-frr":
        label, color = "ISOLATED FRROUTING LAB · LOCAL RIB", "info"
    elif scope == "scenario-player":
        label, color = "SYNTHETIC SCENARIO PLAYBACK", "warning"
    elif scope.startswith("replay:"):
        label, color = "HISTORICAL REPLAY · SYNTHETIC", "warning"
    elif scope.startswith("lab:"):
        label, color = "SYNTHETIC LAB REPLAY", "warning"
    else:
        label, color = "DEMO · SYNTHETIC DATA", "warning"
    st.markdown(f'<div class="nt-scope"><i class="nt-dot {color}"></i>{label}</div>', unsafe_allow_html=True)


def service_card(service):
    last = service.get("latest") or {}
    state = service["health"]
    response = last.get("http_status")
    latency = last.get("latency_ms")
    latency_text = f"{latency:,.0f} ms" if isinstance(latency, (int, float)) else "—"
    st.markdown(
        f'<div class="nt-service"><span class="nt-service-name">{escape(service["name"])}</span>{badge(state)}</div>'
        f'<div class="nt-secondary">{escape(service["host"])}</div>'
        f'<div class="nt-service-meta"><span>HTTP <strong>{escape(str(response or "—"))}</strong></span>'
        f"<span>Latency <strong>{latency_text}</strong></span>"
        f"<span>DNS <strong>{escape(str(last.get('dns_status', '—')))}</strong></span></div>",
        unsafe_allow_html=True,
    )
    if last:
        st.caption("Last probe · " + format_time(last.get("timestamp")))
    if state == "Degraded":
        failures = sum(check.get("available") is False for check in service.get("vantage_health", []))
        if failures:
            st.caption(f"{failures} failing monitoring vantage(s)")


def source_rows(sources):
    if not sources:
        st.info("No source observations have been received.")
    for source in sources:
        label = source.get("name", source["id"])
        st.markdown(
            f'<div class="nt-source"><span class="nt-sourcename">{escape(label)}</span>{badge(source["status"])}</div>',
            unsafe_allow_html=True,
        )
        if source.get("detail"):
            st.caption(source["detail"])
