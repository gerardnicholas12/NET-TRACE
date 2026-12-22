import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import streamlit as st

from backend.config import settings
from dashboard.api_client import APIError, Client
from dashboard.components.ui import brand, scope_indicator
from dashboard.views import pages

st.set_page_config(
    page_title="NET-TRACE | Network Security Intelligence",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)
css = (Path(__file__).parent / "assets" / "theme.css").read_text(encoding="utf-8")
st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)

nav = {
    "Command Center": pages.command,
    "BGP Monitor": pages.bgp,
    "Network Graph": pages.graph_page,
    "RPKI Security": pages.rpki,
    "Service Health": pages.services,
    "Cloud Infrastructure": pages.cloud,
    "Incident Investigation": pages.incidents,
    "Incident Replay": pages.replay,
    "Network Laboratory": pages.network_lab,
    "Reports": pages.reports,
    "Settings": pages.settings_page,
}


def scope_label(value):
    if value.startswith("replay:"):
        return "Historical · " + value[7:15]
    if value.startswith("lab:"):
        return "Synthetic lab · " + value[4:12]
    return {
        "live": "Live monitoring",
        "demo": "Demo fixtures",
        "lab": "Local network lab",
        "lab-frr": "Local FRRouting lab",
    }[value]


if "nav" not in st.session_state and st.query_params.get("page") == "lab":
    st.session_state["nav"] = "Network Laboratory"


def open_lab():
    st.session_state["nav"] = "Network Laboratory"


with st.sidebar:
    brand()
    st.caption("WORKSPACE")
    page = st.radio("Navigation", list(nav), label_visibility="collapsed", key="nav")
    st.divider()
    with st.expander("Connection settings"):
        token = st.text_input("API token", type="password", placeholder="Local credentials configured")
    preferred = "demo" if settings.mode == "historical" else settings.mode
    api = Client(token or settings.analyst_token, preferred)
    try:
        sessions = api.get("/replay/sessions")
        scope_options = ["live", "demo", "lab", "lab-frr"] + [s["scope"] for s in sessions]
        pending = st.session_state.pop("pending_scope", None)
        if pending in scope_options:
            st.session_state["data_scope"] = pending
        elif st.session_state.get("data_scope") not in scope_options:
            st.session_state["data_scope"] = preferred
        scope = st.selectbox("Data scope", scope_options, format_func=scope_label, key="data_scope")
        api.scope = scope
        identity = api.get("/me")
        auto_refresh = st.toggle(
            "Auto-refresh",
            value=True,
            help="Refresh live and local laboratory observations every 15 seconds.",
        )
        st.caption(f"API connected · {identity['role'].title()}")
    except APIError as error:
        st.error(str(error))
        st.stop()

scope_indicator(
    "lab" if page == "Network Laboratory" else "scenario-player" if page == "Incident Replay" else scope
)
read_only = {
    "Command Center",
    "BGP Monitor",
    "Network Graph",
    "RPKI Security",
    "Service Health",
    "Cloud Infrastructure",
}

if page == "Command Center":
    title, action = st.columns([3, 2], vertical_alignment="center")
    with title:
        pages.heading("Command center", "Network routing, service availability and incident evidence")
    action.button("Open incident detection test", on_click=open_lab, icon=":material/science:")


def render():
    try:
        if page in {"Incident Investigation", "Incident Replay", "Network Laboratory", "Settings"}:
            nav[page](api, identity["role"])
        else:
            nav[page](api)
    except APIError as error:
        st.error(str(error))


if scope in {"live", "lab"} and auto_refresh and page in read_only:
    st.fragment(render, run_every=15)()
else:
    render()
