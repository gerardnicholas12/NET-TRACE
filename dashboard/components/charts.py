import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

COLORS = {
    "Autonomous System": "#2859C5",
    "IP Prefix": "#7955AE",
    "DNS Name": "#148678",
    "IP Address": "#387DA9",
    "Application": "#188263",
    "API Service": "#188263",
    "Cloud Resource": "#B46D13",
    "Monitoring Vantage": "#738299",
    "Network Incident": "#C84E62",
}
PALETTE = ["#2859C5", "#7955AE", "#188263", "#B46D13", "#C84E62"]


def style(fig, height=330):
    fig.update_layout(
        template="plotly_white",
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        font={"color": "#42536B", "family": "Arial", "size": 12},
        margin=dict(l=24, r=20, t=24, b=24),
        height=height,
        legend=dict(orientation="h", y=-0.15, x=0),
        hoverlabel=dict(bgcolor="#182D43", font_color="#EEF7FF"),
        xaxis=dict(gridcolor="#E4E9F0", zeroline=False),
        yaxis=dict(gridcolor="#E4E9F0", zeroline=False),
    )
    return fig


def table(rows, columns=None, height=None):
    if not rows:
        st.info("No observations available in this scope.")
        return
    frame = pd.DataFrame(rows)
    if columns:
        frame = frame[[c for c in columns if c in frame.columns]]
    st.dataframe(frame, hide_index=True, width="stretch", height=height or min(390, 40 + 36 * len(frame)))


def activity(events, live=False):
    if not events:
        st.info("No BGP update messages captured in the selected scope.")
        return
    df = pd.DataFrame(events)
    df["time"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601", errors="coerce").dt.floor(
        "1min" if live else "5s"
    )
    df = df.dropna(subset=["time"])
    if df.empty:
        st.info("The selected updates have no parseable observation timestamps.")
        return
    grouped = df.groupby(["time", "event_type"]).size().reset_index(name="Updates")
    timeline = pd.date_range(grouped["time"].min(), grouped["time"].max(), freq="1min" if live else "5s")
    if len(timeline) <= 360:
        fig = go.Figure()
        for label, color in [("announcement", "#2859C5"), ("withdrawal", "#C84E62")]:
            data = grouped[grouped["event_type"] == label].set_index("time")["Updates"]
            values = data.reindex(timeline, fill_value=0)
            fig.add_bar(x=timeline, y=values, name=label.title(), marker_color=color)
    else:
        fig = px.bar(
            grouped,
            x="time",
            y="Updates",
            color="event_type",
            color_discrete_map={"announcement": "#2859C5", "withdrawal": "#C84E62"},
        )
    fig.update_layout(barmode="stack", yaxis_title="Updates", xaxis_title=None)
    st.plotly_chart(style(fig), width="stretch", key="bgp-activity")


def chart_donut(counts, key, colors, height=300):
    if not any(counts.values()):
        st.caption("No observations in this scope")
        return
    fig = go.Figure(
        go.Pie(
            labels=list(counts),
            values=list(counts.values()),
            hole=0.75,
            marker_colors=[colors.get(label, "#738299") for label in counts],
            textinfo="none",
            sort=False,
            hovertemplate="%{label}: %{value}<extra></extra>",
        )
    )
    fig.add_annotation(
        text=f"<b>{sum(counts.values()):,}</b>",
        x=0.5,
        y=0.5,
        showarrow=False,
        font=dict(size=24, color="#172D4C"),
    )
    st.plotly_chart(style(fig, height), width="stretch", key=key)


def visibility_chart(items):
    if not items:
        st.info("Waiting for collector route-state observations.")
        return
    data = pd.DataFrame(items).sort_values("peers", ascending=False).head(12)
    data["Route / origin"] = (
        data["prefix"]
        + " · "
        + data["origin"].map(lambda value: f"AS{int(value)}" if pd.notna(value) else "Unknown")
    )
    fig = px.bar(
        data,
        x="peers",
        y="Route / origin",
        orientation="h",
        color_discrete_sequence=["#2859C5"],
        hover_data=["collectors"],
    )
    fig.update_layout(
        yaxis=dict(autorange="reversed"),
        xaxis_title="Observed peer routes",
        yaxis_title=None,
        margin=dict(l=22, r=14, t=10, b=20),
    )
    st.plotly_chart(style(fig, 370), width="stretch", key="visibility")


def trend(rows, field, label, key=None):
    df = pd.DataFrame(rows)
    if df.empty or field not in df or not df[field].notna().any():
        st.caption(f"{label} unavailable")
        return
    df = df.sort_values("timestamp")
    fig = px.line(
        df,
        x="timestamp",
        y=field,
        markers=True,
        color_discrete_sequence=["#2859C5"],
        labels={field: label, "timestamp": "UTC"},
    )
    fig.update_traces(line=dict(width=2.5), marker=dict(size=6))
    fig.update_layout(xaxis_title=None)
    st.plotly_chart(style(fig, 260), width="stretch", key=key or field)


def network(graph, types, focus, radius=2):
    visible = {n["id"]: n for n in graph["nodes"] if n["type"] in types}
    g = nx.DiGraph()
    g.add_nodes_from(visible)
    g.add_edges_from(
        (e["source_id"], e["target_id"])
        for e in graph["edges"]
        if e["source_id"] in visible and e["target_id"] in visible
    )
    if not visible:
        st.info("No nodes match the filter.")
        return
    total = len(g)
    if focus in g:
        g = g.subgraph(nx.ego_graph(g.to_undirected(), focus, radius=radius).nodes).copy()
    if len(g) > 140:
        service_types = {
            "Application",
            "API Service",
            "DNS Name",
            "IP Address",
            "Cloud Resource",
            "Monitoring Vantage",
            "Network Incident",
        }
        selected = sorted(
            g.nodes, key=lambda n: (n != focus, visible[n]["type"] not in service_types, -g.degree(n), n)
        )[:140]
        g = g.subgraph(selected).copy()
    if total != len(g):
        st.caption(f"Showing {len(g):,} of {total:,} nodes. Select a node to inspect its neighborhood.")
    pos = nx.spring_layout(g, seed=19, k=1.35 / max(len(g), 1) ** 0.25, iterations=65)
    x, y = [], []
    for a, b in g.edges():
        x.extend([pos[a][0], pos[b][0], None])
        y.extend([pos[a][1], pos[b][1], None])
    fig = go.Figure(
        go.Scatter(
            x=x, y=y, mode="lines", line=dict(width=1, color="#A8B8CA"), hoverinfo="skip", showlegend=False
        )
    )
    for kind in types:
        nodes = [n for n in g if visible[n]["type"] == kind]
        if not nodes:
            continue
        labels = [visible[n]["label"] if len(g) < 45 or n == focus else "" for n in nodes]
        fig.add_trace(
            go.Scatter(
                x=[pos[n][0] for n in nodes],
                y=[pos[n][1] for n in nodes],
                mode="markers+text",
                text=labels,
                textposition="top center",
                textfont=dict(size=10),
                name=kind,
                customdata=[visible[n]["label"] for n in nodes],
                hovertemplate="%{customdata}<extra>" + kind + "</extra>",
                marker={
                    "size": [22 if n == focus else 12 for n in nodes],
                    "color": [
                        "#FFFFFF"
                        if n == focus
                        else "#C84E62"
                        if visible[n].get("anomalous") or visible[n].get("potentially_affected")
                        else COLORS.get(kind, "#738299")
                        for n in nodes
                    ],
                    "line": {"width": 1, "color": "#0A1020"},
                },
            )
        )
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    st.plotly_chart(style(fig, 570), width="stretch", key="dependency-graph")
