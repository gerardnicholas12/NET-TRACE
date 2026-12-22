from dashboard.components import charts


def test_live_chart_handles_mixed_iso_timestamp_precision(monkeypatch):
    rendered = []
    monkeypatch.setattr(charts.st, "plotly_chart", lambda figure, **_: rendered.append(figure))
    charts.activity(
        [
            {"timestamp": "2026-12-22T09:52:01.120000+00:00", "event_type": "announcement"},
            {"timestamp": "2026-12-22T09:52:02+00:00", "event_type": "withdrawal"},
        ],
        live=True,
    )
    assert len(rendered) == 1
    assert sum(rendered[0].data[0].y) == 1
    assert sum(rendered[0].data[1].y) == 1
