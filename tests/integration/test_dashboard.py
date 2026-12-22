from streamlit.testing.v1 import AppTest

from backend.config import ROOT
from dashboard.api_client import Client


def test_all_dashboard_pages(client, monkeypatch):
    def call(self, method, route, data=None, **params):
        response = client.request(
            method,
            "/api/v1" + route,
            headers={"Authorization": "Bearer test-analyst"},
            params={"scope": self.scope, **{k: v for k, v in params.items() if v is not None}},
            json=data,
        )
        assert response.status_code < 400, (route, response.status_code, response.text)
        return response.json()

    monkeypatch.setattr(Client, "call", call)
    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=15).run()
    assert not app.exception
    assert app.title[0].value == "Command center"
    for page in list(app.radio[0].options):
        app.radio[0].set_value(page).run()
        assert not app.exception, page
        assert not app.error, page
