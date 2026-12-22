import httpx

from backend.config import settings


class APIError(Exception):
    pass


class Client:
    def __init__(self, token, scope="demo"):
        self.token = token
        self.scope = scope

    def call(self, method, route, data=None, **params):
        try:
            response = httpx.request(
                method,
                settings.api_url.rstrip("/") + "/api/v1" + route,
                headers={"Authorization": f"Bearer {self.token}"},
                params={"scope": self.scope, **{k: v for k, v in params.items() if v is not None}},
                json=data,
                timeout=10,
                trust_env=False,
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as error:
            try:
                detail = error.response.json().get("detail", "Request failed")
            except (ValueError, AttributeError):
                detail = "Request failed"
            raise APIError(f"API returned {error.response.status_code}: {detail}") from None
        except httpx.RequestError:
            raise APIError("Backend unavailable. Start the API on port 8000.") from None

    def get(self, route, **params):
        return self.call("GET", route, **params)

    def post(self, route, data=None):
        return self.call("POST", route, data)

    def patch(self, route, data):
        return self.call("PATCH", route, data)
