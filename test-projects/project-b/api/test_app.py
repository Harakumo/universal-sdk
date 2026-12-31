from fastapi.testclient import TestClient

from api.app import app

client = TestClient(app)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_summary():
    body = client.get("/summary").json()
    assert body["total"] == 342.0
    assert body["by_region"]["east"] == 219.5
