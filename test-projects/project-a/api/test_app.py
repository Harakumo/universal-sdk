from fastapi.testclient import TestClient

from api.app import app

client = TestClient(app)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_stats():
    body = client.get("/stats", params={"values": "2,4,6"}).json()
    assert body["count"] == 3 and body["mean"] == 4.0
