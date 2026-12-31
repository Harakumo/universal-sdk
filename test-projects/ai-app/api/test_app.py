from fastapi.testclient import TestClient

from api.app import app

client = TestClient(app)


def test_health():
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["torch"]


def test_predict_is_deterministic():
    first = client.get("/predict", params={"values": "1,2,3,4"}).json()
    second = client.get("/predict", params={"values": "1,2,3,4"}).json()
    assert first == second and len(first["input"]) == 4
