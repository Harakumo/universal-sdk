"""AI app backend: a FastAPI service that runs a small PyTorch model."""
import torch
from fastapi import FastAPI

app = FastAPI()
torch.manual_seed(0)
model = torch.nn.Sequential(torch.nn.Linear(4, 8), torch.nn.ReLU(), torch.nn.Linear(8, 1))


@app.get("/health")
def health():
    return {"status": "ok", "torch": torch.__version__}


@app.get("/predict")
def predict(values: str = "1,2,3,4"):
    x = torch.tensor([[float(v) for v in values.split(",")]])
    with torch.no_grad():
        y = model(x)
    return {"input": x.tolist()[0], "output": round(float(y.item()), 6)}
