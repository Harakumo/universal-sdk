"""Project A backend: a tiny FastAPI service that uses numpy."""
import numpy as np
from fastapi import FastAPI

app = FastAPI()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/stats")
def stats(values: str = "1,2,3,4"):
    arr = np.array([float(v) for v in values.split(",")])
    return {"count": int(arr.size), "mean": float(arr.mean()), "std": float(arr.std())}
