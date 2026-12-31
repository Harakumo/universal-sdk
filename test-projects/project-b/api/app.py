"""Project B backend: a FastAPI service that summarizes data with pandas."""
import pandas as pd
from fastapi import FastAPI

app = FastAPI()

SALES = pd.DataFrame(
    {"region": ["east", "west", "east", "north"], "amount": [120.0, 80.5, 99.5, 42.0]}
)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/summary")
def summary():
    totals = SALES.groupby("region")["amount"].sum().round(2)
    return {"total": float(SALES["amount"].sum()), "by_region": totals.to_dict()}
