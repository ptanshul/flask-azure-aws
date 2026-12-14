
from fastapi import FastAPI
from .iam import get_iam_users

app = FastAPI(
    title="AWS Security Dashboard",
    description="AWS IAM Security Monitoring API",
    version="1.0"
)


@app.get("/")
def home():
    return {"message": "Welcome to AWS Security Dashboard"}


@app.get("/aws/iam-users")
def list_iam_users():
    return get_iam_users()
