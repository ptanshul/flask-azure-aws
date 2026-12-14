
from fastapi import FastAPI
import boto3

app = FastAPI(
    title="AWS Security Dashboard",
    description="AWS IAM Security Monitoring API",
    version="1.0"
)

# Create AWS IAM client using fastapi-lab profile
session = boto3.Session(profile_name="fastapi-lab")
iam = session.client("iam")


@app.get("/")
def home():
    return {
        "message": "Welcome to AWS Security Dashboard"
    }


@app.get("/aws/iam-users")
def get_iam_users():

    response = iam.list_users()

    users = []

    for user in response["Users"]:
        users.append({
            "username": user["UserName"],
            "user_id": user["UserId"],
            "created_date": user["CreateDate"]
        })

    return {
        "total_users": len(users),
        "users": users
    }
