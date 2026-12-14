from fastapi import FastAPI, HTTPException

app = FastAPI()

@app.get("/")
def home():
    return {
        "message": "Welcome to AWS Security Dashboard"
    }

@app.get("/health")
def health():
    return {
        "application": "AWS Security Dashboard",
        "status": "Healthy"
    }
@app.get("/security")
def security():
    return {
        "application": "AWS secure secure Security Dashboard",
        "status": "secure and Healthy"
    }
# Simulated AWS IAM users
iam_users = ["admin", "developer"]

@app.get("/iam-users/{username}")
def get_iam_user(username: str):

    if username not in iam_users:
        raise HTTPException(
            status_code=404,
            detail="IAM user not found"
        )

    return {
        "username": username,
        "service": "AWS IAM",
        "status": "Active"
    }