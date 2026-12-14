from fastapi import FastAPI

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
@app.get("/iam-users/{username}")
def get_iam_user(username: str):
    return {
        "username": username,
        "service": "AWS IAM",
        "status": "Active"
    }