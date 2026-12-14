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
iam_users = [
    {"username": "admin", "status": "Active"},
    {"username": "developer", "status": "Active"},
    {"username": "tester", "status": "Inactive"}
]


@app.get("/users")
def get_users(status: str, username: str | None = None):

    filtered_users = []

    for user in iam_users:

        if user["status"].lower() == status.lower():

            if username is None or user["username"].lower() == username.lower():
                filtered_users.append(user)

    return {
        "requested_status": status,
        "requested_username": username,
        "users": filtered_users
    }