
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

# 1. Create FastAPI application
app = FastAPI()

# 2. Simulated IAM database
iam_users = [
    {"username": "admin", "status": "Active"},
    {"username": "developer", "status": "Active"},
    {"username": "tester", "status": "Inactive"}
]

# 3. Define request data structure
class User(BaseModel):
    username: str
    status: str

# 4. GET API
@app.get("/users")
def get_users(status: str, username: str | None = None):

    filtered_users = []

    for user in iam_users:
        if user["status"].lower() == status.lower():
            if username is None or user["username"].lower() == username.lower():
                filtered_users.append(user)

    return {"users": filtered_users}

# 5. POST API
@app.post("/users")
def create_user(user: User):

    iam_users.append({
        "username": user.username,
        "status": user.status
    })

    return {
        "message": "User created successfully",
        "user": user
    }
