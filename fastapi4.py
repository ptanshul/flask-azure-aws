from pydantic import BaseModel
from fastapi import FastAPI

app = FastAPI()

class User(BaseModel):
    username: str
    status: str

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