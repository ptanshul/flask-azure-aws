from fastapi import FastAPI

app = FastAPI()

@app.get("/")
def home():
    return {"message": "Welcome to FastAPI"}

@app.get("/user/{username}")
def get_user(username: str):
    return {
        "username": username,
        "status": "Active"
    }