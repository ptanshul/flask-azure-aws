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