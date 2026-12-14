from fastapi import FastAPI

app = FastAPI()


@app.get("/")
def home():
    return {
        "message": "Welcome to Employee Management API"
    }


@app.get("/employees")
def get_employees():

    employees = [
        {"id": 101, "name": "Amit", "department": "IT"},
        {"id": 102, "name": "Rahul", "department": "HR"},
        {"id": 103, "name": "Priya", "department": "Finance"},
        {"id": 104, "name": "Priyansh", "department": "Finance"}
    ]

    return {
        "total_employees": len(employees),
        "employees": employees
    }