
from fastapi import FastAPI

app = FastAPI()

# Shared employee storage
employees = []


# POST API - Add employee
@app.post("/employees")
def add_employee():
    employees.append({
        "id": 103,
        "name": "Priya"
    })

    return {
        "message": "Employee added successfully"
    }


# GET API - Fetch employees
@app.get("/employees")
def get_employees():
    return employees
