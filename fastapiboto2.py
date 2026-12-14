import boto3

session = boto3.Session(profile_name="fastapi-lab")

iam = session.client("iam")

response = iam.list_users()

for user in response["Users"]:
    print("Username:", user["UserName"])
    print("User ID:", user["UserId"])
    print("Created:", user["CreateDate"])
    print("-" * 30)