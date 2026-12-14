import boto3

session = boto3.Session()

iam = session.client("iam")

response = iam.list_users()

for user in response["Users"]:
    print("Username:", user["UserName"])
    print("User ID:", user["UserId"])
    print("Created:", user["CreateDate"])
    print("-" * 30)