import boto3

session = boto3.Session()

iam = session.client("iam")

response = iam.list_users()

print(response["Users"])