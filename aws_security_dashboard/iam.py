
import boto3


session = boto3.Session(profile_name="fastapi-lab")
iam = session.client("iam")


def get_iam_users():
    response = iam.list_users()

    users = []

    for user in response["Users"]:
        users.append({
            "username": user["UserName"],
            "user_id": user["UserId"],
            "created_date": user["CreateDate"]
        })

    return {
        "total_users": len(users),
        "users": users
    }
