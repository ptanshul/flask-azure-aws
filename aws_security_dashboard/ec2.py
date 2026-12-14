
import boto3

# Connect to AWS EC2
session = boto3.Session(profile_name="fastapi-lab")
ec2 = session.client("ec2")


def get_ec2_instances():

    response = ec2.describe_instances()

    instances = []

    for reservation in response["Reservations"]:
        for instance in reservation["Instances"]:

            instances.append({
                "instance_id": instance["InstanceId"],
                "instance_type": instance["InstanceType"],
                "state": instance["State"]["Name"],
                "private_ip": instance.get("PrivateIpAddress", "N/A")
            })

    return {
        "total_instances": len(instances),
        "instances": instances
    }
