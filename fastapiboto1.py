import boto3

session = boto3.Session()

print("Selected profile:", session.profile_name)
print("Selected region:", session.region_name)

sts = session.client("sts")

identity = sts.get_caller_identity()

print("AWS Account:", identity["Account"])
print("AWS ARN:", identity["Arn"])