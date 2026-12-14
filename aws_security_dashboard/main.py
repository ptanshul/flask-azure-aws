
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from .iam import get_iam_users
from .ec2 import get_ec2_instances

app = FastAPI(
    title="AWS Security Dashboard",
    version="1.0"
)


@app.get("/", response_class=HTMLResponse)
def home():

    return """
    <html>
    <head>
        <title>AWS Security Dashboard</title>
        <style>
            body {
                font-family: Arial;
                background: #f1f5f9;
                padding: 40px;
            }

            .container {
                display: flex;
                gap: 20px;
            }

            .card {
                background: white;
                padding: 30px;
                border-radius: 12px;
                width: 180px;
                text-align: center;
                box-shadow: 0 2px 8px #ccc;
            }

            button {
                background: #2563eb;
                color: white;
                border: none;
                padding: 12px 24px;
                border-radius: 6px;
                cursor: pointer;
            }
        </style>
    </head>

    <body>
        <h1>AWS Security Dashboard</h1>
        <p>Select an AWS service</p>

        <div class="container">

            <div class="card">
                <h2>IAM</h2>
                <p>Manage IAM users</p>
                <a href="/iam">
                    <button>Open IAM</button>
                </a>
            </div>

            <div class="card">
                <h2>EC2</h2>
                <p>View instances</p>
                <button disabled>Coming Soon</button>
            </div>

            <div class="card">
                <h2>S3</h2>
                <p>View buckets</p>
                <button disabled>Coming Soon</button>
            </div>

        </div>
    </body>
    </html>
    """


@app.get("/iam")
def iam_page():
    return get_iam_users()

@app.get("/aws/ec2")
def ec2_page():
    return get_ec2_instances()
