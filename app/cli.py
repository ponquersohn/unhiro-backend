import subprocess
import sys


def serve():
    subprocess.run(
        ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"],
        check=True,
    )


def worker():
    subprocess.run(
        [
            "celery",
            "-A",
            "app.workers.worker_config",
            "worker",
            "--loglevel=info",
            "-Q",
            "high_priority,default,low_priority",
        ],
        check=True,
    )
