"""A signature must match what the code uses, not merely which package it imports."""

from repo_forensics.analyze import run

from .conftest import write_repo


def analyze(tmp_path, files):
    base = {"pyproject.toml": '[project]\nname = "p"\nversion = "0"\ndependencies = ["boto3", "django"]\n', "p/__init__.py": ""}
    report = run(str(write_repo(tmp_path / "r", {**base, **files})), tmp_path / "o")
    return {s["signature"]: s["usage_level"] for s in report["signals"]}


def test_boto3_is_attributed_by_service(tmp_path):
    levels = analyze(tmp_path, {"p/llm.py": "import boto3\nc = boto3.client('bedrock-runtime')\n"})
    assert levels.get("aws-model-inference") == "CALLED"
    assert "s3" not in levels      # neither the import nor the declared package shows object storage


def test_boto3_s3_client_is_object_storage(tmp_path):
    levels = analyze(tmp_path, {"p/files.py": "import boto3\ns = boto3.Session()\nc = s.client('s3')\n"})
    assert levels.get("s3") == "CALLED" and "aws-model-inference" not in levels


def test_catching_driver_errors_is_not_using_a_database(tmp_path):
    levels = analyze(tmp_path, {"p/cache.py": "import sqlite3\nERRORS = (sqlite3.OperationalError,)\n"})
    assert "sqlite3" not in levels


def test_django_models_are_a_relational_store(tmp_path):
    levels = analyze(tmp_path, {"p/models.py": "from django.db import models\nname = models.CharField()\n"})
    assert levels.get("django-orm") == "CALLED"
