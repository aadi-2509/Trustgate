import secrets
import string
import tempfile

from pathlib import Path


def main():

    root = Path(
        tempfile.mkdtemp(
            prefix="trustgate-demo-"
        )
    )

    alphabet = string.ascii_letters + string.digits

    fake_token = "ghp_" + "".join(
        secrets.choice(alphabet)
        for _ in range(36)
    )

    (root / "requirements.txt").write_text(
        "requests==2.31.0\n",
        encoding="utf-8",
    )

    (root / "app.py").write_text(
        "def calculate(user_input):\n"
        "    return eval(user_input)\n",
        encoding="utf-8",
    )

    (root / "config.py").write_text(
        f'GITHUB_TOKEN = "{fake_token}"\n',
        encoding="utf-8",
    )

    infrastructure = root / "infrastructure"
    infrastructure.mkdir()

    (infrastructure / "main.tf").write_text(
        'resource "aws_s3_bucket_public_access_block" '
        '"demo" {\n'
        '  bucket = "trustgate-demo-not-deployed"\n'
        '  block_public_acls = false\n'
        '  block_public_policy = false\n'
        '  ignore_public_acls = false\n'
        '  restrict_public_buckets = false\n'
        '}\n',
        encoding="utf-8",
    )

    (root / "README.md").write_text(
        "# TrustGate Security Demonstration\n\n"
        "Intentionally insecure test fixtures.\n"
        "Do not execute or deploy.\n"
        "All credentials are fictitious.\n",
        encoding="utf-8",
    )

    print(root)


if __name__ == "__main__":
    main()
