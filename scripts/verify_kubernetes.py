import copy
import json
import os
import subprocess

from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

os.environ["PATH"] = (
    str(Path.home() / ".local/bin")
    + os.pathsep
    + os.environ["PATH"]
)

KUBE = [
    "kubectl",
    "--kubeconfig",
    str(ROOT / "reports/kubernetes/kubeconfig"),
    "--context",
    "kind-trustgate",
    "--namespace",
    "trustgate-demo",
]

RESULTS = []


def execute(arguments, data=None):

    return subprocess.run(
        KUBE + arguments,
        input=data,
        text=True,
        capture_output=True,
        timeout=60,
    )


def passed(name):

    RESULTS.append({
        "control": name,
        "status": "passed",
    })

    print(f"[PASS] {name}")


def compliant_pod():

    result = execute([
        "get", "deployment", "order-api",
        "-o", "json",
    ])

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    deployment = json.loads(result.stdout)
    template = deployment["spec"]["template"]

    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "trustgate-admission-check",
            "namespace": "trustgate-demo",
            "labels": template["metadata"].get(
                "labels", {}
            ),
        },
        "spec": template["spec"],
    }


def admission_check(name, pod, allowed, reason=None):

    result = execute(
        ["create", "--dry-run=server", "-f", "-"],
        json.dumps(pod),
    )

    output = result.stdout + result.stderr

    if allowed:

        if result.returncode != 0:
            raise RuntimeError(output)

    else:

        if result.returncode == 0:
            raise RuntimeError(
                f"{name}: insecure workload accepted"
            )

        if reason.lower() not in output.lower():
            raise RuntimeError(
                f"{name}: unexpected rejection\n{output}"
            )

    passed(name)


def rbac_check(account, verb, resource, expected):

    identity = (
        "system:serviceaccount:"
        f"trustgate-demo:{account}"
    )

    result = execute([
        "auth", "can-i", verb, resource,
        "--as", identity,
        "--as-group", "system:serviceaccounts",
        "--as-group", "system:serviceaccounts:trustgate-demo",
        "--as-group", "system:authenticated",
    ])

    actual = result.stdout.strip().lower()
    expected_text = "yes" if expected else "no"

    if (
        actual != expected_text
        or result.returncode != (0 if expected else 1)
    ):

        raise RuntimeError(
            f"Unexpected RBAC result:\n"
            f"{result.stdout}\n{result.stderr}"
        )

    passed(
        f"{account}: {verb} {resource} -> {actual}"
    )


def verify_runtime():

    result = execute([
        "exec",
        "deployment/order-api",
        "--",
        "python",
        "-c",
        (
            "import os, urllib.request; "
            "assert os.getuid() == 10001; "
            "assert not os.path.exists("
            "'/var/run/secrets/kubernetes.io/"
            "serviceaccount/token'); "
            "print(urllib.request.urlopen("
            "'http://127.0.0.1:8080/health.json',"
            "timeout=5).read().decode())"
        ),
    ])

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    health = json.loads(result.stdout)

    if health.get("status") != "healthy":
        raise RuntimeError("Application unhealthy")

    passed("Container executes as non-root UID 10001")
    passed("Service account token is not mounted")
    passed("Application health endpoint is healthy")


def main():

    output = ROOT / "reports/kubernetes/verification.json"

    # Remove previous results to avoid stale success evidence.
    output.unlink(missing_ok=True)

    print("=" * 60)
    print("TRUSTGATE KUBERNETES SECURITY VERIFICATION")
    print("=" * 60)

    pod = compliant_pod()

    admission_check(
        "Compliant workload accepted",
        pod,
        True,
    )

    root = copy.deepcopy(pod)
    root["spec"]["securityContext"]["runAsUser"] = 0

    admission_check(
        "Root workload rejected",
        root,
        False,
        "violates PodSecurity",
    )

    unauthorized = copy.deepcopy(pod)

    unauthorized["spec"]["containers"][0]["image"] = (
        "busybox:latest"
    )

    admission_check(
        "Unauthorized image rejected",
        unauthorized,
        False,
        "restrict-application-images",
    )

    unlimited = copy.deepcopy(pod)

    unlimited["spec"]["containers"][0].pop(
        "resources", None
    )

    admission_check(
        "Missing resource controls rejected",
        unlimited,
        False,
        "require-resource-controls",
    )

    rbac_check(
        "release-observer", "get", "pods", True
    )

    rbac_check(
        "release-observer", "get", "secrets", False
    )

    rbac_check(
        "release-observer",
        "create", "deployments", False
    )

    rbac_check(
        "order-api", "get", "secrets", False
    )

    verify_runtime()

    report = {
        "platform": "TrustGate",
        "operation": "kubernetes-verification",
        "status": "passed",
        "verified_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_checks": len(RESULTS),
        "controls": RESULTS,
    }

    output.write_text(
        json.dumps(report, indent=2) + "\n"
    )

    print("=" * 60)
    print(f"[VERIFIED] {len(RESULTS)} controls passed")
    print(f"Report: {output}")


if __name__ == "__main__":

    try:
        main()

    except Exception as error:
        raise SystemExit(f"[FAILED] {error}")
