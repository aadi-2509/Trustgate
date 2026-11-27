import argparse
import json
import sys

from trustgate.engine.artifact import (
    generate_sbom,
    create_bundle,
    verify_bundle,
    VerificationError,
)


def main(argv=None):

    parser = argparse.ArgumentParser(
        prog="trustgate artifact",
        description="Software supply chain verification",
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    sbom = commands.add_parser(
        "sbom",
        help="Generate a CycloneDX software inventory",
    )

    sbom.add_argument("--target", required=True)
    sbom.add_argument("--output", required=True)

    bundle = commands.add_parser(
        "bundle",
        help="Generate and sign artifact evidence",
    )

    bundle.add_argument("--target", required=True)
    bundle.add_argument("--output", required=True)
    bundle.add_argument("--key", required=True)

    verify = commands.add_parser(
        "verify",
        help="Verify signed artifact evidence",
    )

    verify.add_argument("--target", required=True)
    verify.add_argument("--bundle", required=True)
    verify.add_argument("--public-key", required=True)

    args = parser.parse_args(argv)

    try:

        if args.command == "sbom":

            result = generate_sbom(
                args.target,
                args.output,
            )

            print("\n[COMPLETE] SBOM generated")
            print("Format:", result["bomFormat"])
            print(
                "Components:",
                len(result["components"]),
            )
            print("Output:", args.output)

        elif args.command == "bundle":

            result = create_bundle(
                args.target,
                args.output,
                args.key,
            )

            print("\n" + "=" * 65)
            print("TRUSTGATE SIGNED ARTIFACT BUNDLE")
            print("=" * 65)

            print(
                "Artifact SHA-256:",
                result["artifact"]["sha256"],
            )

            print(
                "SBOM SHA-256:",
                result["sbom"]["sha256"],
            )

            print(
                "Software components:",
                result["sbom"]["component_count"],
            )

            print("Bundle:", args.output)
            print("[SIGNED] Artifact evidence generated")

        else:

            result = verify_bundle(
                args.target,
                args.bundle,
                args.public_key,
            )

            print(json.dumps(result, indent=2))

            print(
                "\n[VERIFIED] Signature and content "
                "integrity confirmed"
            )

        return 0

    except VerificationError as error:

        print(
            f"[REJECTED] {error}",
            file=sys.stderr,
        )

        return 1

    except Exception as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr,
        )

        return 2


if __name__ == "__main__":
    sys.exit(main())
