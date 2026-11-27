import sys

from trustgate.cli import main as scanner_main
from trustgate.policy_cli import main as policy_main
from trustgate.artifact_cli import main as artifact_main


def main():

    arguments = sys.argv[1:]

    if arguments and arguments[0] == "evaluate":

        return policy_main(arguments[1:])

    if arguments and arguments[0] == "artifact":

        return artifact_main(arguments[1:])

    if arguments in (["--help"], ["-h"]):

        try:

            return scanner_main()

        except SystemExit as error:

            if error.code == 0:

                print("\nAdditional commands:")

                print(
                    "  evaluate    "
                    "Evaluate release security policies"
                )

                print(
                    "  artifact    "
                    "Generate and verify signed "
                    "software evidence"
                )

                print(
                    "\nRun trustgate artifact --help "
                    "for artifact security options."
                )

                return 0

            raise

    return scanner_main()


if __name__ == "__main__":
    sys.exit(main())
