import sys

from trustgate.cli import main as scanner_main
from trustgate.policy_cli import main as policy_main
from trustgate.artifact_cli import main as artifact_main
from trustgate.remediation_cli import main as remediation_main
from trustgate.monitor_cli import main as monitor_main


COMMANDS = {
    "evaluate": policy_main,
    "artifact": artifact_main,
    "remediate": remediation_main,
    "monitor": monitor_main,
}


def main():

    arguments = sys.argv[1:]

    if arguments and arguments[0] in COMMANDS:

        return COMMANDS[arguments[0]](
            arguments[1:]
        )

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
                    "Generate and verify signed evidence"
                )

                print(
                    "  remediate   "
                    "Plan and apply dependency remediation"
                )

                print(
                    "  monitor     "
                    "Track vulnerability lifecycles and SLAs"
                )

                return 0

            raise

    return scanner_main()


if __name__ == "__main__":
    sys.exit(main())
