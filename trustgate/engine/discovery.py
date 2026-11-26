import os
import re
import shutil
import stat
from pathlib import Path

from packaging.version import Version, InvalidVersion


EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".terraform",
    "reports",
    "build",
    "dist",
}

MAX_FILES = 20000
MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_TOTAL_SIZE = 200 * 1024 * 1024

PINNED_REQUIREMENT = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"==([A-Za-z0-9][A-Za-z0-9.!+_-]*)"
)


def create_snapshot(target, destination):

    root = Path(target).resolve()
    destination = Path(destination).resolve()

    if not root.is_dir():
        raise RuntimeError(
            f"Repository directory not found: {root}"
        )

    destination.mkdir(parents=True, exist_ok=True)

    files = []
    excluded_directories = []
    skipped_symlinks = []
    total_bytes = 0

    def raise_walk_error(error):
        raise error

    for current, directories, filenames in os.walk(
        root,
        followlinks=False,
        onerror=raise_walk_error,
    ):

        current_path = Path(current)

        for name in sorted(directories):

            directory = current_path / name

            if directory.is_symlink():

                skipped_symlinks.append(
                    directory.relative_to(root).as_posix()
                )

                directories.remove(name)

            elif (
                name in EXCLUDED_DIRECTORIES
                or name.endswith(".egg-info")
                or directory == destination
                or directory in destination.parents
            ):

                excluded_directories.append(
                    directory.relative_to(root).as_posix()
                )

                directories.remove(name)

        directories.sort()

        for name in sorted(filenames):

            source = current_path / name
            relative = source.relative_to(root)

            if source.is_symlink():

                skipped_symlinks.append(
                    relative.as_posix()
                )

                continue

            info = source.stat()

            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(
                    f"Unsupported file type: {relative}"
                )

            if info.st_size > MAX_FILE_SIZE:
                raise RuntimeError(
                    f"File exceeds scan size limit: {relative}"
                )

            total_bytes += info.st_size

            if total_bytes > MAX_TOTAL_SIZE:
                raise RuntimeError(
                    "Repository exceeds snapshot size limit"
                )

            if len(files) >= MAX_FILES:
                raise RuntimeError(
                    "Repository exceeds scan file limit"
                )

            output = destination / relative

            output.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            shutil.copyfile(source, output)

            files.append(relative.as_posix())

    if not files:
        raise RuntimeError(
            "No eligible repository files discovered"
        )

    return {
        "files": files,

        "requirements": [
            name for name in files
            if Path(name).name.startswith("requirements")
            and Path(name).suffix == ".txt"
        ],

        "python_files": [
            name for name in files
            if Path(name).suffix == ".py"
        ],

        "terraform_files": [
            name for name in files
            if Path(name).suffix == ".tf"
        ],

        "total_files": len(files),
        "total_bytes": total_bytes,
        "excluded_directories": excluded_directories,
        "skipped_symlinks": skipped_symlinks,
    }


def prepare_requirements(source, destination):

    source = Path(source)
    destination = Path(destination)

    requirements = []

    for line_number, line in enumerate(
        source.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):

        line = line.partition("#")[0].strip()

        if not line:
            continue

        match = PINNED_REQUIREMENT.fullmatch(line)

        if match is None:
            raise RuntimeError(
                f"Unsupported dependency declaration "
                f"at line {line_number}. "
                "Only package==version entries "
                "are currently supported."
            )

        package, version = match.groups()

        try:
            Version(version)

        except InvalidVersion as error:
            raise RuntimeError(
                f"Invalid pinned version "
                f"at line {line_number}"
            ) from error

        requirements.append(
            f"{package}=={version}"
        )

    if not requirements:
        raise RuntimeError(
            "Requirements file contains no pinned packages"
        )

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    destination.write_text(
        "\n".join(requirements) + "\n",
        encoding="utf-8",
    )

    return destination
