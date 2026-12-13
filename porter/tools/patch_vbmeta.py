#!/usr/bin/env python3
"""Patch AVB vbmeta image flags to disable verity and verification."""

import os
from pathlib import Path
import sys

# Magic for the vbmeta image header
AVB_MAGIC = b"AVB0"
AVB_MAGIC_LEN = 4

# Information about the verification flags
FLAGS_OFFSET = 123
FLAGS_TO_SET = b"\x03"


def patch_vbmeta(image_path: Path | str) -> None:
    """Set disable-verity and disable-verification flags in a vbmeta image."""
    file_path = os.fspath(image_path)
    try:
        fd = os.open(file_path, os.O_RDWR | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise OSError(f"Error reading file: {file_path}\nFile not modified. Exiting...") from exc

    try:
        magic = os.read(fd, AVB_MAGIC_LEN)
        if magic != AVB_MAGIC:
            raise ValueError(
                "Error: The provided image is not a valid vbmeta image.\nFile not modified. Exiting..."
            )

        if os.fstat(fd).st_size < FLAGS_OFFSET + len(FLAGS_TO_SET):
            raise ValueError(
                "Error: The provided image is too small to be a valid vbmeta image.\nFile not modified. Exiting..."
            )

        # set the disable-verity and disable-verification flags at offset 123
        os.lseek(fd, FLAGS_OFFSET, os.SEEK_SET)
        os.write(fd, FLAGS_TO_SET)
    except ValueError:
        raise
    except OSError as exc:
        raise OSError("Error: Failed when patching the vbmeta image.\nExiting...") from exc
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.exit(f"Usage: python ./{os.path.basename(__file__)} <vbmeta-image>")

    try:
        patch_vbmeta(args[0])
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))

    print("Patching successful.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
