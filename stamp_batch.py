"""Create RFC 3161 timestamp tokens for every file directly inside ``in``."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import sys
from pathlib import Path

from asn1crypto import tsp
from pyhanko.sign.timestamps import HTTPTimeStamper
from tqdm import tqdm


DEFAULT_TSA_URL = "http://tsa.belgium.be/connect"


def build_request(data: bytes) -> tsp.TimeStampReq:
    """Build an RFC 3161 request for the SHA-256 digest of *data*."""
    return tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": "sha256"},
                "hashed_message": hashlib.sha256(data).digest(),
            },
            "cert_req": True,
        }
    )


async def timestamp_file(
    input_path: Path, output_path: Path, tsa: HTTPTimeStamper, overwrite: bool
) -> str:
    """Timestamp one file and return a short result label."""
    if output_path.exists() and not overwrite:
        return "skipped"

    data = input_path.read_bytes()
    response = await tsa.async_request_tsa_response(build_request(data))

    status = response["status"]["status"]
    if status not in ("granted", "grantedWithMods"):
        status_text = status.native or str(status)
        raise RuntimeError(f"TSA rejected request with status {status_text}")

    output_path.write_bytes(response.dump())
    return "success"


async def run(args: argparse.Namespace) -> int:
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    files = sorted(path for path in input_dir.iterdir() if path.is_file())
    if not files:
        print(f"No files found in {input_dir}")
        return 0

    tsa = HTTPTimeStamper(args.tsa_url)
    counts = {"success": 0, "skipped": 0, "error": 0}

    with tqdm(files, desc="Timestamping", unit="file") as progress:
        for input_path in progress:
            output_path = output_dir / f"{input_path.name}.tsr"
            try:
                result = await timestamp_file(
                    input_path, output_path, tsa, args.overwrite
                )
                counts[result] += 1
                if result == "skipped":
                    progress.write(f"SKIP {input_path.name}: {output_path.name} exists")
            except Exception as error:  # Keep processing the remaining batch.
                counts["error"] += 1
                progress.write(f"ERROR {input_path.name}: {error}")

    print(
        "Finished: "
        f"success={counts['success']}, "
        f"skipped={counts['skipped']}, "
        f"errors={counts['error']}"
    )
    return 1 if counts["error"] else 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create RFC 3161 timestamp tokens for files in a directory."
    )
    parser.add_argument(
        "--input-dir",
        default="in",
        help="Directory containing input files (default: in)",
    )
    parser.add_argument(
        "--output-dir",
        default="out",
        help="Directory for .tsr files (default: out)",
    )
    parser.add_argument(
        "--tsa-url",
        default=DEFAULT_TSA_URL,
        help=f"RFC 3161 TSA URL (default: {DEFAULT_TSA_URL})",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace existing .tsr files",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        exit_code = asyncio.run(run(args))
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        exit_code = 130
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()

