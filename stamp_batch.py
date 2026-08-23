"""Create ASiC-S timestamp containers through the European Commission DSS SOAP API."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import requests
from tqdm import tqdm
from zeep import Client, Settings
from zeep.exceptions import Fault, TransportError
from zeep.transports import Transport


DEFAULT_WSDL_URL = (
    "https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/"
    "services/soap/signature/multiple-documents?wsdl"
)
DEFAULT_DIGEST_ALGORITHM = "SHA512"
DEFAULT_CONTAINER_FORM = "ASiC_S"


def create_dss_client(wsdl_url: str) -> Client:
    """Create a DSS SOAP client with bounded network timeouts."""
    session = requests.Session()
    transport = Transport(session=session, timeout=30, operation_timeout=120)
    settings = Settings(strict=False, xml_huge_tree=True)
    return Client(wsdl=wsdl_url, transport=transport, settings=settings)


def timestamp_file(
    client: Client, input_path: Path, output_path: Path, overwrite: bool
) -> str:
    """Timestamp one file as ASiC-S and return a result label."""
    if output_path.exists() and not overwrite:
        return "skipped"

    response = client.service.timestampDocument(
        timestampDocumentDTO={
            "timestampParameters": {
                "digestAlgorithm": DEFAULT_DIGEST_ALGORITHM,
                "timestampContainerForm": DEFAULT_CONTAINER_FORM,
            },
            "toTimestampDocuments": [
                {
                    "bytes": input_path.read_bytes(),
                    "name": input_path.name,
                }
            ],
        }
    )

    result_bytes = getattr(response, "bytes", None)
    if not result_bytes:
        raise RuntimeError("DSS returned an empty timestamped document")

    output_path.write_bytes(result_bytes)
    return "success"


def run(args: argparse.Namespace) -> int:
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    files = sorted(path for path in input_dir.iterdir() if path.is_file())
    if not files:
        print(f"No files found in {input_dir}")
        return 0

    try:
        client = create_dss_client(args.wsdl_url)
    except Exception as error:
        print(f"ERROR connecting to DSS WSDL: {error}", file=sys.stderr)
        return 1

    counts = {"success": 0, "skipped": 0, "error": 0}
    with tqdm(total=len(files), desc="Timestamping", unit="file") as progress:
        for input_path in files:
            output_path = output_dir / f"{input_path.name}.asics"
            try:
                result = timestamp_file(
                    client, input_path, output_path, args.overwrite
                )
                counts[result] += 1
                if result == "skipped":
                    progress.write(f"SKIP {input_path.name}: {output_path.name} exists")
            except (Fault, TransportError) as error:
                counts["error"] += 1
                progress.write(f"ERROR {input_path.name}: DSS SOAP error: {error}")
            except Exception as error:  # Continue processing the remaining batch.
                counts["error"] += 1
                progress.write(f"ERROR {input_path.name}: {error}")
            finally:
                progress.update(1)

    print(
        "Finished: "
        f"success={counts['success']}, "
        f"skipped={counts['skipped']}, "
        f"errors={counts['error']}"
    )
    return 1 if counts["error"] else 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create ASiC-S timestamp containers through DSS SOAP."
    )
    parser.add_argument(
        "--input-dir", default="in", help="Input directory (default: in)"
    )
    parser.add_argument(
        "--output-dir", default="out", help="Output directory (default: out)"
    )
    parser.add_argument(
        "--wsdl-url",
        default=DEFAULT_WSDL_URL,
        help="DSS multiple-documents WSDL URL",
    )
    parser.add_argument(
        "--overwrite", action="store_true", help="Replace existing .asics files"
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        raise SystemExit(run(args))
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        raise SystemExit(130)


if __name__ == "__main__":
    main()
