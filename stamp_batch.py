"""Create and check Belgian RFC 3161 timestamps in batch mode."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import sys
import zipfile
from pathlib import Path

from asn1crypto import pem, tsp, x509
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from pyhanko.sign.timestamps import HTTPTimeStamper
from tqdm import tqdm


DEFAULT_TSA_URL = "http://tsa.belgium.be/connect"
DEFAULT_CHAIN = Path("certs/belgium_timestamp_chain.pem")
HASH_ALGORITHM = "sha512"


def request_timestamp(data: bytes, tsa_url: str) -> bytes:
    async def request() -> bytes:
        stamper = HTTPTimeStamper(tsa_url)
        request = tsp.TimeStampReq(
            {
                "version": "v1",
                "message_imprint": {
                    "hash_algorithm": {"algorithm": HASH_ALGORITHM},
                    "hashed_message": hashlib.sha512(data).digest(),
                },
                "cert_req": True,
            }
        )
        response = await stamper.async_request_tsa_response(request)
        return response.dump()

    return asyncio.run(request())


def extract_token(tsr_bytes: bytes) -> bytes:
    response = tsp.TimeStampResp.load(tsr_bytes)
    if response["status"]["status"].native not in {"granted", "granted_with_mods"}:
        raise ValueError(f"TSA rejected request: {response['status'].native}")
    token = response["time_stamp_token"]
    if token is None:
        raise ValueError("TSA response does not contain a timestamp token")
    return token.dump()


def make_asics(input_path: Path, tsr_bytes: bytes, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w") as archive:
        mimetype = zipfile.ZipInfo("mimetype")
        mimetype.compress_type = zipfile.ZIP_STORED
        archive.writestr(mimetype, "application/vnd.etsi.asic-s+zip")
        archive.write(input_path, input_path.name, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("META-INF/timestamp.tst", extract_token(tsr_bytes), compress_type=zipfile.ZIP_DEFLATED)


def _hash(name: str) -> hashes.HashAlgorithm:
    algorithms = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
    try:
        return algorithms[name.lower()]()
    except KeyError as error:
        raise ValueError(f"Unsupported digest algorithm: {name}") from error


def _verify_cms_signature(signer_info, signer_cert) -> None:
    algorithm = signer_info["signature_algorithm"]["algorithm"].native
    digest = _hash(algorithm.split("_")[0])
    public_key = crypto_x509.load_der_x509_certificate(signer_cert.dump()).public_key()
    signature = signer_info["signature"].native
    signed_attributes = signer_info["signed_attrs"].untag().dump()
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, signed_attributes, padding.PKCS1v15(), digest)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, signed_attributes, ec.ECDSA(digest))
    else:
        raise ValueError("Unsupported TSA public-key type")


def _load_chain(path: Path) -> list[x509.Certificate]:
    if not path.exists():
        return []
    data = path.read_bytes()
    certificates: list[x509.Certificate] = []
    while data:
        if not pem.detect(data):
            break
        _, der_bytes, data = pem.unarmor(data)
        certificates.append(x509.Certificate.load(der_bytes))
    return certificates


def _verify_certificate_chain(certificates, trust_roots) -> str:
    if not certificates:
        raise ValueError("TSA token contains no certificates")
    by_subject = {cert.subject.dump(): cert for cert in [*certificates, *trust_roots]}
    current = certificates[0]
    visited = set()
    while True:
        marker = current.dump()
        if marker in visited:
            raise ValueError("Certificate chain contains a loop")
        visited.add(marker)
        issuer = current.issuer.dump()
        if issuer == current.subject.dump():
            if trust_roots and not any(root.dump() == current.dump() for root in trust_roots):
                raise ValueError("TSA chain does not terminate in configured trust root")
            return current.subject.human_friendly
        parent = by_subject.get(issuer)
        if parent is None:
            raise ValueError("Issuer certificate is missing from TSA token or chain file")
        child = crypto_x509.load_der_x509_certificate(current.dump())
        parent_key = crypto_x509.load_der_x509_certificate(parent.dump()).public_key()
        if isinstance(parent_key, rsa.RSAPublicKey):
            parent_key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        elif isinstance(parent_key, ec.EllipticCurvePublicKey):
            parent_key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        else:
            raise ValueError("Unsupported certificate public-key type")
        current = parent


def validate_timestamp(data: bytes, tsr_bytes: bytes, chain_path: Path) -> str:
    response = tsp.TimeStampResp.load(tsr_bytes)
    token = response["time_stamp_token"]
    signed_data = token["content"]
    signer_info = signed_data["signer_infos"][0]
    embedded = [choice.chosen for choice in signed_data["certificates"] if choice.name == "certificate"]
    signer_id = signer_info["sid"]
    signer_cert = next(cert for cert in embedded if cert.serial_number == signer_id.chosen["serial_number"].native)
    _verify_cms_signature(signer_info, signer_cert)
    tst_info = tsp.TSTInfo.load(signed_data["encap_content_info"]["content"].contents)
    imprint = tst_info["message_imprint"]
    algorithm = imprint["hash_algorithm"]["algorithm"].native
    if algorithm != HASH_ALGORITHM:
        raise ValueError(f"Unexpected timestamp digest algorithm: {algorithm}")
    if imprint["hashed_message"].native != hashlib.sha512(data).digest():
        raise ValueError("Timestamp imprint does not match the input file")
    roots = _load_chain(chain_path)
    chain_result = _verify_certificate_chain(embedded, roots)
    if roots:
        return f"valid, trusted root: {chain_result}"
    return f"valid, embedded chain only: {chain_result} (configure --tsa-chain for trust anchoring)"


def process_file(input_path: Path, output_dir: Path, args: argparse.Namespace) -> str:
    tsr_path = output_dir / f"{input_path.name}.tsr"
    asics_path = output_dir / f"{input_path.name}.asics"
    data = input_path.read_bytes()
    if tsr_path.exists() and not args.overwrite:
        tsr_bytes = tsr_path.read_bytes()
        status = "reused"
    else:
        tsr_bytes = request_timestamp(data, args.tsa_url)
        tsr_path.write_bytes(tsr_bytes)
        status = "created"
    validation = validate_timestamp(data, tsr_bytes, args.tsa_chain)
    if asics_path.exists() and not args.overwrite:
        if status == "reused":
            return f"skipped; {validation}"
        raise FileExistsError(f"{asics_path} exists; use --overwrite to replace it")
    make_asics(input_path, tsr_bytes, asics_path)
    return f"{status}; {validation}"


def run(args: argparse.Namespace) -> int:
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(path for path in input_dir.iterdir() if path.is_file())
    if not files:
        print(f"No files found in {input_dir}")
        return 0
    counts = {"success": 0, "skipped": 0, "error": 0}
    with tqdm(files, desc="Timestamping", unit="file") as progress:
        for input_path in progress:
            try:
                result = process_file(input_path, output_dir, args)
                if result.startswith("skipped"):
                    counts["skipped"] += 1
                    progress.write(f"SKIP {input_path.name}: {result}")
                else:
                    counts["success"] += 1
                    progress.write(f"OK   {input_path.name}: {result}")
            except Exception as error:
                counts["error"] += 1
                progress.write(f"ERROR {input_path.name}: {error}")
    print(f"Finished: success={counts['success']}, skipped={counts['skipped']}, errors={counts['error']}")
    return 1 if counts["error"] else 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create Belgian RFC 3161 timestamps in batch mode.")
    parser.add_argument("--input-dir", default="in")
    parser.add_argument("--output-dir", default="out")
    parser.add_argument("--tsa-url", default=DEFAULT_TSA_URL)
    parser.add_argument("--tsa-chain", type=Path, default=DEFAULT_CHAIN)
    parser.add_argument("--overwrite", action="store_true")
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
