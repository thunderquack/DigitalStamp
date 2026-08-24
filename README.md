# DigitalStamp

Пакетное создание бельгийских RFC 3161 timestamp-ов и ASiC-S контейнеров.

## Setup

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Usage

Put files directly in `in`, then run:

```powershell
.\.venv\Scripts\python.exe .\stamp_batch.py
```

For `in\document.pdf` the script creates:

- `out\document.pdf.tsr` — RFC 3161 `TimeStampResp` from `tsa.belgium.be`;
- `out\document.pdf.asics` — ASiC-S containing the original file and
  `META-INF/timestamp.tst`.

The digest algorithm is SHA-512. Files are processed in batches and progress is
shown with `tqdm`. Existing `.tsr` files are reused, so the TSA is not called
again. Existing `.asics` files are skipped together with a reused `.tsr`.
Use `--overwrite` to request a new timestamp and recreate both outputs.

Each timestamp is checked locally: the TSA response, CMS signature and
SHA-512 imprint are verified. To anchor the certificate chain, pass a PEM
file containing the official Belgian timestamp CA root:

```powershell
.\.venv\Scripts\python.exe .\stamp_batch.py --tsa-chain certs\belgium_timestamp_chain.pem
```

Without that file the embedded chain is still checked, but the output clearly
reports that an external trust root was not configured. The script does not
use the European Commission DSS SOAP validation service.
