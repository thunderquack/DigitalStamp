# DigitalStamp

Batch creation of RFC 3161 SHA-512 timestamp tokens for files in `in`.

## Setup

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Usage

Put files directly in `in`, then run:

```powershell
.\.venv\Scripts\python.exe .\stamp_batch.py
```

For `in\document.pdf`, the result is written to `out\document.pdf.tsr`.
Subdirectories are ignored. Existing output files are skipped; use
`--overwrite` to replace them.

The default TSA is `http://tsa.belgium.be/connect`. It can be overridden with
`--tsa-url` if the service endpoint changes.

This creates an RFC 3161 timestamp token. It proves that the hash of the file
was presented to the TSA at the reported time; it is not an author's electronic
signature and does not identify a document signer.
