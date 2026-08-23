# DigitalStamp

Batch creation of ASiC-S timestamp containers through the European Commission
DSS SOAP demonstration service.

## Setup

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Usage

Put files directly in `in`, then run:

```powershell
.\.venv\Scripts\python.exe .\stamp_batch.py
```

For `in\document.pdf`, the result is written to
`out\document.pdf.asics`. Subdirectories are ignored. Existing output files
are skipped; use `--overwrite` to replace them.

The script uses the DSS `timestampDocument` SOAP operation with SHA-512 and
`ASiC_S`. The other SOAP operations (`getDataToSign`, `signDocument`, and
`extendDocument`) are not used because this workflow creates a timestamped
container and does not create an author's electronic signature.

The DSS WebApp is a demonstration service. Files are transmitted to the
European Commission infrastructure, so do not use it with sensitive documents
unless that transfer is acceptable. The demonstration service is not a
production qualified trust service.

