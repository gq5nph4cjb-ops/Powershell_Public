# KDAVKA Pseudonymizer

A PowerShell 7 script for pseudonymizing selected fields in VZP KDAVKA
fixed-width ASCII files. The included [`fields.json`](./fields.json) describes
the layouts for the ambulatory mixed batch in VZP DR 6.2.XXXIX, section II–5.98.

This is intended for analysis and testing, not for creating files to submit to
VZP. It does not process the separate XML format.

## Requirements

- PowerShell 7 or later
- A KDAVKA file in the fixed-width ASCII format (PC Latin2)
- A field-map JSON file matching every record layout in the input
- A persistent 32-byte secret key file

## Create the key

Generate a key once and keep it in a safe location:

```powershell
[System.IO.File]::WriteAllBytes(
    './PersonalIdentifier.key',
    [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
)
```

Protect and back up the key securely. Reusing the same key makes identifier
pseudonyms stable across runs. Losing or replacing the key changes the
pseudonyms. Do not commit the key or share it with the pseudonymized output.

## Run

From this directory:

```powershell
./Pseudonymize-KDAVKA.ps1 `
    -InputPath ./KDAVKA.111 `
    -OutputPath ./KDAVKA.pseudonymized `
    -FieldMapPath ./fields.json `
    -IdentifierKeyPath ./PersonalIdentifier.key
```

The source file is not overwritten. Use a separate output path and retain an
untouched source copy.

## What it changes

- Identifier fields listed in the map are replaced with deterministic,
  opaque 10-character tokens. Matching identifiers get matching tokens when
  the same key is used. Tokens are not valid rodná čísla and do not encode
  their birth-date/gender components.
- Distinct timestamps are sorted within their original month and mapped to
  consecutive dates starting on the first. Repeated original timestamps stay
  the same. The included II–5.98 map uses date-only fields, so a month cannot
  have more distinct values than calendar days. If you configure a field that
  includes time, multiple distinct timestamps can fall on one day; a sequence
  longer than the month would continue into the next month.
- Other fields and fixed-width record structure are preserved.

This is **pseudonymization, not anonymization**. Anyone who obtains the secret
key can reproduce the identifier mapping. The script only replaces fields
listed in the map; names, diagnoses, provider identifiers, amounts, and other
potentially identifying information are not automatically removed.

## Field map

The map uses record keys in the form `record-type:record-length`; field
positions are zero-based. For example, `A:93` identifies an `A` record with
93 characters, excluding its line ending. `identifiers` entries define
`start` and `length`. `timestamps` entries also define a .NET date `format`,
such as `ddMMyyyy`.

The included map is based on the VZP specification cited in
[`CREDITS.md`](./CREDITS.md). Confirm that your input matches those record
layouts before processing it. The script stops on unmapped records by
default; `-AllowUnmappedRecords` passes them through unchanged and should be
used only when that is intentional.

## License and credits

See [`LICENSE`](./LICENSE) and [`CREDITS.md`](./CREDITS.md).
