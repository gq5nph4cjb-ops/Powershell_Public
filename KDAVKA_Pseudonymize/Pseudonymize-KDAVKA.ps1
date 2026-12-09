#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $InputPath,

    [Parameter(Mandatory = $true)]
    [string] $OutputPath,

    [Parameter(Mandatory = $true)]
    [string] $FieldMapPath,

    [Parameter(Mandatory = $true)]
    [string] $IdentifierKeyPath,

    [switch] $AllowUnmappedRecords
)

<#
Field map format (positions are zero-based, as in the VZP specification).
fields.json contains the field map for II-5.98:
{
  "records": {
    "A:93": {
      "identifiers": [ { "start": 34, "length": 10 } ],
      "timestamps": []
    },
    "V:31": {
      "identifiers": [],
      "timestamps": [ { "start": 1, "length": 8, "format": "ddMMyyyy" } ]
    }
  }
}

This handles the fixed-width ASCII form (PC Latin2), not the separate XML
form. The example map covers II-5.98 record layouts in VZP DR 6.2.XXXIX.
Use one "type:length" entry for each distinct record layout in the input.
KDAVKA layouts vary by document type; if the same type and length can
represent different layouts in your file, this map format cannot distinguish
them and must not be used for those records. Unmapped non-empty records cause
an error unless -AllowUnmappedRecords is explicitly supplied.
If a timestamp's date and time parts are adjacent, map the whole range with a
combined format, for example "ddMMyyyyHHmm".

Identifiers are pseudonymized with HMAC-SHA256 using a separate 32-byte key
file. Create it once with:
[System.IO.File]::WriteAllBytes('./PersonalIdentifier.key', [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
Keep this key secret and backed up securely. The same key gives the same
pseudonyms across runs; losing or changing it changes every pseudonym. The
output is an opaque 10-character token beginning with a letter, not a valid
rodne cislo. This is for analysis, not for submission back to VZP.

Unique timestamps are sorted within their original month. The first maps to
midnight on day 1, each next distinct timestamp maps to the following day.
Repeated timestamps remain equal. With date-only fields, there cannot be more
distinct timestamps in a month than calendar days; configured time-bearing
fields may have multiple distinct values per day, in which case longer
sequences can roll into the next month. No original-to-pseudonym map is written.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-IdentifierToken {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Identifier,

        [Parameter(Mandatory = $true)]
        [byte[]] $Key
    )

    $message = [System.Text.Encoding]::UTF8.GetBytes("KDAVKA-RC-v1:$Identifier")
    $digest = [System.Security.Cryptography.HMACSHA256]::HashData($Key, $message)
    $number = [System.Numerics.BigInteger]::new($digest, $true, $true)
    $alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    $suffixSpace = [System.Numerics.BigInteger]::Pow([System.Numerics.BigInteger] 36, 9)
    $tokenSpace = $suffixSpace * 26
    $number = $number % $tokenSpace

    $prefixIndex = [int] [System.Numerics.BigInteger]::Divide($number, $suffixSpace)
    $suffixValue = $number % $suffixSpace
    $token = [char] ([int] [char] 'A' + $prefixIndex)
    $suffix = [char[]]::new(9)
    for ($i = $suffix.Length - 1; $i -ge 0; $i--) {
        $digit = [int] ($suffixValue % 36)
        $suffixValue = [System.Numerics.BigInteger]::Divide($suffixValue, [System.Numerics.BigInteger] 36)
        $suffix[$i] = $alphabet[$digit]
    }
    return [string] $token + [string]::new($suffix)
}

function Get-ParsedTimestamp {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Value,

        [Parameter(Mandatory = $true)]
        [string] $Format,

        [Parameter(Mandatory = $true)]
        [int] $LineNumber
    )

    try {
        return [datetime]::ParseExact(
            $Value.Trim(),
            $Format,
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None
        )
    }
    catch {
        throw "Invalid timestamp in record at line $LineNumber; expected format '$Format'."
    }
}

if (-not (Test-Path -LiteralPath $InputPath -PathType Leaf)) {
    throw "Input file not found: $InputPath"
}
if (-not (Test-Path -LiteralPath $FieldMapPath -PathType Leaf)) {
    throw "Field map not found: $FieldMapPath"
}
if (-not (Test-Path -LiteralPath $IdentifierKeyPath -PathType Leaf)) {
    throw "Identifier key file not found: $IdentifierKeyPath. Create a persistent 32-byte random key and protect it."
}

$resolvedInputPath = (Resolve-Path -LiteralPath $InputPath).Path
$resolvedFieldMapPath = (Resolve-Path -LiteralPath $FieldMapPath).Path
$resolvedIdentifierKeyPath = (Resolve-Path -LiteralPath $IdentifierKeyPath).Path
$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([string]::Equals($resolvedInputPath, $resolvedOutputPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'InputPath and OutputPath must be different files; the source is never overwritten.'
}
if ([string]::Equals($resolvedIdentifierKeyPath, $resolvedOutputPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputPath must not overwrite the identifier key file.'
}

$identifierKey = [System.IO.File]::ReadAllBytes($resolvedIdentifierKeyPath)
if ($identifierKey.Length -ne 32) {
    throw "Identifier key must contain exactly 32 random bytes; found $($identifierKey.Length)."
}

try {
    $fieldMap = [System.IO.File]::ReadAllText($resolvedFieldMapPath, [System.Text.Encoding]::UTF8) |
        ConvertFrom-Json -AsHashtable
}
catch {
    throw "Could not read the field map as JSON: $($_.Exception.Message)"
}

if ($null -eq $fieldMap -or -not $fieldMap.ContainsKey('records') -or
    $fieldMap.records -isnot [System.Collections.IDictionary] -or $fieldMap.records.Count -eq 0) {
    throw "Field map must contain a non-empty 'records' object."
}

$recordRules = @{}
foreach ($recordKey in $fieldMap.records.Keys) {
    if ($recordKey -notmatch '^[^:]:[0-9]+$') {
        throw "Invalid record layout key '$recordKey'; expected '<record-type>:<record-length>'."
    }

    $rule = $fieldMap.records[$recordKey]
    if ($rule -isnot [System.Collections.IDictionary]) {
        throw "Record layout '$recordKey' must be an object."
    }

    $fields = [System.Collections.Generic.List[object]]::new()
    foreach ($fieldKind in @('identifiers', 'timestamps')) {
        if (-not $rule.Contains($fieldKind)) { continue }
        foreach ($field in @($rule[$fieldKind])) {
            if ($field -isnot [System.Collections.IDictionary] -or
                -not $field.Contains('start') -or -not $field.Contains('length')) {
                throw "Each $fieldKind entry in '$recordKey' must define start and length."
            }

            $start = 0
            $length = 0
            if (-not [int]::TryParse([string] $field.start, [ref] $start) -or
                -not [int]::TryParse([string] $field.length, [ref] $length) -or
                $start -lt 0 -or $length -lt 1) {
                throw "Invalid start or length in '$recordKey'."
            }

            if ($fieldKind -eq 'timestamps' -and
                ([string]::IsNullOrWhiteSpace([string] $field.format))) {
                throw "Each timestamp entry in '$recordKey' must define a .NET date format."
            }
            if ($fieldKind -eq 'identifiers' -and $length -lt 10) {
                throw "Identifier fields in '$recordKey' must be at least 10 characters wide."
            }

            $fields.Add([pscustomobject]@{
                Kind   = $fieldKind
                Start  = $start
                Length = $length
                Format = if ($fieldKind -eq 'timestamps') { [string] $field.format } else { $null }
            })
        }
    }

    for ($i = 0; $i -lt $fields.Count; $i++) {
        $left = $fields[$i]
        for ($j = $i + 1; $j -lt $fields.Count; $j++) {
            $right = $fields[$j]
            if ($left.Start -lt ($right.Start + $right.Length) -and
                $right.Start -lt ($left.Start + $left.Length)) {
                throw "Fields overlap in record layout '$recordKey'."
            }
        }
    }

    $recordRules[$recordKey] = [pscustomobject]@{ Fields = $fields.ToArray() }
}

[System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance)
$encoding = [System.Text.Encoding]::GetEncoding(
    852,
    [System.Text.EncoderFallback]::ExceptionFallback,
    [System.Text.DecoderFallback]::ExceptionFallback
)
$inputText = [System.IO.File]::ReadAllText($resolvedInputPath, $encoding)
$segments = [System.Collections.Generic.List[object]]::new()
$timestampOperations = [System.Collections.Generic.List[object]]::new()
$identifierMap = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$tokenOwners = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$unmappedCount = 0
$identifierCount = 0

$lineMatches = [regex]::Matches($inputText, '[^\r\n]*(?:\r\n|\n|\r|$)')
for ($matchIndex = 0; $matchIndex -lt $lineMatches.Count; $matchIndex++) {
    $wholeLine = $lineMatches[$matchIndex].Value
    if ($wholeLine.Length -eq 0) { continue }

    $ending = ''
    if ($wholeLine.EndsWith("`r`n", [StringComparison]::Ordinal)) {
        $ending = "`r`n"
    }
    elseif ($wholeLine.EndsWith("`n", [StringComparison]::Ordinal) -or
        $wholeLine.EndsWith("`r", [StringComparison]::Ordinal)) {
        $ending = $wholeLine.Substring($wholeLine.Length - 1, 1)
    }
    $bodyLength = $wholeLine.Length - $ending.Length
    if ($bodyLength -eq 0) {
        $segments.Add([pscustomobject]@{ Body = ''; Ending = $ending })
        continue
    }

    $body = $wholeLine.Substring(0, $bodyLength)
    $recordKey = '{0}:{1}' -f $body.Substring(0, 1), $body.Length
    if (-not $recordRules.ContainsKey($recordKey)) {
        $unmappedCount++
        if (-not $AllowUnmappedRecords) {
            throw "No field-map entry for record layout '$recordKey' at line $($segments.Count + 1)."
        }
        $segments.Add([pscustomobject]@{ Body = $body; Ending = $ending })
        continue
    }

    $chars = $body.ToCharArray()
    foreach ($field in $recordRules[$recordKey].Fields) {
        if (($field.Start + $field.Length) -gt $body.Length) {
            throw "Field range exceeds record '$recordKey' at line $($segments.Count + 1)."
        }

        $value = [string]::new($chars, $field.Start, $field.Length)
        if ([string]::IsNullOrWhiteSpace($value)) { continue }

        if ($field.Kind -eq 'identifiers') {
            $canonicalValue = $value.Trim()
            if (-not $identifierMap.ContainsKey($canonicalValue)) {
                $token = New-IdentifierToken -Identifier $canonicalValue -Key $identifierKey
                if ($tokenOwners.ContainsKey($token) -and $tokenOwners[$token] -cne $canonicalValue) {
                    throw 'HMAC pseudonym collision detected; output was not written. Use a longer identifier field or a different pseudonym format.'
                }
                $identifierMap.Add($canonicalValue, $token)
                $tokenOwners[$token] = $canonicalValue
            }

            $replacement = $identifierMap[$canonicalValue].PadRight($field.Length)
            for ($i = 0; $i -lt $field.Length; $i++) {
                $chars[$field.Start + $i] = $replacement[$i]
            }
            $identifierCount++
        }
        else {
            $lineNumber = $segments.Count + 1
            $parsed = Get-ParsedTimestamp -Value $value -Format $field.Format -LineNumber $lineNumber
            $timestampOperations.Add([pscustomobject]@{
                LineIndex = $segments.Count
                Start     = $field.Start
                Length    = $field.Length
                Format    = $field.Format
                Ticks     = $parsed.Ticks
                MonthKey  = $parsed.ToString('yyyy-MM', [Globalization.CultureInfo]::InvariantCulture)
                Value     = $parsed
                Line      = $lineNumber
            })
        }
    }

    $segments.Add([pscustomobject]@{ Body = [string]::new($chars); Ending = $ending })
}

if ($unmappedCount -gt 0) {
    Write-Warning "$unmappedCount non-empty record(s) were left unchanged because their layouts were not mapped."
}

$timestampsByMonth = @{}
foreach ($operation in $timestampOperations) {
    if (-not $timestampsByMonth.ContainsKey($operation.MonthKey)) {
        $timestampsByMonth[$operation.MonthKey] = @{}
    }
    $timestampsByMonth[$operation.MonthKey][[string] $operation.Ticks] = $operation.Value
}

$timestampReplacements = @{}
foreach ($monthKey in $timestampsByMonth.Keys) {
    $orderedValues = @($timestampsByMonth[$monthKey].Values | Sort-Object Ticks)
    $monthStart = [datetime]::ParseExact(
        "$monthKey-01",
        'yyyy-MM-dd',
        [Globalization.CultureInfo]::InvariantCulture
    )
    for ($i = 0; $i -lt $orderedValues.Count; $i++) {
        $timestampReplacements[[string] $orderedValues[$i].Ticks] = $monthStart.AddDays($i)
    }
}

foreach ($operation in $timestampOperations) {
    $replacementDate = $timestampReplacements[[string] $operation.Ticks]
    $replacement = $replacementDate.ToString($operation.Format, [Globalization.CultureInfo]::InvariantCulture)
    if ($replacement.Length -gt $operation.Length) {
        throw "Timestamp replacement does not fit its field at line $($operation.Line)."
    }

    $bodyChars = $segments[$operation.LineIndex].Body.ToCharArray()
    $replacement = $replacement.PadRight($operation.Length)
    for ($i = 0; $i -lt $operation.Length; $i++) {
        $bodyChars[$operation.Start + $i] = $replacement[$i]
    }
    $segments[$operation.LineIndex].Body = [string]::new($bodyChars)
}

if ($identifierCount -eq 0 -and $timestampOperations.Count -eq 0) {
    throw 'No configured identifier or timestamp fields contained values; output was not written.'
}

$outputBuilder = [System.Text.StringBuilder]::new()
foreach ($segment in $segments) {
    [void] $outputBuilder.Append($segment.Body)
    [void] $outputBuilder.Append($segment.Ending)
}
[System.IO.File]::WriteAllText($resolvedOutputPath, $outputBuilder.ToString(), $encoding)

Write-Output "Pseudonymized $identifierCount identifier occurrence(s) and $($timestampOperations.Count) timestamp occurrence(s)."
