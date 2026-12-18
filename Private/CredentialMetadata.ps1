# Run in the GET worker before generic evidence redaction. Never copy a key,
# secret, credential name, hint, certificate, or unparsed description.
function Get-DirectoryKeySnapshot($Value,[string]$Property) {
    $out=[ordered]@{Known=$false; KeysFound=@(); Types=@()}
    if ($null -eq $Value -or ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value))) { return $out }
    if ($Value -is [string] -and $Value -match '^\s*[\[\{"]') {
        try { $Value=Read-JsonText $Value -Map } catch {
            # KeyDescription can be bracketed text instead of JSON.
            if ($Value -notmatch '^\s*\[\s*KeyIdentifier\s*=') { return $out }
        }
    }
    if ($null -eq $Value) { return $out }
    $known=$true
    $ids=@{}; $types=@{}
    foreach ($item in $Value) {
        $id=$kind=$null
        if ($item -is [Collections.IDictionary]) {
            $id=$item.keyId ?? $item.keyIdentifier
            $kind=$item.type ?? $item.keyType
        } elseif ($item -is [string]) {
            if ($item -match '(?i)(?:^|[\[,;])\s*(?:KeyIdentifier|KeyId)\s*=\s*([a-f0-9-]{36})(?=\s*[,;\]]|$)') { $id=$Matches[1] }
            if ($item -match '(?i)(?:^|[\[,;])\s*KeyType\s*=\s*([a-z0-9]+)(?=\s*[,;\]]|$)') { $kind=$Matches[1] }
            if ([regex]::Matches($item,'(?i)\b(?:KeyIdentifier|KeyId)\s*=').Count -gt 1) { $known=$false }
        }
        $type=if ($Property -match '(?:PasswordCredentials?|ClientSecrets?)$' -or $kind -in 'Password','Secret','ClientSecret') { 'Secret' }
            elseif ($Property -match 'Certificates?$' -or $kind -match '^(AsymmetricX509Cert|X509Cert(ificate)?|Certificate)$') { 'Certificate' }
            else { 'Unknown' }
        $types[$type]=$true
        $guid=[guid]::Empty
        if (![guid]::TryParseExact([string]$id,'D',[ref]$guid) -or $guid -eq [guid]::Empty) { $known=$false; continue }
        $id=$guid.ToString()
        if ($ids.ContainsKey($id)) { $known=$false; continue }
        $ids[$id]=$true
        $out.KeysFound+=@([ordered]@{Id=$id; Kind=$type})
    }
    $out.Types=@($types.Keys)
    $out.Known=$known
    return $out
}

function Protect-DirectoryCredentials($Rows) {
    foreach ($record in $Rows) {
        foreach ($target in $record.targetResources) {
            foreach ($change in $target.modifiedProperties) {
                if ($change -isnot [Collections.IDictionary]) { continue }
                $change.Remove('CspKeyEvidence')
                if ($change.displayName -notmatch '(?i)(?:^|\.)(KeyDescriptions?|KeyCredentials?|PasswordCredentials?|Credentials?|ClientSecrets?|Certificates?)$') { continue }
                $change['CspKeyEvidence']=[ordered]@{
                    Before=Get-DirectoryKeySnapshot $change.oldValue $change.displayName
                    After=Get-DirectoryKeySnapshot $change.newValue $change.displayName
                }
                foreach ($name in 'oldValue','newValue','value') { $change.Remove($name) }
            }
        }
    }
}
