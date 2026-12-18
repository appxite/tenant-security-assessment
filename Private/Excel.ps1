function Set-ReportBand($Range,[string]$Fill,[string]$Ink='FFFFFF',[int]$Size=11) {
    $Range.Style.Fill.PatternType='Solid'
    $Range.Style.Fill.BackgroundColor.SetColor([Drawing.ColorTranslator]::FromHtml('#'+$Fill))
    $Range.Style.Font.Color.SetColor([Drawing.ColorTranslator]::FromHtml('#'+$Ink))
    $Range.Style.Font.Bold=$true; $Range.Style.Font.Size=$Size
    $Range.Style.VerticalAlignment='Center'
}

function Set-InternalLink($Cell,[string]$Destination,[string]$Label) {
    $Cell.Hyperlink=[OfficeOpenXml.ExcelHyperLink]::new($Destination,$Label)
    $Cell.Value=$Label
    $Cell.Style.Font.UnderLine=$true
    $Cell.Style.Font.Color.SetColor([Drawing.ColorTranslator]::FromHtml('#145993'))
}

function Get-ReportColor([string]$Hex) {
    [Drawing.ColorTranslator]::FromHtml('#'+$Hex)
}

. (Join-Path $PSScriptRoot 'Layout.ps1')
. (Join-Path $PSScriptRoot 'Dashboard.ps1')

function Flush-TableRows($Page) {
    if (!$Page.Buffer.Count) { return }
    # EPPlus loads strings as literal values. The ImportExcel formula/URL inference path is never used.
    $null=$Page.Sheet.Cells[$Page.Next,1].LoadFromArrays($Page.Buffer)
    $Page.Next+=$Page.Buffer.Count
    $Page.Buffer.Clear()
}

# Reserve space for two customer evidence links per row. Keep all pages in
# this workbook so moving it never breaks a link or loses an overflow record.
function Get-ReportPageSize($Context,$Number) {
    if ($Number -eq 18) { return 1048572 }
    if ($Number -eq 20) {
        if ($Context.TestLongPageRows) { return $Context.TestLongPageRows }
    } elseif ($Context.TestPageRows) { return $Context.TestPageRows }
    if ($Number -in 27,28) { return 20000 } # Up to three links per row.
    return 25000
}

function Get-ReportSheetName($Number,[int]$Part) {
    $base=$script:SheetNames[$Number]
    if ($Part -eq 1) { return $base }
    return '{0}_{1:D3}' -f $base,$Part
}

# Index is zero-based across every worksheet in the table.
function Get-ReportCellAddress($Context,$Number,[long]$Index) {
    $limit=Get-ReportPageSize $Context $Number
    $sheet=Get-ReportSheetName $Number (1+[math]::Floor($Index/$limit))
    return "'$sheet'!A$(5+($Index%$limit))"
}

function Add-LongField($Context,$Page,$Column,$Field,[string]$Value) {
    $Context.LongCount++
    $ref=$Context.LongCount
    $source=$Page.Sheet.Cells[($Page.Rows+5),$Column].Address
    $destination=Get-ReportCellAddress $Context 20 $Context.Tables[20].Count
    $Page.FieldLinks.Add(@{Cell=$source; Destination=$destination; Label="Full value · $ref"})
    $encoding='Text'
    # XML controls and escaped Excel control sequences must round-trip literally.
    if ($Value -match '[\x00-\x1F\uFFFE\uFFFF]|_x[0-9a-f]{4}_') {
        $Value=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Value))
        $encoding='Base64'
    }
    $part=0
    for ($offset=0;$offset -lt $Value.Length;) {
        $length=[math]::Min(840,$Value.Length-$offset)
        if ([char]::IsHighSurrogate($Value[$offset+$length-1])) { $length-- }
        if (!$length) { throw 'Malformed Unicode in long field.' }
        $part++
        Add-ReportRow $Context 20 ([ordered]@{
            SourceSheet=$Page.Sheet.Name; SourceCell=$source; Field=$Field; Ref=$ref
            Part=$part; Encoding=$encoding; TextChunk=$Value.Substring($offset,$length)
        })
        $offset+=$length
    }
}

function Complete-TablePage($Context,$Page) {
    Flush-TableRows $Page
    $sheet=$Page.Sheet
    Format-TablePage $Page
    if ($Page.Number -eq 2) {
        for ($r=5;$r -lt $Page.Next;$r++) {
            $id=$sheet.Cells[$r,$Page.Positions.CustomerTenantId].Value
            foreach ($field in 'Timeline','GDAP') {
                $col=$Page.Positions[$field]
                if (!$col -or !$sheet.Cells[$r,$col].Value) { continue }
                $dest=$Context.Destinations[$field][$id]
                if ($dest) { Set-InternalLink $sheet.Cells[$r,$col] $dest "View $field" }
                else { $sheet.Cells[$r,$col].Value='No detail row' }
            }
        }
    } elseif ($Page.Number -eq 18) {
        for ($r=5;$r -lt $Page.Next;$r++) {
            $cell=$sheet.Cells[$r,1]
            $name=$cell.Text
            if ($name -in $script:SheetNames[2..29]) { Set-InternalLink $cell "'$name'!A1" $name }
        }
    } elseif ($Page.Number -eq 20) {
        for ($r=5;$r -lt $Page.Next;$r++) {
            $cell=$sheet.Cells[$r,$Page.Positions.SourceSheet]
            $addr=$sheet.Cells[$r,$Page.Positions.SourceCell].Value
            Set-InternalLink $cell "'$($cell.Value)'!$addr" $cell.Value
        }
    }
    foreach ($link in $Page.FieldLinks) { Set-InternalLink $sheet.Cells[$link.Cell] $link.Destination $link.Label }
}

function Save-ReportPackage($Package,[string]$Path) {
    $file=[IO.FileInfo]::new($Path+'.part')
    $Package.SaveAs($file)
    [IO.File]::Move($file.FullName,$Path,$true)
}

function Write-TableSheet($Context,$Package,[int]$Number) {
    $limit=Get-ReportPageSize $Context $Number
    $parts=[math]::Max(1,[int][math]::Ceiling($Context.Tables[$Number].Count/$limit))
    $page=New-TablePage $Context $Package $Number 1 $parts
    $count=0
    Read-ReportRows $Context $Number | ForEach-Object {
        $row=$_
        if ($page.Rows -ge $limit) {
            Complete-TablePage $Context $page
            $page=New-TablePage $Context $Package $Number ($page.Part+1) $parts
        }
        $count++
        if ($Number -in 3,14 -and $row.CustomerTenantId) {
            $key=if ($Number -eq 3) { 'GDAP' } else { 'Timeline' }
            if (!$Context.Destinations[$key][$row.CustomerTenantId]) {
                $Context.Destinations[$key][$row.CustomerTenantId]="'$($page.Sheet.Name)'!A$($page.Rows+5)"
            }
        }
        $values=[object[]]::new($page.Width)
        for ($i=0;$i -lt $page.Width;$i++) {
            $spec=$page.Columns[$i]; $name=$spec.Key
            $v=$row.$name
            if ($spec.Lookup -and $row.CustomerTenantId) { $v=$Context.Customers[$row.CustomerTenantId].Name }
            if ($name -eq 'Customer' -and !$spec.Original -and $row.CustomerTenantId) {
                $suffix=$Context.CustomerSuffixes[$row.CustomerTenantId]
                if ($suffix) {
                    if (!$v -or $v -eq $row.CustomerTenantId) { $v=$Context.Customers[$row.CustomerTenantId].Name }
                    $v="$v$suffix"
                }
            }
            # Only display direct audit attribution. Never borrow an IP or actor from a nearby sign-in.
            if ($Number -in 8,19,28 -and $name -in 'User','DirectIP' -and [string]::IsNullOrWhiteSpace($v)) {
                $v=if ($name -eq 'User' -and ![string]::IsNullOrWhiteSpace($row.UserObjectId)) {
                    "User ID $($row.UserObjectId)"
                } else { 'Not recorded' }
            }
            if ($null -eq $v) { continue }
            if ($Number -in 28,29 -and $name -in 'AccessLink','AppLink','RegistrationLink') {
                $destination=switch ($name) {
                    'AccessLink' { 29 }
                    'AppLink' { 28 }
                    'RegistrationLink' { 19 }
                }
                $label=switch ($name) {
                    'AccessLink' { 'View access' }
                    'AppLink' { 'View addition' }
                    'RegistrationLink' { 'View registration' }
                }
                $page.FieldLinks.Add(@{
                    Cell=$page.Sheet.Cells[($page.Rows+5),($i+1)].Address
                    Destination=Get-ReportCellAddress $Context $destination ([long]$v)
                    Label=$label
                })
                continue
            }
            if ($Number -ge 21 -and $name -match '^(Step[123])?AuditLink$') {
                $page.FieldLinks.Add(@{
                    Cell=$page.Sheet.Cells[($page.Rows+5),($i+1)].Address
                    Destination=Get-ReportCellAddress $Context 11 ([long]$v)
                    Label='View audit'
                })
                continue
            }
            if ($name -match 'Utc$') {
                $v=ConvertTo-UtcInstant $v
                if (!$v) { continue }
                if ($spec.Local) { $v=[TimeZoneInfo]::ConvertTimeFromUtc($v,$Context.Period.Zone) }
                if ($v.Year -lt 1900) { $v=$v.ToString('o') }
            }
            if ($v -is [string] -and ($v.Length -gt 32767 -or $v -match '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]')) {
                if ($Number -eq 20) { throw 'Invalid long field part.' }
                Add-LongField $Context $page ($i+1) $name $v
                continue
            }
            $values[$i]=$v
        }
        $page.Buffer.Add($values); $page.Rows++
        if ($page.Buffer.Count -ge 512) { Flush-TableRows $page }
    }
    Complete-TablePage $Context $page
    if ($count -ne $Context.Tables[$Number].Count -or $page.Part -ne $parts) { throw 'Report row reconciliation failed.' }
    if ($Number -notin 18,20) {
        $scope=if ($parts -eq 1) { 'on this worksheet' } else { "across $parts worksheets. Use Next and Previous on row 3" }
        Add-Method $Context $script:SheetNames[$Number] "$count rows total $scope."
    }
}

function Export-SecurityAssessmentReport($Context) {
    $label=($Context.Partner.Name -replace '[^a-zA-Z0-9._-]+','_').Trim('._')
    if (!$label) { $label='Partner' }
    $label=$label.Substring(0,[math]::Min(36,$label.Length))
    $prefix=if ($Context.Options.GraphOnly) { 'Graph' } else { 'CSP' }
    $Context.FileBase=($prefix+'-{0}-{1}-{2}-{3}-{4}') -f $label,$Context.Options.StartDate,$Context.Options.EndDate,$Context.Generated.ToString('yyyyMMddTHHmmssZ'),$(if ($Context.Partial) {'PARTIAL'} else {'COMPLETE'})
    $destination=Join-Path $Context.ReportFolder ($Context.FileBase+'.xlsx')
    $Context.Destinations=@{GDAP=@{};Timeline=@{}}
    $Context.CustomerSuffixes=Get-CustomerSuffixes $Context.Tables[2].Rows
    if ($Context.CustomerSuffixes.Count) {
        Add-Method $Context 'Shared customer names' 'Brackets distinguish tenants with matching customer names. The label uses the first eight tenant ID characters, or the full ID if needed. Expand level 2 for the full tenant ID and source customer name where present.'
    }
    $Context.LongCount=0
    $package=[OfficeOpenXml.ExcelPackage]::new()
    try {
        $tabs=if ($Context.Options.GraphOnly) { 1,10,11,12,13,16,17,18,19 } else { 1..19 }
        $tabs+=@(21..29)
        foreach ($number in $tabs) { $null=$package.Workbook.Worksheets.Add($script:SheetNames[$number]) }
        Write-Dashboard $Context $package.Workbook.Worksheets[$script:SheetNames[1]]
        # Render the index after the customer and evidence tables, and any long
        # fields last so the index can itself contain an oversized value.
        foreach ($index in (@(3..17)+@(19)+@(21..29)+@(2,18,20))) {
            if ($index -ne 20 -and $index -notin $tabs) { continue }
            if ($index -eq 20) {
                if (!$Context.LongCount) { continue }
                $dashboard=$package.Workbook.Worksheets[$script:SheetNames[1]]
                $bottom=if ($Context.Options.GraphOnly) { 64 } else { 88 }
                Add-OverviewLink $dashboard $bottom 9 12 "Long fields   /   $($Context.LongCount)" "'20_LongFields'!A1"
            }
            if ($index -eq 18 -and $Context.LongCount) {
                $chunks=$Context.Tables[20].Count
                $sheets=[math]::Ceiling($chunks/(Get-ReportPageSize $Context 20))
                Add-Method $Context '20_LongFields' "Fields $($Context.LongCount)   /   Parts $chunks   /   Worksheets $sheets. Follow a Full value link to the first part. Join parts by reference and part number without separators. Decode Base64 as UTF-8."
            }
            Write-Progress -Activity 'Building evidence workbook' -Status $script:SheetNames[$index]
            Write-TableSheet $Context $package $index
        }
        Save-ReportPackage $package $destination
    } finally {
        $package.Dispose()
        Write-Progress -Activity 'Building evidence workbook' -Completed
    }
    return $destination
}
