<#
.SYNOPSIS
  Checks a SAML response from Microsoft Entra ID - no settings needed.

.DESCRIPTION
  Everything is worked out from the response itself:
    - Status, Issuer format and tenant, Response/Assertion issuer match, tenantid claim
    - Audience present, Destination = Recipient, HTTPS, InResponseTo consistency
    - Validity window, signature (valid, points at the element it signs, algorithm), cert expiry
    - All claims, with role and group claims detected automatically, group overage, empty claims

  It prints the values only YOU can confirm (Audience, ACS URL, cert thumbprint) at the end,
  because those depend on how the app is configured.

  Works on PowerShell 7+ and Windows PowerShell 5.1.

  With -HarFile it also reads a whole exported login (HAR) and reports what the APP did
  after the response: the ACS POST's status code, any error text, and where it redirected -
  so you capture the Entra side AND the app side in one run.

.PARAMETER HarFile
  Optional. A HAR file exported from DevTools (Network > Save all as HAR).
  The script finds the SAMLResponse inside it automatically, checks it, and then shows
  the app's reply to the ACS POST. This is the best option when Entra says success
  (sign-in error code 0) but the app still fails.

.PARAMETER ResponseFile
  Optional. File holding just the SAMLResponse (raw Base64 from DevTools, or decoded XML).

.PARAMETER Acs
  Optional. Substring of the ACS URL (e.g. 'saml/acs') to pick the right POST in the HAR,
  if there is more than one SAML app in the capture.

  With neither -HarFile nor -ResponseFile, the SAMLResponse is read from the clipboard
  (DevTools > POST acs row > Payload > right-click SAMLResponse > Copy value).

.EXAMPLE
  pwsh -File .\Check-SamlResponse_HAR.ps1
.EXAMPLE
  pwsh -File .\Check-SamlResponse_HAR.ps1 -ResponseFile .\samlresponse.txt
.EXAMPLE
  pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har

.NOTES
  A SAMLResponse (and a HAR) is a live login pass. Don't commit them or paste them online.

  HOW TO SAVE A HAR:
    1. Open DevTools (F12) > Network. Tick 'Preserve log'.
    2. Do the login (in an InPrivate window so you start signed out).
    3. Right-click any row > 'Save all as HAR with content'. Save as login.har.
    4. Run:  pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har
#>
param(
  [string]$ResponseFile = '',
  [string]$HarFile = '',
  [string]$Acs = ''
)

# SignedXml lives in a different assembly on PowerShell 7 vs Windows PowerShell 5.1
try   { Add-Type -AssemblyName System.Security.Cryptography.Xml -ErrorAction Stop }
catch { Add-Type -AssemblyName System.Security }

$dsig = 'http://www.w3.org/2000/09/xmldsig#'
$script:fails = 0
$script:warns = 0

function Check($name, $actual, [bool]$ok, $hint) {
  if ($ok) {
    Write-Host ("[PASS] {0,-22} {1}" -f $name, $actual) -ForegroundColor Green
  } else {
    $script:fails++
    Write-Host ("[FAIL] {0,-22} {1}" -f $name, $actual) -ForegroundColor Red
    if ($hint) { Write-Host "       -> $hint" -ForegroundColor Yellow }
  }
}
function Warn($name, $msg, $hint) {
  $script:warns++
  Write-Host ("[WARN] {0,-22} {1}" -f $name, $msg) -ForegroundColor Yellow
  if ($hint) { Write-Host "       -> $hint" -ForegroundColor Yellow }
}
function Info($name, $msg) {
  Write-Host ("[INFO] {0,-22} {1}" -f $name, $msg) -ForegroundColor Gray
}

# ---------- 1. Load the response ----------
# $harApp is filled in from the HAR so the app-side section (step 8) can report what the app did.
$harApp = $null

function Get-FromHar($path, $acsHint) {
  if (-not (Test-Path $path)) { throw "HAR file not found: $path" }
  $har = Get-Content $path -Raw | ConvertFrom-Json
  $entries = @($har.log.entries)

  # The SAMLResponse is a POST form field. Find every entry that carries one.
  $hits = foreach ($e in $entries) {
    $params = @($e.request.postData.params)
    $sr = ($params | Where-Object { $_.name -eq 'SAMLResponse' } | Select-Object -First 1)
    if (-not $sr -and $e.request.postData.text -match 'SAMLResponse=([^&]+)') {
      $sr = [pscustomobject]@{ value = $Matches[1] }
    }
    if ($sr) { [pscustomobject]@{ Entry = $e; Value = $sr.value; Url = $e.request.url } }
  }
  $hits = @($hits)

  # Entra's side: the page Entra returned (e.g. /kmsi, /login.srf) carries the SAMLResponse in an
  # auto-submit form. Collect those too - they prove what Entra SENT, even if the browser never POSTed it.
  $issued = foreach ($e in $entries) {
    $body = $e.response.content.text
    if (-not $body -or $body -notmatch 'SAMLResponse') { continue }
    if ($e.response.content.encoding -eq 'base64') {
      try { $body = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($body)) } catch { continue }
    }
    $m = [regex]::Match($body, '(?is)<input[^>]*name="SAMLResponse"[^>]*value="([^"]+)"')
    if (-not $m.Success) { $m = [regex]::Match($body, '(?is)<input[^>]*value="([^"]+)"[^>]*name="SAMLResponse"') }
    if ($m.Success) {
      $action = [regex]::Match($body, '(?is)<form[^>]*action="([^"]+)"').Groups[1].Value
      [pscustomobject]@{ Url = $e.request.url; Action = [Net.WebUtility]::HtmlDecode($action); Value = [Net.WebUtility]::HtmlDecode($m.Groups[1].Value) }
    }
  }
  $issued = @($issued)
  if ($acsHint) { $issued = @($issued | Where-Object { $_.Action -like "*$acsHint*" }) }

  if ($acsHint) { $hits = @($hits | Where-Object { $_.Url -like "*$acsHint*" }) }

  if ($hits.Count -eq 0) {
    if ($issued.Count -eq 0) {
      if ($acsHint) { throw "No SAMLResponse matched -Acs '$acsHint'. Leave -Acs off to see all." }
      throw "No SAMLResponse found in the HAR (neither Entra's form nor the ACS POST). Was 'Preserve log' on during the whole login, and was it saved 'with content'?"
    }
    # Entra issued it, but the browser never sent it to the app
    $src = $issued[-1]
    Write-Host "Note: Entra returned a SAMLResponse (in $($src.Url)) but the HAR has no POST of it to the app." -ForegroundColor Yellow
    $script:harApp = [pscustomobject]@{ Url = $src.Action; Status = 0; StatusTx = ''; Location = ''; ErrText = ''; NotSent = $true; Issuer = $src.Url; SameAsSent = $null }
    return $src.Value
  }

  $pick = $hits[-1]   # the last one is the completed login
  if ($hits.Count -gt 1) {
    Write-Host "Note: $($hits.Count) SAMLResponse POSTs in the HAR; using the last ($($pick.Url)). Use -Acs to pick another." -ForegroundColor Yellow
  }

  # Did the app receive exactly what Entra sent? (catches truncation, proxies, extensions rewriting the form)
  $sent    = [Uri]::UnescapeDataString($pick.Value) -replace '\s', ''
  $fromIdp = $null; $same = $null
  if ($issued.Count) {
    $fromIdp = $issued[-1]
    $same = (($fromIdp.Value -replace '\s', '') -eq $sent) -or (@($issued | Where-Object { ($_.Value -replace '\s', '') -eq $sent }).Count -gt 0)
  }

  # What the app did with it: status code, redirect target, and any error text in the body.
  $e = $pick.Entry
  $loc = ($e.response.headers | Where-Object { $_.name -match '^location$' } | Select-Object -First 1).value
  $body = $e.response.content.text
  $errText = ''
  if ($body) {
    $plain = ($body -replace '<[^>]+>', ' ') -replace '\s+', ' '
    foreach ($pat in 'invalid audience','audience', 'signature', 'not signed', 'certificate|cert ', 'expired|NotOnOrAfter|clock|skew', 'user not found|unknown user|no account', 'not authorized|access denied|forbidden', 'nameid|name id', 'replay|already used') {
      $m = [regex]::Match($plain, "(?i).{0,40}($pat).{0,60}")
      if ($m.Success) { $errText = $m.Value.Trim(); break }
    }
  }
  $script:harApp = [pscustomobject]@{
    Url      = $pick.Url
    Status   = $e.response.status
    StatusTx = $e.response.statusText
    Location = $loc
    ErrText  = $errText
    NotSent  = $false
    Issuer   = $(if ($fromIdp) { $fromIdp.Url } else { '' })
    FormAct  = $(if ($fromIdp) { $fromIdp.Action } else { '' })
    SameAsSent = $same
  }
  return [Uri]::UnescapeDataString($pick.Value)
}

if ($HarFile) {
  $raw = Get-FromHar $HarFile $Acs
  Write-Host "Reading SAMLResponse from HAR: $HarFile" -ForegroundColor Cyan
} elseif ($ResponseFile) {
  if (-not (Test-Path $ResponseFile)) { throw "File not found: $ResponseFile" }
  $raw = Get-Content $ResponseFile -Raw
  Write-Host "Reading SAMLResponse from $ResponseFile" -ForegroundColor Cyan
} else {
  $raw = Get-Clipboard -Raw
  Write-Host "Reading SAMLResponse from the clipboard" -ForegroundColor Cyan
}
$raw = ([string]$raw).Trim()
if (-not $raw) { throw 'No SAMLResponse found. Copy it in DevTools (Copy value), or use -ResponseFile / -HarFile.' }

$x = [Xml.XmlDocument]::new()
$x.PreserveWhitespace = $true
if ($raw.StartsWith('<')) {
  $x.LoadXml($raw)
} else {
  $b64 = [Uri]::UnescapeDataString($raw) -replace '\s', ''
  if ($b64 -notmatch '^(PHNhbWxw|PD94)') {
    Warn 'Input' "Doesn't start like a SAMLResponse (PHNhbWxw / PD94)" "The start may be cut off - copy it again with 'Copy value'"
  }
  switch ($b64.Length % 4) { 2 { $b64 += '==' } 3 { $b64 += '=' } }
  $x.LoadXml([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)))
}

# Read an element's text or an attribute's value (calls .NET getters directly because
# PowerShell's XML adapter hides InnerText on attribute nodes)
function Val($xp, $ctx = $x) {
  $n = $ctx.SelectSingleNode($xp)
  if (-not $n) { return '' }
  if ($n.NodeType -eq [Xml.XmlNodeType]::Attribute) { $v = $n.get_Value() } else { $v = $n.get_InnerText() }
  return ([string]$v).Trim()
}
function ToTime($s) { if ($s) { try { return [DateTimeOffset]::Parse($s) } catch { } } return $null }

# ---------- 2. Response ----------
Write-Host ""
Write-Host "---- Response ----" -ForegroundColor Cyan

$status    = Val "/*/*[local-name()='Status']/*[local-name()='StatusCode']/@Value"
$subStatus = Val "/*/*[local-name()='Status']/*[local-name()='StatusCode']/*[local-name()='StatusCode']/@Value"
$statusMsg = Val "/*/*[local-name()='Status']/*[local-name()='StatusMessage']"
$ok = $status -like '*:Success'
$msg = if ($ok) { 'Success' } else { "$status $subStatus $statusMsg".Trim() }
Check 'Status' $msg $ok "Entra refused the sign-in. Look up the AADSTS code above, and check Entra > Sign-in logs"

$asrt = $x.SelectSingleNode("//*[local-name()='Assertion']")
if (-not $asrt) {
  if ($x.SelectSingleNode("//*[local-name()='EncryptedAssertion']")) {
    Info 'Assertion' 'Encrypted (token encryption is on) - only the app can read it. Turn it off temporarily to inspect.'
  } else {
    Check 'Assertion' 'none in the response' $false 'No assertion is sent when the sign-in failed - see Status'
  }
  Write-Host ""
  Write-Host "$($script:fails) failed, $($script:warns) warning(s). Stopped: no readable assertion." -ForegroundColor Red
  return
}

# Issuer: must be Entra's format, and the tenant must be consistent everywhere
$issuer     = Val "*[local-name()='Issuer']" $asrt
$respIssuer = Val "/*/*[local-name()='Issuer']"
$tenant = ''
if ($issuer -match '^https://sts\.windows\.net/([0-9a-fA-F-]{36})/$') { $tenant = $Matches[1] }
Check 'Issuer (Entra tenant)' $issuer ([bool]$tenant) "Not an Entra ID issuer - the app may be wired to a different IdP"
if ($respIssuer) {
  Check 'Response = Assertion issuer' $respIssuer ($respIssuer -eq $issuer) "Response and assertion come from different issuers"
}

# Audience / Destination / Recipient: must exist and agree with each other
$audience = Val "*[local-name()='Conditions']/*[local-name()='AudienceRestriction']/*[local-name()='Audience']" $asrt
$dest     = Val "/*/@Destination"
$recip    = Val ".//*[local-name()='SubjectConfirmationData']/@Recipient" $asrt
Check 'Audience present' $audience ([bool]$audience) "Entra sends the app's Identifier (Entity ID) here - set it in Basic SAML Configuration"
Check 'Destination present' $dest ([bool]$dest) $null
Check 'Recipient = Destination' $recip ($recip -and $recip -eq $dest) "Both should be the Reply URL (ACS URL) from Basic SAML Configuration"
if ($dest) {
  Check 'ACS URL uses HTTPS' $dest ($dest -like 'https://*') "Entra requires HTTPS Reply URLs (except http://localhost)"
}

# InResponseTo: SP-initiated if present, and both copies must match
$inResp    = Val "/*/@InResponseTo"
$scdInResp = Val ".//*[local-name()='SubjectConfirmationData']/@InResponseTo" $asrt
if ($inResp) {
  Check 'InResponseTo match' $inResp ($inResp -eq $scdInResp) "Response and SubjectConfirmationData disagree on the request ID"
  Info 'Login type' 'SP-initiated (started from the app)'
} else {
  Info 'Login type' 'IdP-initiated (started from My Apps / Entra) - the app must allow unsolicited responses'
}

# ---------- 3. Time ----------
Write-Host ""
Write-Host "---- Time ----" -ForegroundColor Cyan
$tIss  = ToTime (Val "/*/@IssueInstant")
$tBef  = ToTime (Val "*[local-name()='Conditions']/@NotBefore" $asrt)
$tAft  = ToTime (Val "*[local-name()='Conditions']/@NotOnOrAfter" $asrt)
$tScd  = ToTime (Val ".//*[local-name()='SubjectConfirmationData']/@NotOnOrAfter" $asrt)
if ($tIss -and $tBef -and $tAft) {
  $okWin = ($tIss -ge $tBef.AddMinutes(-5)) -and ($tIss -lt $tAft)
  Check 'Valid when issued' ("{0:u} -> {1:u}" -f $tBef.UtcDateTime, $tAft.UtcDateTime) $okWin "Check the clock on the app server (NTP)"
  Info 'Window length' ("{0:N0} min" -f ($tAft - $tBef).TotalMinutes)
} else {
  Warn 'Validity window' 'NotBefore / NotOnOrAfter missing' $null
}
if ($tIss -and $tScd) {
  Check 'Delivery deadline' ("{0:u}" -f $tScd.UtcDateTime) ($tScd -gt $tIss) "SubjectConfirmationData NotOnOrAfter is before IssueInstant"
}
if ($tAft -and $tAft -lt [DateTimeOffset]::UtcNow) {
  Info 'Expired now' 'Normal for an old capture - the app would reject it if replayed'
}

# ---------- 4. Subject ----------
Write-Host ""
Write-Host "---- User ----" -ForegroundColor Cyan
$nameId    = Val ".//*[local-name()='Subject']/*[local-name()='NameID']" $asrt
$nameIdFmt = (Val ".//*[local-name()='Subject']/*[local-name()='NameID']/@Format" $asrt) -replace '.*:', ''
Check 'NameID' ("$nameId  [$nameIdFmt]") ([bool]$nameId) "Set the Unique User Identifier in Attributes & Claims"
if ($nameIdFmt -eq 'emailAddress' -and $nameId -notmatch '^[^@\s]+@[^@\s]+$') {
  Warn 'NameID format' "Format is emailAddress but the value isn't an email" "Change the source attribute or the NameID format"
}
$authCtx = Val ".//*[local-name()='AuthnContextClassRef']" $asrt
if ($authCtx) { Info 'Auth method' ($authCtx -replace '.*:', '') }

# ---------- 5. Signature ----------
Write-Host ""
Write-Host "---- Signature ----" -ForegroundColor Cyan
$sigs = @($x.GetElementsByTagName('Signature', $dsig))
$thumbs = @()
if ($sigs.Count -eq 0) {
  Check 'Signature' 'not present' $false "Unsigned responses must be rejected - check Signing Option in SAML Certificates"
}
foreach ($sig in $sigs) {
  $parent   = $sig.ParentNode
  $where    = $parent.LocalName
  $refUri   = Val "*[local-name()='SignedInfo']/*[local-name()='Reference']/@URI" $sig
  $alg      = (Val "*[local-name()='SignedInfo']/*[local-name()='SignatureMethod']/@Algorithm" $sig) -replace '.*#', ''
  $certB64  = (Val ".//*[local-name()='X509Certificate']" $sig) -replace '\s', ''

  $valid = $false
  $cert  = $null
  if ($certB64) {
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($certB64))
    $sx = [Security.Cryptography.Xml.SignedXml]::new($x)
    $sx.LoadXml($sig)
    try { $valid = $sx.CheckSignature($cert, $true) } catch { }
  }
  Check "Signature on <$where>" $(if ($valid) { 'valid' } else { 'INVALID' }) $valid "XML changed after signing, or it was copied/saved incompletely"

  # The signature must cover the element it sits in (guards against signature-wrapping)
  $parentId = $parent.GetAttribute('ID')
  Check 'Signs its own element' $refUri ($refUri -eq "#$parentId") "Reference URI doesn't point at the signed element - treat as tampered"

  if ($alg -match 'sha1') { Warn 'Algorithm' $alg "SHA-1 is weak - switch Signing Algorithm to SHA-256 if the app supports it" }
  else { Check 'Algorithm' $alg $true $null }

  if ($cert) {
    $days = [int]($cert.NotAfter - (Get-Date)).TotalDays
    Check 'Cert expiry' ("{0:yyyy-MM-dd} ({1} days left)" -f $cert.NotAfter, $days) ($days -gt 0) "Renew in Entra > SAML Certificates and upload the new cert to the app"
    if ($days -gt 0 -and $days -lt 60) { Warn 'Cert expiring soon' "$days days" "Plan the rollover: add the new cert in the app before activating it in Entra" }
    $thumbs += $cert.Thumbprint
  }
}
if (-not ($sigs | Where-Object { $_.ParentNode.LocalName -eq 'Assertion' })) {
  if ($sigs.Count -gt 0) { Info 'Signed part' 'Response only (assertion not signed) - fine if the app expects this' }
}

# ---------- 6. Claims ----------
Write-Host ""
Write-Host "---- Claims ----" -ForegroundColor Cyan
$attrs = @($asrt.SelectNodes(".//*[local-name()='Attribute']"))
if ($attrs.Count -eq 0) { Info 'Claims' 'None - only NameID was sent' }
$roles = @(); $groups = @(); $overage = $false; $claimTenant = ''
foreach ($a in $attrs) {
  $full  = $a.GetAttribute('Name')
  $vals  = @($a.SelectNodes("*[local-name()='AttributeValue']") | ForEach-Object { $_.get_InnerText().Trim() })
  # Works for URI names, urn:oid names and plain names
  $label = if ($full -match '^https?://') { ($full.TrimEnd('/') -split '/')[-1] } else { $full }

  if ($label -match '^roles?$')          { $roles  += $vals }
  elseif ($label -match '^groups$')      { $groups += $vals }
  elseif ($label -match 'groups\.link$') { $overage = $true }
  if ($label -eq 'tenantid')             { $claimTenant = $vals -join '' }

  if (@($vals | Where-Object { $_ }).Count -eq 0) {
    Warn $label '(empty)' "The source attribute is blank for this user in Entra"
  } elseif ($vals.Count -eq 1) {
    Write-Host ("  {0,-26} {1}" -f $label, $vals[0])
  } else {
    Write-Host ("  {0,-26} ({1} values)" -f $label, $vals.Count)
    $vals | ForEach-Object { Write-Host ("  {0,-26}   - {1}" -f '', $_) }
  }
}

if ($claimTenant -and $tenant) {
  Check 'tenantid claim = Issuer' $claimTenant ($claimTenant -eq $tenant) "Tenant in the claim and the issuer differ"
}
if ($roles.Count)  { Info 'Roles'  ("{0} role(s): {1}" -f $roles.Count, ($roles -join ', ')) }
else               { Info 'Roles'  'No role claim sent (assign app roles under Users and groups if the app needs them)' }
if ($groups.Count) {
  $kind = if (@($groups | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' }).Count -eq $groups.Count) { 'object IDs' } else { 'names' }
  Info 'Groups' ("{0} group(s), sent as {1}" -f $groups.Count, $kind)
} elseif (-not $overage) {
  Info 'Groups' 'No group claim sent (add one in Attributes & Claims if the app needs it)'
}
if ($overage) {
  Warn 'Group overage' "Entra sent 'groups.link' instead of the groups (user is in too many groups)" "Filter the group claim to 'Groups assigned to the application'"
}

# ---------- 7. App side (from the HAR) ----------
# Entra 'error code 0' means Entra succeeded; this shows what the APP did with the response.
if ($harApp) {
  Write-Host ""
  Write-Host "---- App side (what happened after the response) ----" -ForegroundColor Cyan
  if ($harApp.Issuer) { Info 'Entra returned it in' $harApp.Issuer }
  if ($harApp.NotSent) {
    Check 'Browser POSTed to app' "no POST to $($harApp.Url) in the HAR" $false "The auto-submit form never reached the app: blocked by a browser extension/CSP, the tab was closed, or 'Preserve log' was off. Check the form action above is the right ACS URL"
  } else {
  $s = [int]$harApp.Status
  Info 'ACS POST'   $harApp.Url
  if ($null -ne $harApp.SameAsSent) {
    Check 'App got what Entra sent' $(if ($harApp.SameAsSent) { 'identical' } else { 'DIFFERENT' }) $harApp.SameAsSent "The SAMLResponse changed between Entra's page and the ACS POST (proxy, extension, or truncation)"
  }
  if ($s -ge 200 -and $s -lt 300) {
    Check 'App accepted (HTTP)' "$s $($harApp.StatusTx)" $true $null
  } elseif ($s -ge 300 -and $s -lt 400) {
    # A redirect can be success (into the app) or a bounce to an error/login page
    $toError = $harApp.Location -match '(?i)error|denied|fail|login|signin|sso'
    Check 'App accepted (HTTP)' "$s -> $($harApp.Location)" (-not $toError) "Redirected to an error/login page - the app rejected the assertion or the user isn't authorized"
  } else {
    Check 'App accepted (HTTP)' "$s $($harApp.StatusTx)" $false "The app errored handling the assertion - read its server log, and the error text below"
  }
  if ($harApp.ErrText) {
    Warn 'App error text' $harApp.ErrText "This is the app's own message - map it to the matching check above"
  } else {
    Info 'App error text' 'none found in the page body (the reason may only be in the app server log)'
  }
  }
}

# ---------- 8. Summary ----------
Write-Host ""
if ($script:fails -eq 0) {
  Write-Host "ALL CHECKS PASSED ($($script:warns) warning(s)) - the response is well-formed and correctly signed by Entra." -ForegroundColor Green
} else {
  Write-Host "$($script:fails) check(s) FAILED, $($script:warns) warning(s) - see the hints above." -ForegroundColor Red
}
Write-Host ""
Write-Host "Confirm these against the app's config (only you can):" -ForegroundColor Cyan
Write-Host ("  Audience    {0,-55} = app's Entity ID / Identifier" -f $audience)
Write-Host ("  ACS URL     {0,-55} = app's Reply URL" -f $dest)
foreach ($t in ($thumbs | Select-Object -Unique)) {
  Write-Host ("  Thumbprint  {0,-55} = Entra > Single sign-on > SAML Certificates" -f $t)
}
if ($tenant) { Write-Host ("  Tenant      {0,-55} = your Entra tenant ID" -f $tenant) }