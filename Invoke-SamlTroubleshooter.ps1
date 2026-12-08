<#
.SYNOPSIS
  End-to-end SAML sign-in troubleshooter for Microsoft Entra ID: request, Entra, response and app, in one run.

.DESCRIPTION
  Reads a HAR of the whole login (or just a SAMLResponse / SAMLRequest) and checks every step of the flow:

    Timeline   every SAML step in order: app -> Entra (request) -> Entra errors -> response -> ACS POST -> app reply
    Request    the app's AuthnRequest: Issuer (Entity ID), ACS URL, binding, NameID policy, AuthnContext, signing
    Entra      AADSTS errors on Entra's pages, with the fix and the Request ID to look up in the Sign-in logs
    Response   status, issuer/tenant, audience, destination/recipient, time window, NameID, signatures, cert, claims
    Match      request <-> response: ID/InResponseTo, Entity ID/Audience, ACS URL/Destination, tenant,
               NameID format, AuthnContext, RelayState round trip, clocks
    App        what Entra sent vs what the app got, ACS status, redirect chain, session cookie, login loop, server clock
    Verdict    where the sign-in broke, and the values only you can confirm

  Read-only and offline: no network calls. Works on PowerShell 7+ and Windows PowerShell 5.1.

.PARAMETER HarFile
  HAR exported from DevTools (Network > tick 'Preserve log' > sign in > right-click > Save all as HAR with content).

.PARAMETER ResponseFile
  A file holding just the SAMLResponse (Base64 from DevTools 'Copy value', or decoded XML).
  With neither -HarFile nor -ResponseFile, the SAMLResponse is read from the clipboard.

.PARAMETER RequestFile
  Optional, without a HAR: a file (e.g. samlrequest.txt) holding the SAMLRequest. Any of these works:
    - the full Entra URL  (DevTools > the GET to login.microsoftonline.com/.../saml2 > right-click > Copy URL)
    - just the value      (DevTools > that row > Payload > right-click SAMLRequest > Copy value)
    - the decoded XML
  On its own it checks the request; with -ResponseFile it also compares the request with the response.

.PARAMETER Request
  Same as -RequestFile, but the URL or value is passed directly on the command line.
  A file name works here too (e.g. -Request .\samlrequest.txt).

.PARAMETER Acs
  Part of the ACS URL (e.g. 'saml/acs') to pick one app when the HAR holds more than one SAML sign-in.

.PARAMETER ExpectedEntityId
  Optional. The Entity ID configured in the APP. Turns 'confirm this yourself' into a PASS/FAIL check.

.PARAMETER ExpectedAcsUrl
  Optional. The ACS URL configured in the APP.

.PARAMETER ExpectedThumbprint
  Optional. Thumbprint of the Entra signing certificate uploaded to the APP.

.PARAMETER AppCertFile
  Optional. The Entra signing certificate the APP trusts, exported from the app's SAML settings:
  .cer (DER or Base64), .pem, plain Base64 text, or the Entra metadata XML the app imported.
  The script checks it is the certificate Entra signed with, and verifies the response's signature
  with it - exactly what the app does - which catches a certificate rollover the app missed.

.PARAMETER MetadataFile
  Optional. Entra's federation metadata XML for the app (Enterprise app > Single sign-on >
  SAML Certificates > Federation Metadata XML > Download). Lists the signing certificates Entra
  publishes, and is compared with the response and with -AppCertFile. The script stays offline:
  download the file yourself.

.PARAMETER ExportFolder
  Optional. Writes report.txt and the decoded saml-request.xml / saml-response.xml to this folder.

.PARAMETER Redact
  Masks user values (NameID, claim values) in the output so the report can be shared.
  Decoded XML is not exported with -Redact.

.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har
.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -ExpectedEntityId 'urn:my-app' -ExpectedAcsUrl 'https://app.contoso.com/saml/acs'
.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -Redact -ExportFolder .\saml-report
.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -ResponseFile .\samlresponse.txt
.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -RequestFile .\samlrequest.txt
.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -RequestFile .\samlrequest.txt -ResponseFile .\samlresponse.txt
.EXAMPLE
  pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -AppCertFile .\app-idp-cert.cer -MetadataFile .\entra-metadata.xml

.NOTES
  A HAR / SAMLResponse is a live login pass with personal data. Don't commit it or paste it online.
#>
[CmdletBinding()]
param(
  [string]$HarFile = '',
  [string]$ResponseFile = '',
  [string]$RequestFile = '',
  [string]$Request = '',
  [string]$Acs = '',
  [string]$ExpectedEntityId = '',
  [string]$ExpectedAcsUrl = '',
  [string]$ExpectedThumbprint = '',
  [string]$AppCertFile = '',
  [string]$MetadataFile = '',
  [string]$ExportFolder = '',
  [switch]$Redact
)

# SignedXml lives in a different assembly on PowerShell 7 vs Windows PowerShell 5.1
try   { Add-Type -AssemblyName System.Security.Cryptography.Xml -ErrorAction Stop }
catch { Add-Type -AssemblyName System.Security }

$dsig = 'http://www.w3.org/2000/09/xmldsig#'
$inv  = [Globalization.CultureInfo]::InvariantCulture
$idpPattern = '(?i)^https://(login\.microsoftonline\.(com|us)|login\.microsoft\.com|login\.windows\.net|login\.partner\.microsoftonline\.cn|login\.chinacloudapi\.cn)/'
$entraIssuerPattern = '^https://sts\.windows\.net/[0-9a-fA-F-]{36}/$'

# =====================================================================
#  Output helpers
# =====================================================================
$script:lines     = [Collections.Generic.List[string]]::new()
$script:fails     = 0
$script:warns     = 0
$script:area      = 'General'
$script:failAreas = [ordered]@{}

function Out-Line([string]$text = '', [string]$color = 'Gray') {
  Write-Host $text -ForegroundColor $color
  $script:lines.Add($text)
}
function Write-SamlSection([string]$title, [string]$area) {
  $script:area = $area
  Out-Line ''
  Out-Line "---- $title ----" 'Cyan'
}
function Hint($hint) { if ($hint) { Out-Line "       -> $hint" 'Yellow' } }
function Check($name, $actual, [bool]$ok, $hint) {
  if ($ok) { Out-Line ("[PASS] {0,-26} {1}" -f $name, $actual) 'Green'; return }
  $script:fails++
  $script:failAreas[$script:area] = 1 + [int]$script:failAreas[$script:area]
  Out-Line ("[FAIL] {0,-26} {1}" -f $name, $actual) 'Red'
  Hint $hint
}
function Warn($name, $msg, $hint) {
  $script:warns++
  Out-Line ("[WARN] {0,-26} {1}" -f $name, $msg) 'Yellow'
  Hint $hint
}
function Info($name, $msg) { Out-Line ("[INFO] {0,-26} {1}" -f $name, $msg) 'Gray' }
# Chained sign-in (app -> proxy IdP such as Okta -> Entra): expected differences, shown in Magenta; never a FAIL or WARN
function Note($name, $msg) { Out-Line ("[CHAIN] {0,-25} {1}" -f $name, $msg) 'Magenta' }

# Mask personal values when -Redact is on
function Hide-Value([string]$s) {
  if (-not $Redact -or -not $s) { return $s }
  if ($s -match '^https?://') { return $s }
  if ($s -match '^([^@\s]{1,2})[^@\s]*@(.+)$') { return "$($Matches[1])***@$($Matches[2])" }
  if ($s -match '^[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}$') { return $s.Substring(0, 8) + '-****' }
  if ($s.Length -le 2) { return '***' }
  return $s.Substring(0, 2) + '***'
}

# =====================================================================
#  Decoding / parsing helpers
# =====================================================================
function ToTime($s) {
  if (-not $s) { return $null }
  # PowerShell 7's ConvertFrom-Json already turns HAR dates into DateTime: keep their real time zone
  if ($s -is [DateTime]) {
    if ($s.Kind -eq [DateTimeKind]::Unspecified) { $s = [DateTime]::SpecifyKind($s, [DateTimeKind]::Utc) }
    return [DateTimeOffset]$s
  }
  try { return [DateTimeOffset]::Parse([string]$s, $inv) } catch { }
  return $null
}
function Fmt($t) { if ($t) { return '{0:yyyy-MM-dd HH:mm:ss}Z' -f $t.UtcDateTime } return '' }
function Short([string]$u, [int]$max = 80) { if ($u.Length -le $max) { return $u } return $u.Substring(0, $max) + '...' }
function Unesc([string]$s) { if (-not $s) { return '' } return [Uri]::UnescapeDataString($s.Replace('+', ' ')) }
function HtmlDec([string]$s) { return [Net.WebUtility]::HtmlDecode($s) }
function Norm([string]$v) { return ([Uri]::UnescapeDataString([string]$v)) -replace '\s', '' }

# SAML value -> XML text. Handles URL-encoding, Base64, and the DEFLATE used by the HTTP-Redirect binding.
function ConvertFrom-SamlValue([string]$v) {
  if (-not $v) { return '' }
  $v = [Uri]::UnescapeDataString($v.Trim())
  if ($v.StartsWith('<')) { return $v }
  $b64 = $v -replace '\s', ''
  switch ($b64.Length % 4) { 2 { $b64 += '==' } 3 { $b64 += '=' } }
  $bytes = [Convert]::FromBase64String($b64)
  $txt = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
  if ($txt.TrimStart().StartsWith('<')) { return $txt }
  $ds = [IO.Compression.DeflateStream]::new([IO.MemoryStream]::new($bytes), [IO.Compression.CompressionMode]::Decompress)
  $sr = [IO.StreamReader]::new($ds, [Text.Encoding]::UTF8)
  try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
}

# Comma stops PowerShell from unrolling the XmlDocument into its child nodes
function New-SamlXml([string]$text) {
  $d = [Xml.XmlDocument]::new()
  $d.PreserveWhitespace = $true
  $d.XmlResolver = $null
  $d.LoadXml($text)
  return , $d
}

# Element text or attribute value (.NET getters: PowerShell's XML adapter hides InnerText on attributes)
function Val($xp, $ctx) {
  if (-not $ctx) { return '' }
  $n = $ctx.SelectSingleNode($xp)
  if (-not $n) { return '' }
  if ($n.NodeType -eq [Xml.XmlNodeType]::Attribute) { $v = $n.get_Value() } else { $v = $n.get_InnerText() }
  return ([string]$v).Trim()
}

function Format-Xml([string]$text) {
  $c = [Xml.XmlDocument]::new(); $c.XmlResolver = $null; $c.LoadXml($text)
  $sw = [IO.StringWriter]::new()
  $st = [Xml.XmlWriterSettings]::new(); $st.Indent = $true
  $w = [Xml.XmlWriter]::Create($sw, $st)
  $c.Save($w); $w.Flush()
  return $sw.ToString()
}

function Read-AuthnRequest([string]$xmlText) {
  $d = New-SamlXml $xmlText
  $r = $d.DocumentElement
  [pscustomobject]@{
    Text         = $xmlText
    Type         = $r.LocalName
    ID           = $r.GetAttribute('ID')
    IssueInstant = ToTime $r.GetAttribute('IssueInstant')
    Destination  = $r.GetAttribute('Destination')
    Acs          = $r.GetAttribute('AssertionConsumerServiceURL')
    AcsIndex     = $r.GetAttribute('AssertionConsumerServiceIndex')
    Binding      = $r.GetAttribute('ProtocolBinding')
    ForceAuthn   = $r.GetAttribute('ForceAuthn')
    IsPassive    = $r.GetAttribute('IsPassive')
    Issuer       = Val "*[local-name()='Issuer']" $r
    NameIdFormat = Val "*[local-name()='NameIDPolicy']/@Format" $r
    AuthnCtx     = @($r.SelectNodes("*[local-name()='RequestedAuthnContext']/*[local-name()='AuthnContextClassRef']") | ForEach-Object { $_.get_InnerText().Trim() })
    Signed       = [bool]$r.SelectSingleNode("*[local-name()='Signature']")
  }
}

# Issuer of a SAMLResponse value (the assertion's, else the response's); '' if it can't be read
function Get-SamlIssuer([string]$value) {
  try {
    $d = New-SamlXml (ConvertFrom-SamlValue $value)
    $a = $d.SelectSingleNode("//*[local-name()='Assertion']")
    if ($a) { $i = Val "*[local-name()='Issuer']" $a; if ($i) { return $i } }
    return (Val "/*/*[local-name()='Issuer']" $d)
  } catch { return '' }
}

# ---------- Certificate helpers ----------
# Loads every certificate in a file: DER .cer, PEM, plain Base64, or an XML (metadata) with <X509Certificate> elements
function Read-CertFile([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { throw "File not found: $path" }
  $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $path).ProviderPath)
  $text  = [Text.Encoding]::UTF8.GetString($bytes)
  $b64s  = @()
  if ($text -match '<[^>]*X509Certificate') {
    $b64s = @([regex]::Matches($text, '(?s)<(?:[\w-]+:)?X509Certificate>(.*?)</(?:[\w-]+:)?X509Certificate>') | ForEach-Object { $_.Groups[1].Value })
  } elseif ($text -match '-----BEGIN CERTIFICATE-----') {
    $b64s = @([regex]::Matches($text, '(?s)-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----') | ForEach-Object { $_.Groups[1].Value })
  } elseif ($text.Trim() -match '^[A-Za-z0-9+/=\s]+$') {
    $b64s = @($text)
  }
  $list = [Collections.Generic.List[object]]::new()
  if ($b64s.Count) {
    foreach ($b in $b64s) {
      try { $list.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String(($b -replace '\s', '')))) } catch { }
    }
  } else {
    try { $list.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)) } catch { }
  }
  if ($list.Count -eq 0) { throw "No certificate found in $path (expected .cer, .pem, Base64, or metadata XML)" }
  return @($list | Group-Object Thumbprint | ForEach-Object { $_.Group[0] })
}
function Format-Cert($c) {
  $days = [int]($c.NotAfter - (Get-Date)).TotalDays
  $subj = $c.Subject -replace '^CN=', ''
  return ("{0}  {1}  expires {2:yyyy-MM-dd} ({3} days)" -f $c.Thumbprint, $subj, $c.NotAfter, $days)
}

# ---------- HAR helpers ----------
function Get-Header($msg, [string]$name) {
  if (-not $msg) { return @() }
  return @($msg.headers | Where-Object { $_.name -ieq $name } | ForEach-Object { [string]$_.value })
}
function Get-Body($entry) {
  $c = $entry.response.content
  if (-not $c -or -not $c.text) { return '' }
  if ($c.encoding -eq 'base64') {
    try { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$c.text)) } catch { return '' }
  }
  return [string]$c.text
}
function Get-FormParam($entry, [string]$name) {
  $p = @($entry.request.postData.params) | Where-Object { $_ -and $_.name -eq $name } | Select-Object -First 1
  if ($p) { return [string]$p.value }
  $t = [string]$entry.request.postData.text
  if ($t -match "(?:^|&)$name=([^&]*)") { return $Matches[1] }
  return ''
}
function Get-QueryParam([string]$url, [string]$name) {
  if ($url -match "[?&]$name=([^&#]*)") { return $Matches[1] }
  return ''
}
function ConvertFrom-JsString([string]$s) {
  $s = ($s -split '\\r\\n|\\n|\\r')[0]
  $s = [regex]::Replace($s, '\\u([0-9a-fA-F]{4})', { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
  return (HtmlDec ($s -replace '\\"', '"' -replace '\\/', '/')).Trim()
}
function Get-RedirectChain([int]$start) {
  $hops = [Collections.Generic.List[object]]::new()
  $idx = $start
  for ($n = 0; $n -lt 10; $n++) {
    $cur = $entries[$idx]
    $st  = [int]$cur.response.status
    $loc = Get-Header $cur.response 'location' | Select-Object -First 1
    if ($st -lt 300 -or $st -ge 400 -or -not $loc) { break }
    try { $abs = [Uri]::new([Uri][string]$cur.request.url, $loc).AbsoluteUri } catch { break }
    $next = -1
    for ($j = $idx + 1; $j -lt $entries.Count; $j++) {
      if ([string]$entries[$j].request.url -eq $abs) { $next = $j; break }
    }
    if ($next -lt 0) { $hops.Add([pscustomobject]@{ Index = -1; Url = $abs; Status = '(not in HAR)' }); break }
    $idx = $next
    $hops.Add([pscustomobject]@{ Index = $idx; Url = $abs; Status = [int]$entries[$idx].response.status })
  }
  return $hops.ToArray()
}
# Classifies where a redirect goes: 'idp' (back to Entra = rejected / session lost), 'error' (an error page), or '' (normal).
# Only the URL's PATH and its error-style query keys count - words inside parameters such as
# continue=/returnUrl= are ignored, and login/signin/authorize/sso are normal steps for many apps.
function Get-UrlVerdict([string]$url) {
  if (-not $url) { return '' }
  if ($url -match $idpPattern -or $url -match '[?&]SAMLRequest=') { return 'idp' }
  $path = $url; $query = ''
  try {
    $u = [Uri]$url
    if ($u.IsAbsoluteUri) { $path = $u.AbsolutePath; $query = $u.Query }
    else { $parts = $url -split '\?', 2; $path = $parts[0]; if ($parts.Count -gt 1) { $query = '?' + $parts[1] } }
  } catch { }
  if ($path -match '(?i)(^|[/_.-])(error|errors|denied|access-?denied|forbidden|unauthori[sz]ed|fail|failed|failure|invalid|reject|rejected|exception|oops|problem)([/_.-]|$)') { return 'error' }
  if ($query -match '(?i)[?&](error|error_code|errorcode|error_description|err|errormessage)=') { return 'error' }
  return ''
}

function Find-AppError([string]$body) {
  if (-not $body) { return '' }
  $plain = ($body -replace '(?is)<(script|style)[^>]*>.*?</\1>', ' ' -replace '<[^>]+>', ' ') -replace '\s+', ' '
  foreach ($pat in 'invalid audience', 'audience', 'invalid (saml|response|assertion|issuer)', 'signature', 'not signed',
                   'certificate|cert ', 'expired|NotOnOrAfter|clock|skew', 'user not found|unknown user|no account',
                   'not authorized|unauthori[sz]ed|access denied|forbidden', 'nameid|name id', 'replay|already used', 'exception') {
    $m = [regex]::Match($plain, "(?i).{0,40}($pat).{0,60}")
    if ($m.Success) { return $m.Value.Trim() }
  }
  return ''
}

# Common Entra errors on SAML sign-in, with the fix
$aadsts = @{
  '50011'  = "Reply URL mismatch: the ACS URL in the app's request must be listed exactly (scheme, host, path, trailing slash) under Basic SAML Configuration > Reply URL"
  '700016' = "App not found: the Issuer in the app's request must equal Basic SAML Configuration > Identifier (Entity ID) of an app in THIS tenant"
  '50105'  = "User isn't assigned to the app: add the user or a group under Enterprise app > Users and groups (or set 'Assignment required' to No)"
  '75011'  = "Auth method mismatch: the app's RequestedAuthnContext doesn't match how the user signed in - remove it from the app's SAML settings"
  '75005'  = "Not a valid SAML request: check the app's encoding/binding (HTTP-Redirect must be deflated + Base64, HTTP-POST Base64)"
  '750054' = "SAMLRequest missing: the app must send it as a query string (HTTP-Redirect) or form field (HTTP-POST)"
  '50076'  = "MFA required (Conditional Access or per-user MFA) - the user must complete MFA"
  '50079'  = "The user must register for MFA"
  '53003'  = "Blocked by Conditional Access - open the sign-in log entry > Conditional Access tab to see which policy"
  '50020'  = "The user's account isn't in this tenant - invite them as a guest or use a tenant account"
  '50058'  = "Silent sign-in (IsPassive=true) but the user isn't signed in - remove IsPassive from the app's request"
  '50126'  = "Wrong username or password"
  '50053'  = "Account locked (smart lockout) or sign-in blocked"
  '50057'  = "The user account is disabled"
}

# =====================================================================
#  1. Read the inputs
# =====================================================================
$entries = @(); $reqs = @(); $forms = @(); $posts = @(); $errs = @(); $appRedirects = @(); $idpPages = @()
$withBody = 0
$responseText = ''; $respSource = ''
$post = $null; $form = $null; $notSent = $false
$proxy = $null   # set only for a chained sign-in: app -> proxy IdP (e.g. Okta) -> Entra

if ($HarFile) {
  if (-not (Test-Path -LiteralPath $HarFile)) { throw "HAR file not found: $HarFile" }
  $har = Get-Content -LiteralPath $HarFile -Raw -Encoding UTF8 | ConvertFrom-Json
  $entries = @($har.log.entries)

  for ($i = 0; $i -lt $entries.Count; $i++) {
    $e      = $entries[$i]
    $url    = [string]$e.request.url
    $method = [string]$e.request.method
    $time   = ToTime $e.startedDateTime
    $body   = Get-Body $e
    $mime   = [string]$e.response.content.mimeType
    $isIdp  = $url -match $idpPattern
    if ($body) { $withBody++ }

    # Entra's own pages, for Sign-in log lookup (x-ms-request-id = 'Request ID' in the Sign-in logs)
    if ($isIdp) {
      $rid = Get-Header $e.response 'x-ms-request-id' | Select-Object -First 1
      if ($rid) { $idpPages += [pscustomobject]@{ Index = $i; Time = $time; Url = $url; RequestId = $rid } }
    }

    # Step 2: the app sends the browser to Entra
    $loc = Get-Header $e.response 'location' | Select-Object -First 1
    if ($loc -and $loc -match 'SAMLRequest=' -and -not $isIdp) {
      $appRedirects += [pscustomobject]@{ Index = $i; Time = $time; Url = $url; Status = $e.response.status }
    }

    # Step 3: SAMLRequest, HTTP-Redirect (query string) or HTTP-POST (form field)
    $rv = Get-QueryParam $url 'SAMLRequest'; $binding = 'HTTP-Redirect'; $rs = Get-QueryParam $url 'RelayState'
    if (-not $rv -and $method -eq 'POST') {
      $rv = Get-FormParam $e 'SAMLRequest'; $binding = 'HTTP-POST'; $rs = Get-FormParam $e 'RelayState'
    }
    if ($rv) {
      $parsed = $null; $perr = ''
      try { $parsed = Read-AuthnRequest (ConvertFrom-SamlValue $rv) } catch { $perr = $_.Exception.Message }
      $reqs += [pscustomobject]@{
        Index      = $i; Time = $time; Url = $url; Binding = $binding
        RelayState = (Unesc $rs)
        SigAlg     = (Unesc (Get-QueryParam $url 'SigAlg'))
        UrlSigned  = [bool](Get-QueryParam $url 'Signature')
        Req        = $parsed; ParseError = $perr
        RequestId  = (Get-Header $e.response 'x-ms-request-id' | Select-Object -First 1)
      }
    }

    # Step 5: Entra's page carrying the SAMLResponse in an auto-submit form
    if ($body -and $mime -notmatch 'javascript|css' -and $body.IndexOf('SAMLResponse', [StringComparison]::Ordinal) -ge 0) {
      $m = [regex]::Match($body, '(?is)<input[^>]*name="SAMLResponse"[^>]*value="([^"]+)"')
      if (-not $m.Success) { $m = [regex]::Match($body, '(?is)<input[^>]*value="([^"]+)"[^>]*name="SAMLResponse"') }
      if ($m.Success) {
        $rsm = [regex]::Match($body, '(?is)<input[^>]*name="RelayState"[^>]*value="([^"]*)"')
        $forms += [pscustomobject]@{
          Index      = $i; Time = $time; Url = $url
          Action     = (HtmlDec ([regex]::Match($body, '(?is)<form[^>]*action="([^"]+)"').Groups[1].Value))
          Value      = (HtmlDec $m.Groups[1].Value)
          RelayState = $(if ($rsm.Success) { HtmlDec $rsm.Groups[1].Value } else { '' })
          RequestId  = (Get-Header $e.response 'x-ms-request-id' | Select-Object -First 1)
        }
      }
    }

    # Step 6: the browser POSTs the SAMLResponse to the app's ACS URL
    if ($method -eq 'POST') {
      $sv = Get-FormParam $e 'SAMLResponse'
      if ($sv) {
        $posts += [pscustomobject]@{
          Index = $i; Time = $time; Url = $url; Value = $sv
          RelayState = (Unesc (Get-FormParam $e 'RelayState'))
          Entry = $e; Body = $body
        }
      }
    }

    # Entra error pages (AADSTS)
    if ($isIdp -and $body) {
      $msg = ''
      $m = [regex]::Match($body, '"strServiceExceptionMessage"\s*:\s*"((?:[^"\\]|\\.)*)"')
      if ($m.Success -and $m.Groups[1].Value) { $msg = $m.Groups[1].Value }
      if (-not $msg) {
        $m = [regex]::Match($body, 'AADSTS\d{5,7}:\s+[A-Z](?:[^"\\<]|\\.){10,400}')
        if ($m.Success) { $msg = $m.Value }
      }
      if ($msg) {
        $msg = ConvertFrom-JsString $msg
        $code = ''
        if ($msg -match 'AADSTS(\d{5,7})') { $code = $Matches[1] }
        $errs += [pscustomobject]@{
          Index = $i; Time = $time; Url = $url; Code = $code; Message = $msg
          RequestId     = (Get-Header $e.response 'x-ms-request-id' | Select-Object -First 1)
          CorrelationId = [regex]::Match($body, '"correlationId"\s*:\s*"([0-9a-fA-F-]{36})"').Groups[1].Value
        }
      }
    }
  }

  if ($Acs) {
    $posts = @($posts | Where-Object { $_.Url -like "*$Acs*" })
    $forms = @($forms | Where-Object { $_.Action -like "*$Acs*" })
    $reqs  = @($reqs  | Where-Object { -not $_.Req -or -not $_.Req.Acs -or $_.Req.Acs -like "*$Acs*" })
  }

  # Pick the response: the last ACS POST (the completed login), else Entra's form if it was never POSTed
  if ($posts.Count) {
    $post = $posts[-1]
    # Chained sign-in (e.g. Palo Alto CLM: app -> Okta -> Entra -> Okta -> app): the HAR has POSTs issued by Entra
    # AND by the proxy IdP. Check the Entra leg; the proxy -> app leg goes to 'Downstream'.
    # Only when both kinds are present - with Entra POSTs only (the normal case) the pick above stands.
    if ($posts.Count -gt 1) {
      $byIssuer  = @($posts | ForEach-Object { [pscustomobject]@{ P = $_; Issuer = (Get-SamlIssuer $_.Value) } })
      $fromEntra = @($byIssuer | Where-Object { $_.Issuer -match $entraIssuerPattern })
      $fromOther = @($byIssuer | Where-Object { $_.Issuer -and $_.Issuer -notmatch $entraIssuerPattern })
      if ($fromEntra.Count -and $fromOther.Count) {
        $post = $fromEntra[-1].P
        $down = @($fromOther | Where-Object { $_.P.Index -gt $post.Index })
        if (-not $down.Count) { $down = $fromOther }
        $pHost = ''; try { $pHost = ([Uri]$post.Url).Host } catch { }
        $allIss = ($down | ForEach-Object { $_.Issuer }) -join ' '
        $vendor = if ($allIss -match '(?i)okta\.com') { 'Okta' } elseif ($allIss -match '(?i)ping') { 'Ping' } elseif ($allIss -match '(?i)auth0') { 'Auth0' } else { 'proxy IdP' }
        $proxy = [pscustomobject]@{
          Vendor = $vendor; Host = $pHost; Name = $(if ($pHost) { "$vendor ($pHost)" } else { $vendor })
          Posts  = @($down | ForEach-Object { $_.P }); Issuers = @($down | ForEach-Object { $_.Issuer } | Select-Object -Unique)
        }
      }
    }
    $respSource = "ACS POST (HAR entry #$($post.Index))"
    $pn = Norm $post.Value
    $form = $forms | Where-Object { (Norm $_.Value) -eq $pn } | Select-Object -Last 1
    if (-not $form) { $form = $forms | Where-Object { $_.Index -lt $post.Index } | Select-Object -Last 1 }
    try { $responseText = ConvertFrom-SamlValue $post.Value } catch { $responseText = ''; $respErr = $_.Exception.Message }
  } elseif ($forms.Count) {
    $form = $forms[-1]; $notSent = $true
    $respSource = "Entra's page (HAR entry #$($form.Index)) - never POSTed to the app"
    try { $responseText = ConvertFrom-SamlValue $form.Value } catch { $responseText = ''; $respErr = $_.Exception.Message }
  }
}

# A SAMLRequest given outside a HAR: full Entra URL, the encoded value, or decoded XML
function New-RequestInput([string]$text, [string]$source) {
  $t = $text.Trim()
  $isUrl = $t -match 'SAMLRequest='
  $rv = $t
  if ($isUrl -and $t -match 'SAMLRequest=([^&#\s]+)') { $rv = $Matches[1] }
  $parsed = $null; $perr = ''
  try { $parsed = Read-AuthnRequest (ConvertFrom-SamlValue $rv) } catch { $perr = $_.Exception.Message }
  $rsq = ''; if ($isUrl -and $t -match '[?&]RelayState=([^&#\s]*)') { $rsq = Unesc $Matches[1] }
  $sa  = ''; if ($isUrl -and $t -match '[?&]SigAlg=([^&#\s]*)') { $sa = Unesc $Matches[1] }
  [pscustomobject]@{
    Index = -1; Time = $null; Url = $source
    Binding = $(if ($isUrl) { 'HTTP-Redirect' } else { 'value' })
    RelayState = $rsq; SigAlg = $sa; UrlSigned = ($isUrl -and $t -match '[?&]Signature=')
    Req = $parsed; ParseError = $perr; RequestId = ''
  }
}
function Read-InputFile([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { throw "File not found: $path" }
  $t = [string](Get-Content -LiteralPath $path -Raw)
  if (-not $t.Trim()) { throw "File is empty: $path" }
  return $t
}

$script:inputNotes = @()
if ($RequestFile) { $reqs = @($reqs) + (New-RequestInput (Read-InputFile $RequestFile) $RequestFile) }
if ($Request) {
  # -Request also accepts a file name (e.g. -Request .\samlrequest.txt), same as -RequestFile
  $isFile = $false
  try { $isFile = ($Request.Length -lt 260) -and (Test-Path -LiteralPath $Request -PathType Leaf) } catch { }
  if ($isFile) { $reqs = @($reqs) + (New-RequestInput (Read-InputFile $Request) $Request) }
  else         { $reqs = @($reqs) + (New-RequestInput $Request '-Request') }
}

$respRaw = ''
if ($ResponseFile) {
  $respRaw = Read-InputFile $ResponseFile
  $respSource = $ResponseFile
} elseif (-not $HarFile -and -not $Request -and -not $RequestFile) {
  $respRaw = [string](Get-Clipboard -Raw)
  if (-not $respRaw.Trim()) { throw 'Nothing to check. Use -HarFile, -ResponseFile, -RequestFile, or copy the SAMLResponse in DevTools (Copy value) first.' }
  $respSource = 'clipboard'
}
if ($respRaw) {
  if ($respRaw -match 'SAMLRequest=') {
    # A request URL where a response was expected: check it as the request
    $reqs = @($reqs) + (New-RequestInput $respRaw $respSource)
    $script:inputNotes += "$respSource holds a SAMLRequest URL, not a SAMLResponse - checked it as the request"
    $respSource = ''
  } else {
    try { $responseText = ConvertFrom-SamlValue $respRaw } catch { $respErr = $_.Exception.Message }
  }
}

# Parse the response
$x = $null
if ($responseText) {
  try { $x = New-SamlXml $responseText } catch { $respErr = $_.Exception.Message }
}
# A request value/XML where a response was expected (e.g. pasted into samlresponse.txt)
if ($x -and $x.DocumentElement.LocalName -match 'Request$') {
  $parsed = $null; $perr = ''
  try { $parsed = Read-AuthnRequest $responseText } catch { $perr = $_.Exception.Message }
  $reqs = @($reqs) + [pscustomobject]@{
    Index = -1; Time = $null; Url = $respSource; Binding = 'value'; RelayState = ''; SigAlg = ''; UrlSigned = $false
    Req = $parsed; ParseError = $perr; RequestId = ''
  }
  $script:inputNotes += "$respSource holds a SAML $($x.DocumentElement.LocalName), not a SAMLResponse - checked it as the request"
  $x = $null; $responseText = ''; $respSource = ''
}
$inResp = Val "/*/@InResponseTo" $x

# The request this response answers (by ID), else the last request seen
$req = $null
if ($inResp) { $req = $reqs | Where-Object { $_.Req -and $_.Req.ID -eq $inResp } | Select-Object -Last 1 }
# A request given as a file/value is compared with the response even when the IDs differ (the ID check then fails)
if (-not $req -and $x) { $req = $reqs | Where-Object { $_.Index -lt 0 -and $_.Req } | Select-Object -Last 1 }
$reqView = $req
if (-not $reqView -and -not $x -and $reqs.Count) { $reqView = $reqs[-1] }

# =====================================================================
#  2. Overview + timeline
# =====================================================================
Out-Line "SAML sign-in troubleshooter (Microsoft Entra ID)" 'Cyan'
if ($HarFile) {
  Info 'HAR' ("{0}  ({1} entries)" -f $HarFile, $entries.Count)
  Info 'Found' ("{0} SAML request(s), {1} Entra error(s), {2} Entra response page(s), {3} ACS POST(s)" -f $reqs.Count, $errs.Count, $forms.Count, $posts.Count)
}
if ($respSource) { Info 'Response from' $respSource }
if ($proxy) {
  Note 'Chained sign-in' "app -> $($proxy.Name) -> Entra -> $($proxy.Vendor) -> app"
  Note 'Checked below' "the Entra leg ($($proxy.Vendor) <-> Entra). The $($proxy.Vendor) -> app leg is in 'Downstream'"
}
$fileReq = $reqs | Where-Object { $_.Index -lt 0 } | Select-Object -Last 1
if ($fileReq) { Info 'Request from' $fileReq.Url }
foreach ($n in $script:inputNotes) { Warn 'Input' $n $null }
if ($Redact) { Info 'Redact' 'on - user values are masked' }

if ($HarFile) {
  Write-SamlSection 'Login timeline' 'Flow'
  if ($entries.Count -and $withBody -eq 0) {
    Warn 'HAR content' 'no response bodies saved' "Save with 'Save all as HAR WITH CONTENT' - without it Entra errors and Entra's response page can't be read"
  }
  $events = @()
  # Chained sign-in: steps of the proxy IdP <-> app leg are labelled 'P.' and shown in Magenta
  $pPostIdx = @(); $pValues = @(); $pChainIdx = @()
  if ($proxy) {
    $pPostIdx = @($proxy.Posts | ForEach-Object { $_.Index })
    $pValues  = @($proxy.Posts | ForEach-Object { Norm $_.Value })
    foreach ($pp in $proxy.Posts) { $pChainIdx += @(Get-RedirectChain $pp.Index | Where-Object { $_.Index -ge 0 } | ForEach-Object { $_.Index }) }
  }
  foreach ($a in $appRedirects) {
    $ev = [pscustomobject]@{ I = $a.Index; T = $a.Time; S = '2. App -> Entra'; D = "$($a.Status) $(Short $a.Url 70)"; C = 'White' }
    if ($proxy) {
      $al = Get-Header $entries[$a.Index].response 'location' | Select-Object -First 1
      if ($al -notmatch $idpPattern) { $ev.S = "P. App -> $($proxy.Vendor)"; $ev.C = 'Magenta' }
    }
    $events += $ev
  }
  foreach ($r in $reqs) {
    if ($r.Index -lt 0) { continue }
    $d = if ($r.Req) { "Issuer=$($r.Req.Issuer)  ID=$($r.Req.ID)" } else { "could not decode: $($r.ParseError)" }
    $ev = [pscustomobject]@{ I = $r.Index; T = $r.Time; S = "3. SAML request ($($r.Binding))"; D = $d; C = 'White' }
    if ($proxy -and $r.Url -notmatch $idpPattern) { $ev.S = "P. SAML request to $($proxy.Vendor)"; $ev.C = 'Magenta' }
    $events += $ev
  }
  foreach ($er in $errs) { $events += [pscustomobject]@{ I = $er.Index; T = $er.Time; S = '!  Entra error'; D = (Short $er.Message 90); C = 'White' } }
  foreach ($f in $forms) {
    $d = ''
    try {
      $fx = New-SamlXml (ConvertFrom-SamlValue $f.Value)
      $st = (Val "/*/*[local-name()='Status']/*[local-name()='StatusCode']/@Value" $fx) -replace '.*:', ''
      $d = "Status=$st  InResponseTo=$(Val '/*/@InResponseTo' $fx)  -> $(Short $f.Action 50)"
    } catch { $d = 'could not decode' }
    $ev = [pscustomobject]@{ I = $f.Index; T = $f.Time; S = '5. Entra sent SAMLResponse'; D = $d; C = 'White' }
    if ($proxy -and $pValues -contains (Norm $f.Value)) { $ev.S = "P. $($proxy.Vendor) sent SAMLResponse"; $ev.C = 'Magenta' }
    $events += $ev
  }
  foreach ($p in $posts) {
    $l = Get-Header $p.Entry.response 'location' | Select-Object -First 1
    $d = "$(Short $p.Url 60) -> $($p.Entry.response.status)"
    if ($l) { $d += " -> $(Short $l 40)" }
    $ev = [pscustomobject]@{ I = $p.Index; T = $p.Time; S = '6. POST to ACS'; D = $d; C = 'White' }
    if ($proxy -and $pPostIdx -contains $p.Index) { $ev.S = 'P. POST to app ACS'; $ev.C = 'Magenta' }
    $events += $ev
  }
  $chain = @()
  if ($post) {
    $chain = @(Get-RedirectChain $post.Index)
    foreach ($h in $chain) {
      if ($h.Index -ge 0) { $events += [pscustomobject]@{ I = $h.Index; T = (ToTime $entries[$h.Index].startedDateTime); S = '7. App redirect'; D = "$($h.Status) $(Short $h.Url 70)"; C = 'White' } }
    }
  }
  foreach ($ci in $pChainIdx) {
    $events += [pscustomobject]@{ I = $ci; T = (ToTime $entries[$ci].startedDateTime); S = 'P. App redirect'; D = "$($entries[$ci].response.status) $(Short ([string]$entries[$ci].request.url) 70)"; C = 'Magenta' }
  }
  if ($events.Count -eq 0) {
    Info 'Timeline' 'no SAML traffic found in the HAR'
  }
  foreach ($ev in ($events | Sort-Object I)) {
    $ts = if ($ev.T) { '{0:HH:mm:ss}' -f $ev.T.UtcDateTime } else { '--:--:--' }
    Out-Line ("  {0}  #{1,-4} {2,-28} {3}" -f $ts, $ev.I, $ev.S, $ev.D) $ev.C
  }
}

# =====================================================================
#  3. SAML request (app -> Entra)
# =====================================================================
Write-SamlSection "SAML request ($(if ($proxy) { $proxy.Vendor } else { 'app' }) -> Entra, step 3)" 'Request'
$q = $null
if (-not $reqView) {
  if ($inResp -and -not $HarFile) {
    Info 'Request' "not given (the response answers request ID $inResp) - add -RequestFile .\samlrequest.txt to check and compare it"
  } elseif ($inResp) {
    Warn 'Request' "not captured (response answers request ID $inResp)" "Start the capture BEFORE opening the app, with 'Preserve log' on"
  } elseif ($x) {
    Info 'Request' 'none - IdP-initiated sign-in (started from My Apps / Entra)'
  } else {
    Info 'Request' 'none captured'
  }
} elseif (-not $reqView.Req) {
  $how = if ($reqView.Index -ge 0) { 'capture the login again' } else { "copy it again: the whole URL (Copy URL) or the value (Payload > SAMLRequest > Copy value)" }
  Check 'Request decodes' $reqView.ParseError $false "The SAMLRequest is damaged, cut off or not SAML - $how"
} else {
  $q = $reqView.Req
  $where = if ($reqView.Index -ge 0) { "HAR entry #$($reqView.Index), $($reqView.Binding)" } else { "$($reqView.Url) ($($reqView.Binding))" }
  Info 'Captured' $where
  if ($q.Type -ne 'AuthnRequest') {
    Warn 'Request type' $q.Type "This is not a sign-in request (AuthnRequest) - e.g. LogoutRequest is sign-out. Copy the SAMLRequest from the sign-in instead"
  }
  if ($q.ID) { Info 'Request ID' $q.ID }
  if ($q.IssueInstant) { Info 'Issued' (Fmt $q.IssueInstant) }
  Check 'Issuer (Entity ID) sent' $q.Issuer ([bool]$q.Issuer) "The app must send its Entity ID as <Issuer>; Entra uses it to find the app"
  if ($ExpectedEntityId) {
    Check 'Issuer = -ExpectedEntityId' $q.Issuer ($q.Issuer -eq $ExpectedEntityId) "The app is sending a different Entity ID than you expect"
  }
  if ($q.Acs) {
    Check 'ACS URL uses HTTPS' $q.Acs ($q.Acs -like 'https://*' -or $q.Acs -like 'http://localhost*') "Entra only accepts HTTPS Reply URLs (except http://localhost)"
  } elseif ($q.AcsIndex) {
    Info 'ACS URL' "by index ($($q.AcsIndex)) - Entra uses the default Reply URL"
  } else {
    Info 'ACS URL' 'not in the request - Entra uses the default Reply URL'
  }
  if ($q.Destination -match '/([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})/') { Info 'Sent to tenant' $Matches[1] }
  elseif ($q.Destination) { Info 'Sent to' $q.Destination }
  if ($q.Binding -and $q.Binding -notmatch 'HTTP-POST') {
    Check 'Response binding asked' ($q.Binding -replace '.*:', '') $false "Entra only returns SAML responses with HTTP-POST - set the app to request HTTP-POST"
  }
  $nf = if ($q.NameIdFormat) { $q.NameIdFormat -replace '.*:', '' } else { '(any)' }
  Info 'NameID format asked' $nf
  if ($q.AuthnCtx.Count) { Info 'AuthnContext asked' (($q.AuthnCtx | ForEach-Object { $_ -replace '.*:', '' }) -join ', ') }
  if ($q.ForceAuthn -eq 'true') { Info 'ForceAuthn' 'true - Entra asks for credentials every time' }
  if ($q.IsPassive -eq 'true') { Warn 'IsPassive' 'true - Entra must not prompt' "Fails with AADSTS50058 if the user isn't already signed in" }
  if ($reqView.UrlSigned -or $q.Signed) {
    $alg = if ($reqView.SigAlg) { $reqView.SigAlg -replace '.*#', '' } else { 'embedded' }
    Info 'Request signed' "yes ($alg)"
    if ($alg -match 'sha1') { Warn 'Request SigAlg' $alg 'SHA-1 is weak - use SHA-256' }
  } else {
    Info 'Request signed' 'no (fine unless the Entra app requires signed requests)'
  }
  if ($reqView.RelayState) { Info 'RelayState sent' (Short $reqView.RelayState 70) }
}
$issuers = @($reqs | Where-Object { $_.Req -and $_.Req.Issuer } | ForEach-Object { $_.Req.Issuer } | Select-Object -Unique)
if ($proxy -and $issuers.Count -gt 1) {
  # Chained sign-in: the app's request to the proxy and the proxy's request to Entra carry different Issuers - expected.
  # Only requests that went to Entra must agree with each other.
  $toEntra = @($reqs | Where-Object { $_.Req -and $_.Req.Issuer -and $_.Url -match $idpPattern } | ForEach-Object { $_.Req.Issuer } | Select-Object -Unique)
  $toProxy = @($issuers | Where-Object { $toEntra -notcontains $_ })
  if ($toEntra.Count -gt 1) {
    Warn 'Different Entity IDs' ($toEntra -join '  |  ') "Requests sent to Entra used more than one Issuer. Only one matches the Entra app's Identifier - the config changed during the capture, or two apps are involved"
  }
  if ($toEntra.Count) { Note 'Issuer sent to Entra' "$($toEntra -join '  |  ')  (= Entra app Identifier)" }
  if ($toProxy.Count) { Note "Issuer sent to $($proxy.Vendor)" "$($toProxy -join '  |  ')  (the app's Entity ID at $($proxy.Vendor), not in Entra - expected)" }
} elseif ($issuers.Count -gt 1) {
  Warn 'Different Entity IDs' ($issuers -join '  |  ') "Requests in this capture used more than one Issuer. Only one matches the Entra app's Identifier - the app's config changed during the capture, or two apps are involved"
}

# =====================================================================
#  4. Entra ID
# =====================================================================
Write-SamlSection 'Entra ID (step 4)' 'Entra'
$successIndex = -1
if ($post) { $successIndex = $post.Index } elseif ($form) { $successIndex = $form.Index }
if (-not $HarFile) {
  Info 'Entra pages' 'not available without a HAR'
} elseif ($withBody -eq 0) {
  Info 'Entra pages' "can't be read - the HAR has no content"
} elseif ($errs.Count -eq 0 -and -not $x -and $reqs.Count) {
  # A request reached Entra, but nothing came back: neither an error page nor a response
  Warn 'No response from Entra' 'the request reached Entra, but no error and no SAMLResponse is in the capture' "Likely: the user didn't finish signing in (closed the tab / stopped at password or MFA), the error page came after the capture stopped, or the HAR was saved without content. Compare the request values in the Verdict with the Entra app"
  $lastReq = $reqs | Where-Object { $_.Index -ge 0 } | Select-Object -Last 1
  $lastIdp = $null
  if ($lastReq) { $lastIdp = $idpPages | Where-Object { $_.Index -ge $lastReq.Index } | Select-Object -Last 1 }
  if ($lastIdp) {
    Info 'Find it in Sign-in logs' "Request ID $($lastIdp.RequestId) at $(Fmt $lastIdp.Time) (last Entra page, #$($lastIdp.Index))"
  }
} elseif ($errs.Count -eq 0) {
  Check 'Entra errors' 'none on Entra pages' $true $null
} else {
  foreach ($er in $errs) {
    $fix = if ($er.Code -and $aadsts.ContainsKey($er.Code)) { $aadsts[$er.Code] } else { 'Look up the AADSTS code, then open the sign-in log entry for details' }
    $before = $reqs | Where-Object { $_.Index -le $er.Index -and $_.Req } | Select-Object -Last 1
    if ($before) {
      if ($er.Code -eq '700016') { $fix += " (the app sent Issuer '$($before.Req.Issuer)')" }
      if ($er.Code -eq '50011' -and $before.Req.Acs) { $fix += " (the app sent ACS URL '$($before.Req.Acs)')" }
    }
    $label = if ($er.Code) { "AADSTS$($er.Code)" } else { 'Entra error' }
    if ($successIndex -gt $er.Index) {
      Warn $label "#$($er.Index): $(Short $er.Message 100)" "An earlier attempt failed, then a later one succeeded. $fix"
    } else {
      Check $label "#$($er.Index): $(Short $er.Message 100)" $false $fix
    }
    $ids = @()
    if ($er.RequestId) { $ids += "Request ID $($er.RequestId)" }
    if ($er.CorrelationId) { $ids += "Correlation ID $($er.CorrelationId)" }
    if ($ids.Count) { Info 'Find it in Sign-in logs' (($ids -join ', ') + " at $(Fmt $er.Time)") }
  }
}
if ($form -and $form.RequestId) {
  Info 'Sign-in log Request ID' "$($form.RequestId) (the page that issued the response, $(Fmt $form.Time))"
}

# =====================================================================
#  5. SAML response
# =====================================================================
Write-SamlSection "SAML response (Entra -> $(if ($proxy) { $proxy.Vendor } else { 'app' }), step 5)" 'Response'
$asrt = $null; $audience = ''; $dest = ''; $recip = ''; $tenant = ''; $thumbs = @()
$sigInfo = @()   # each signature in the response, with the certificate it carries (for the Entra <-> app check)
$tIss = $null; $tBef = $null; $tAft = $null; $nameIdFmt = ''; $authCtx = ''

if (-not $x) {
  if ($respErr) { Check 'Response decodes' $respErr $false "The value was cut off or changed - copy it again with 'Copy value'" }
  elseif (-not $HarFile) { Info 'Response' 'not given - add -ResponseFile (or use -HarFile) to check it and compare it with the request' }
  else { Info 'Response' 'none in the capture - the sign-in stopped before Entra issued one (see Entra ID above)' }
} else {
  if ($x.DocumentElement.LocalName -ne 'Response') {
    Check 'Response type' $x.DocumentElement.LocalName $false 'Expected a samlp:Response'
  }

  $status    = Val "/*/*[local-name()='Status']/*[local-name()='StatusCode']/@Value" $x
  $subStatus = Val "/*/*[local-name()='Status']/*[local-name()='StatusCode']/*[local-name()='StatusCode']/@Value" $x
  $statusMsg = Val "/*/*[local-name()='Status']/*[local-name()='StatusMessage']" $x
  $ok = $status -like '*:Success'
  if ($ok) { Check 'Status' 'Success' $true $null }
  else {
    $script:area = 'Entra'
    $fix = 'Entra refused the sign-in - check Entra > Sign-in logs'
    if ($statusMsg -match 'AADSTS(\d{5,7})' -and $aadsts.ContainsKey($Matches[1])) { $fix = $aadsts[$Matches[1]] }
    Check 'Status' ("{0} {1} {2}" -f ($status -replace '.*:', ''), ($subStatus -replace '.*:', ''), $statusMsg).Trim() $false $fix
    $script:area = 'Response'
  }

  $respIssuer = Val "/*/*[local-name()='Issuer']" $x
  $asrt = $x.SelectSingleNode("//*[local-name()='Assertion']")
  $encrypted = [bool]$x.SelectSingleNode("//*[local-name()='EncryptedAssertion']")
  $issuer = if ($asrt) { Val "*[local-name()='Issuer']" $asrt } else { $respIssuer }
  if ($issuer -match '^https://sts\.windows\.net/([0-9a-fA-F-]{36})/$') { $tenant = $Matches[1] }
  Check 'Issuer (Entra tenant)' $issuer ([bool]$tenant) "Not an Entra ID issuer - the app may be wired to a different IdP"
  if ($asrt -and $respIssuer) {
    Check 'Response = Assertion issuer' $respIssuer ($respIssuer -eq $issuer) "Response and assertion come from different issuers"
  }

  $dest = Val "/*/@Destination" $x
  Check 'Destination present' $dest ([bool]$dest) $null
  if ($dest) { Check 'ACS URL uses HTTPS' $dest ($dest -like 'https://*' -or $dest -like 'http://localhost*') "Entra requires HTTPS Reply URLs (except http://localhost)" }
  $tIss = ToTime (Val "/*/@IssueInstant" $x)

  if (-not $asrt) {
    if ($encrypted) { Info 'Assertion' 'Encrypted (token encryption is on) - only the app can read it. Turn it off temporarily to inspect.' }
    elseif ($ok) { Check 'Assertion' 'none in the response' $false 'A successful response must carry an assertion' }
    else { Info 'Assertion' 'none - expected when the sign-in failed (see Status)' }
  } else {
    $audience = Val "*[local-name()='Conditions']/*[local-name()='AudienceRestriction']/*[local-name()='Audience']" $asrt
    $recip    = Val ".//*[local-name()='SubjectConfirmationData']/@Recipient" $asrt
    Check 'Audience present' $audience ([bool]$audience) "Entra sends the app's Identifier (Entity ID) here - set it in Basic SAML Configuration"
    Check 'Recipient = Destination' $recip ($recip -and $recip -eq $dest) "Both should be the Reply URL (ACS URL) from Basic SAML Configuration"
    if ($ExpectedEntityId) { Check 'Audience = -ExpectedEntityId' $audience ($audience -eq $ExpectedEntityId) "Entra's Identifier and the app's Entity ID differ - make them identical" }
    if ($ExpectedAcsUrl)   { Check 'Destination = -ExpectedAcsUrl' $dest ($dest -eq $ExpectedAcsUrl) "Entra's Reply URL and the app's ACS URL differ - make them identical" }

    $scdInResp = Val ".//*[local-name()='SubjectConfirmationData']/@InResponseTo" $asrt
    if ($inResp) {
      Check 'InResponseTo consistent' $inResp ($inResp -eq $scdInResp) "Response and SubjectConfirmationData disagree on the request ID"
      Info 'Login type' 'SP-initiated (started from the app)'
    } else {
      Info 'Login type' 'IdP-initiated (started from My Apps / Entra) - the app must allow unsolicited responses'
    }

    # Time
    $tBef = ToTime (Val "*[local-name()='Conditions']/@NotBefore" $asrt)
    $tAft = ToTime (Val "*[local-name()='Conditions']/@NotOnOrAfter" $asrt)
    $tScd = ToTime (Val ".//*[local-name()='SubjectConfirmationData']/@NotOnOrAfter" $asrt)
    if ($tIss -and $tBef -and $tAft) {
      $okWin = ($tIss -ge $tBef.AddMinutes(-5)) -and ($tIss -lt $tAft)
      Check 'Valid when issued' ("{0} -> {1}" -f (Fmt $tBef), (Fmt $tAft)) $okWin "Check the clock on the app server (NTP)"
    } else {
      Warn 'Validity window' 'NotBefore / NotOnOrAfter missing' $null
    }
    if ($tIss -and $tScd) { Check 'Delivery deadline' (Fmt $tScd) ($tScd -gt $tIss) "SubjectConfirmationData NotOnOrAfter is before IssueInstant" }
    if ($tAft -and $tAft -lt [DateTimeOffset]::UtcNow) { Info 'Expired now' 'normal for an old capture - a replay would be rejected' }

    # User
    $nameId    = Val ".//*[local-name()='Subject']/*[local-name()='NameID']" $asrt
    $nameIdFmt = (Val ".//*[local-name()='Subject']/*[local-name()='NameID']/@Format" $asrt) -replace '.*:', ''
    Check 'NameID' ("$(Hide-Value $nameId)  [$nameIdFmt]") ([bool]$nameId) "Set the Unique User Identifier in Attributes & Claims"
    if ($nameIdFmt -eq 'emailAddress' -and $nameId -notmatch '^[^@\s]+@[^@\s]+$') {
      Warn 'NameID format' "Format is emailAddress but the value isn't an email" "Change the source attribute or the NameID format"
    }
    if ($nameIdFmt -eq 'transient') {
      Warn 'NameID transient' 'changes on every sign-in' "If the app matches users by NameID, use persistent or emailAddress instead"
    }
    $authCtx = Val ".//*[local-name()='AuthnContextClassRef']" $asrt
    if ($authCtx) { Info 'Auth method' ($authCtx -replace '.*:', '') }
  }

  # Signatures (response and/or assertion)
  $sigs = @($x.GetElementsByTagName('Signature', $dsig))
  if ($sigs.Count -eq 0) {
    Check 'Signature' 'not present' $false "Unsigned responses must be rejected - check Signing Option in SAML Certificates"
  }
  foreach ($sig in $sigs) {
    $parent  = $sig.ParentNode
    $refUri  = Val "*[local-name()='SignedInfo']/*[local-name()='Reference']/@URI" $sig
    $alg     = (Val "*[local-name()='SignedInfo']/*[local-name()='SignatureMethod']/@Algorithm" $sig) -replace '.*#', ''
    $certB64 = (Val ".//*[local-name()='X509Certificate']" $sig) -replace '\s', ''
    $valid = $false; $cert = $null
    if ($certB64) {
      try {
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($certB64))
        $sx = [Security.Cryptography.Xml.SignedXml]::new($x)
        $sx.LoadXml($sig)
        $valid = $sx.CheckSignature($cert, $true)
      } catch { }
    }
    Check "Signature on <$($parent.LocalName)>" $(if ($valid) { 'valid' } else { 'INVALID' }) $valid "XML changed after signing, or it was copied/saved incompletely"
    Check 'Signs its own element' $refUri ($refUri -eq "#$($parent.GetAttribute('ID'))") "Reference URI doesn't point at the signed element - treat as tampered"
    if ($alg -match 'sha1') { Warn 'Algorithm' $alg "SHA-1 is weak - switch Signing Algorithm to SHA-256 if the app supports it" }
    else { Check 'Algorithm' $alg $true $null }
    if ($cert) {
      $days = [int]($cert.NotAfter - (Get-Date)).TotalDays
      Check 'Cert expiry' ("{0:yyyy-MM-dd} ({1} days left)" -f $cert.NotAfter, $days) ($days -gt 0) "Renew in Entra > SAML Certificates and upload the new cert to the app"
      if ($days -gt 0 -and $days -lt 60) { Warn 'Cert expiring soon' "$days days" "Add the new cert in the app before activating it in Entra" }
      $thumbs += $cert.Thumbprint
    }
    $sigInfo += [pscustomobject]@{ El = $sig; Where = $parent.LocalName; Cert = $cert; Valid = $valid }
  }
  if ($sigs.Count -gt 0 -and -not ($sigs | Where-Object { $_.ParentNode.LocalName -eq 'Assertion' })) {
    Info 'Signed part' 'Response only (assertion not signed) - fine if the app expects this'
  }
  $thumbs = @($thumbs | Select-Object -Unique)
  if ($ExpectedThumbprint -and $thumbs.Count) {
    $want = ($ExpectedThumbprint -replace '[\s:]', '').ToUpperInvariant()
    Check 'Thumbprint = expected' ($thumbs -join ', ') ($thumbs -contains $want) "The app trusts a different certificate than the one Entra signs with - upload the current Entra cert to the app"
  }

  # Claims
  if ($asrt) {
    Write-SamlSection 'Claims' 'Response'
    $attrs = @($asrt.SelectNodes(".//*[local-name()='Attribute']"))
    if ($attrs.Count -eq 0) { Info 'Claims' 'None - only NameID was sent' }
    $roles = @(); $groups = @(); $overage = $false; $claimTenant = ''
    foreach ($a in $attrs) {
      $full  = $a.GetAttribute('Name')
      $vals  = @($a.SelectNodes("*[local-name()='AttributeValue']") | ForEach-Object { $_.get_InnerText().Trim() })
      $label = if ($full -match '^https?://') { ($full.TrimEnd('/') -split '/')[-1] } else { $full }
      if ($label -match '^roles?$')          { $roles  += $vals }
      elseif ($label -match '^groups$')      { $groups += $vals }
      elseif ($label -match 'groups\.link$') { $overage = $true }
      if ($label -eq 'tenantid')             { $claimTenant = $vals -join '' }
      $safe = $label -match '^(tenantid|identityprovider|authnmethodsreferences|roles?)$'
      $show = @($vals | ForEach-Object { if ($safe) { $_ } else { Hide-Value $_ } })
      if (@($vals | Where-Object { $_ }).Count -eq 0) {
        Warn $label '(empty)' "The source attribute is blank for this user in Entra"
      } elseif ($vals.Count -eq 1) {
        Out-Line ("  {0,-28} {1}" -f $label, $show[0]) 'White'
      } else {
        Out-Line ("  {0,-28} ({1} values)" -f $label, $vals.Count) 'White'
        $show | ForEach-Object { Out-Line ("  {0,-28}   - {1}" -f '', $_) 'White' }
      }
    }
    if ($claimTenant -and $tenant) { Check 'tenantid claim = Issuer' $claimTenant ($claimTenant -eq $tenant) "Tenant in the claim and the issuer differ" }
    if ($roles.Count) { Info 'Roles' ("{0} role(s): {1}" -f $roles.Count, ($roles -join ', ')) }
    else { Info 'Roles' 'No role claim sent (assign app roles under Users and groups if the app needs them)' }
    if ($groups.Count) {
      $kind = if (@($groups | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' }).Count -eq $groups.Count) { 'object IDs' } else { 'names' }
      Info 'Groups' ("{0} group(s), sent as {1}" -f $groups.Count, $kind)
    } elseif (-not $overage) {
      Info 'Groups' 'No group claim sent (add one in Attributes & Claims if the app needs it)'
    }
    if ($overage) { Warn 'Group overage' "Entra sent 'groups.link' instead of the groups" "Filter the group claim to 'Groups assigned to the application'" }
  }
}

# =====================================================================
#  6. Request <-> Response
# =====================================================================
Write-SamlSection 'Request <-> Response' 'Match'
if (-not $x) {
  Info 'Compare' 'no response to compare'
} elseif ($req -and $req.Req) {
  $q = $req.Req
  $idHint = if ($inResp) { "The request and the response come from different sign-ins - copy both from the SAME login" } else { "The response is IdP-initiated (no InResponseTo), so it doesn't answer this request" }
  Check 'Request ID = InResponseTo' "$($q.ID)  =  $inResp" ($q.ID -eq $inResp) $idHint
  if ($asrt) {
    Check 'Request Issuer = Audience' "$($q.Issuer)  =  $audience" ($q.Issuer -eq $audience) "Entra put a different Entity ID in the Audience than the app asked with - the app will reject it as 'invalid audience'"
  }
  if ($q.Acs) {
    Check 'Request ACS = Destination' "$($q.Acs)  =  $dest" ($q.Acs -eq $dest) "Entra sent the response to a different URL than the app asked for - check Reply URL in Basic SAML Configuration"
  }
  if ($q.Destination -match '/([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})/' -and $tenant) {
    $rt = $Matches[1]
    Check 'Request tenant = Issuer' $rt ($rt -eq $tenant) "The app sent the request to one tenant but the response came from another"
  }
  if ($q.NameIdFormat -and $q.NameIdFormat -notmatch 'unspecified$' -and $nameIdFmt) {
    $wantFmt = $q.NameIdFormat -replace '.*:', ''
    Check 'NameID format as asked' "$wantFmt  =  $nameIdFmt" ($wantFmt -eq $nameIdFmt) "Set the NameID format in Attributes & Claims > Unique User Identifier to what the app asks for"
  }
  if ($q.AuthnCtx.Count -and $authCtx) {
    $okCtx = $q.AuthnCtx -contains $authCtx
    if ($okCtx) { Check 'AuthnContext as asked' ($authCtx -replace '.*:', '') $true $null }
    else { Warn 'AuthnContext' ("asked {0}, got {1}" -f (($q.AuthnCtx | ForEach-Object { $_ -replace '.*:', '' }) -join '/'), ($authCtx -replace '.*:', '')) "A strict app may reject this - remove RequestedAuthnContext from the app, or don't rely on it" }
  }
  if ($post -and ($req.RelayState -or $post.RelayState)) {
    Check 'RelayState round trip' (Short $post.RelayState 60) ($req.RelayState -eq $post.RelayState) "The app sent one RelayState and got another back - the app may lose where the user was going"
  }
  if ($q.IssueInstant -and $tIss) {
    $gap = ($tIss - $q.IssueInstant).TotalSeconds
    if ($gap -lt -60) {
      Warn 'Clocks' ("Entra's response is {0:N0}s BEFORE the app's request" -f -$gap) "The app server's clock is ahead - fix NTP on the app server"
    } else {
      Info 'Request -> response' ("{0:N0}s (includes the user typing password / MFA)" -f $gap)
    }
  }
} elseif ($inResp -and $HarFile) {
  Warn 'Request' "not in the HAR (InResponseTo $inResp)" "Start the capture before opening the app to compare both sides"
} elseif ($inResp) {
  Info 'Compare' "add -HarFile or -Request to compare with the app's request ($inResp)"
} elseif ($reqs.Count) {
  Warn 'Unsolicited response' 'the app sent a request, but this response answers none' "This response was IdP-initiated (e.g. from My Apps). Many apps reject unsolicited responses - start from the app instead"
} else {
  Info 'Compare' 'IdP-initiated - there is no request to compare'
}

# =====================================================================
#  7. App side
# =====================================================================
# =====================================================================
#  6b. Certificates: Entra (what signed the response / metadata) <-> app (what it trusts)
# =====================================================================
if ($AppCertFile -or $MetadataFile) {
  Write-SamlSection 'Certificates (Entra <-> app)' 'Cert'

  # The certificate Entra actually signed with (assertion signature first)
  $signer = $sigInfo | Where-Object { $_.Cert -and $_.Where -eq 'Assertion' } | Select-Object -First 1
  if (-not $signer) { $signer = $sigInfo | Where-Object { $_.Cert } | Select-Object -First 1 }
  $entraCert = if ($signer) { $signer.Cert } else { $null }
  if ($entraCert) { Info 'Entra signed with' (Format-Cert $entraCert) }
  elseif ($x) { Info 'Entra signed with' 'no certificate in the response signature' }
  else { Info 'Entra signed with' 'unknown - no response given (add -HarFile or -ResponseFile)' }

  # ---- Entra's federation metadata: what Entra publishes ----
  $mdCerts = @()
  if ($MetadataFile) {
    $md = $null
    try { $md = New-SamlXml ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $MetadataFile).ProviderPath).TrimStart([char]0xFEFF)) }
    catch { Check 'Metadata reads' $_.Exception.Message $false 'Download the Federation Metadata XML again from Entra > Single sign-on > SAML Certificates' }
    if ($md) {
      $mdEntity = Val "/*/@entityID" $md
      Info 'Metadata' "$MetadataFile  (entityID $mdEntity)"
      if ($issuer) {
        Check 'Metadata entityID = Issuer' $mdEntity ($mdEntity -eq $issuer) "The metadata is from a different tenant than the response - download it from this tenant's app"
      }
      $sso = @($md.SelectNodes("//*[local-name()='IDPSSODescriptor']/*[local-name()='SingleSignOnService']/@Location") | ForEach-Object { $_.get_Value() } | Select-Object -Unique)
      $rq = if ($req) { $req.Req } elseif ($reqView) { $reqView.Req } else { $null }
      if ($rq -and $rq.Destination -and $sso.Count) {
        $okSso = @($sso | Where-Object { $_ -ieq $rq.Destination }).Count -gt 0
        if ($okSso) { Check 'Request sent to SSO URL' $rq.Destination $true $null }
        else { Warn 'Request sent to SSO URL' "$($rq.Destination) is not in the metadata ($($sso -join ', '))" "Set the app's IdP sign-in URL to the Login URL from Entra's SAML settings" }
      }
      $nodes = @($md.SelectNodes("//*[local-name()='IDPSSODescriptor']/*[local-name()='KeyDescriptor'][not(@use) or @use='signing']//*[local-name()='X509Certificate']"))
      if ($nodes.Count -eq 0) { $nodes = @($md.SelectNodes("//*[local-name()='X509Certificate']")) }
      foreach ($n in $nodes) {
        try { $mdCerts += [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String(($n.get_InnerText() -replace '\s', ''))) } catch { }
      }
      $mdCerts = @($mdCerts | Group-Object Thumbprint | ForEach-Object { $_.Group[0] })
      foreach ($c in $mdCerts) {
        $tag = if ($entraCert -and $c.Thumbprint -eq $entraCert.Thumbprint) { '  <- signed this response' } else { '' }
        Info 'Entra publishes' ((Format-Cert $c) + $tag)
        if ($c.NotAfter -lt (Get-Date)) { Warn 'Metadata cert expired' $c.Thumbprint 'Remove expired certificates in Entra > SAML Certificates' }
      }
      if ($entraCert -and $mdCerts.Count) {
        Check 'Signing cert in metadata' $entraCert.Thumbprint ([bool]($mdCerts | Where-Object { $_.Thumbprint -eq $entraCert.Thumbprint })) "The response was signed with a certificate this metadata doesn't list - the metadata is old or from another app/tenant"
      }
      if ($mdCerts.Count -gt 1) {
        Info 'Rollover' "Entra publishes $($mdCerts.Count) signing certificates - the app should trust all of them until the rollover is finished"
      }
    }
  }

  # ---- The app: what it trusts ----
  if ($AppCertFile) {
    $appCerts = @()
    try { $appCerts = @(Read-CertFile $AppCertFile) }
    catch { Check 'App cert reads' $_.Exception.Message $false "Export Entra's certificate from the app's SAML settings as .cer / .pem / Base64, or give the metadata XML the app imported" }
    $appHasSigner = $entraCert -and ($appCerts | Where-Object { $_.Thumbprint -eq $entraCert.Thumbprint })
    foreach ($c in $appCerts) {
      Info 'App trusts' (Format-Cert $c)
      if ($c.NotAfter -lt (Get-Date)) {
        $exp = "$($c.Thumbprint) expired $('{0:yyyy-MM-dd}' -f $c.NotAfter)"
        # An expired spare next to the active certificate doesn't break sign-in; an expired only-cert does
        if ($appHasSigner) { Warn 'App cert expired' $exp 'Remove this old certificate from the app' }
        else { Check 'App cert expiry' $exp $false 'Upload the current Entra signing certificate to the app' }
      }
    }
    if ($appCerts.Count) {
      if ($entraCert) {
        $has = [bool]($appCerts | Where-Object { $_.Thumbprint -eq $entraCert.Thumbprint })
        Check 'App trusts signing cert' $entraCert.Thumbprint $has "The app has a different certificate than the one Entra signs with - upload Entra's active certificate (SAML Certificates > Certificate (Base64)) to the app"

        # Verify each signature with the APP's certificate(s), the way the app does (it ignores the cert inside the response)
        foreach ($si in $sigInfo) {
          $okApp = $false
          foreach ($c in $appCerts) {
            try {
              $sx = [Security.Cryptography.Xml.SignedXml]::new($x)
              $sx.LoadXml($si.El)
              if ($sx.CheckSignature($c, $true)) { $okApp = $true; break }
            } catch { }
          }
          $hint = if ($si.Valid) { "Valid with Entra's certificate but not with the app's: a certificate rollover the app missed. Upload Entra's active certificate to the app" } else { "The signature is broken in the response itself (see Signature above)" }
          Check "Sig on <$($si.Where)> w/ app cert" $(if ($okApp) { 'valid' } else { 'INVALID' }) $okApp $hint
        }
      }
      if ($mdCerts.Count) {
        foreach ($c in $appCerts) {
          if (-not ($mdCerts | Where-Object { $_.Thumbprint -eq $c.Thumbprint })) {
            Warn 'App cert not in metadata' $c.Thumbprint "Entra no longer publishes this certificate (old, deleted, or from another app/tenant) - replace it in the app"
          }
        }
        foreach ($c in $mdCerts) {
          $isSigner = $entraCert -and $c.Thumbprint -eq $entraCert.Thumbprint
          if (-not $isSigner -and -not ($appCerts | Where-Object { $_.Thumbprint -eq $c.Thumbprint })) {
            Warn 'App missing Entra cert' $c.Thumbprint "Entra also publishes this certificate. Add it to the app BEFORE making it active in Entra, or sign-ins break at the switch"
          }
        }
      }
    }
  } else {
    Info 'App cert' "add -AppCertFile (Entra's certificate exported from the app) to check the app trusts the right one"
  }
}

Write-SamlSection "$(if ($proxy) { "$($proxy.Vendor) side" } else { 'App side' }) (steps 6-7)" 'App'
if (-not $HarFile) {
  Info 'App side' 'needs -HarFile'
} elseif ($notSent) {
  Info 'Entra returned it in' $form.Url
  Check 'Browser POSTed to app' "no POST to $($form.Action) in the HAR" $false "The auto-submit form never reached the app: blocked by a browser extension/CSP, the tab was closed, or 'Preserve log' was off. Check the form action is the right ACS URL"
} elseif (-not $post) {
  Info 'App side' 'no POST to an ACS URL in the HAR'
} else {
  if ($form) {
    Info 'Entra returned it in' "$($form.Url) (#$($form.Index))"
    $same = (Norm $form.Value) -eq (Norm $post.Value)
    Check 'App got what Entra sent' $(if ($same) { 'identical' } else { 'DIFFERENT' }) $same "The SAMLResponse changed between Entra's page and the ACS POST (proxy, extension, or truncation)"
    if ($form.Action) { Check 'Form action = ACS POST' $post.Url ($form.Action -eq $post.Url) "The browser posted to a different URL than Entra's form targeted" }
    if ($form.RelayState -or $post.RelayState) {
      Check 'RelayState passed on' (Short $post.RelayState 60) ($form.RelayState -eq $post.RelayState) $null
    }
  }

  $pe  = $post.Entry
  $s   = [int]$pe.response.status
  $loc = Get-Header $pe.response 'location' | Select-Object -First 1
  Info 'ACS POST' "$($post.Url) (#$($post.Index))"
  # Judge the ACS reply by WHERE it sends the user, not by words in the URL:
  #   2xx                         -> accepted (a page or a form that continues the sign-in)
  #   3xx to the app / its own IdP-style login steps (e.g. Atlassian /login/authorize) -> accepted
  #   3xx back to Entra           -> rejected or session lost
  #   3xx to an error page        -> rejected
  #   4xx / 5xx                   -> the app errored
  $appFailed = $false
  if ($s -ge 200 -and $s -lt 300) {
    Check 'App accepted (HTTP)' "$s $($pe.response.statusText)" $true $null
  } elseif ($s -ge 300 -and $s -lt 400) {
    $locAbs = $loc
    try { if ($loc) { $locAbs = [Uri]::new([Uri][string]$post.Url, $loc).AbsoluteUri } } catch { }
    $v = Get-UrlVerdict $locAbs
    if ($v -eq 'idp') {
      $appFailed = $true
      Check 'App accepted (HTTP)' "$s -> $(Short $loc 100)" $false "The app sent you straight back to Entra - it rejected the response or didn't keep the session (see Login loop)"
    } elseif ($v -eq 'error') {
      $appFailed = $true
      Check 'App accepted (HTTP)' "$s -> $(Short $loc 100)" $false "Redirected to an error page - the app rejected the assertion or the user isn't authorized in the app"
    } else {
      Check 'App accepted (HTTP)' "$s redirect -> $(Short $loc 100)" $true $null
    }
  } elseif ($s -eq 0) {
    Warn 'App accepted (HTTP)' 'no reply recorded' "The request was cancelled or blocked (status 0) - check the browser console"
  } else {
    $appFailed = $true
    Check 'App accepted (HTTP)' "$s $($pe.response.statusText)" $false "The app errored handling the assertion - read its server log, and the error text below"
  }

  # Where the redirects ended up (the final word on success when the whole chain is in the HAR)
  $lastBad = $false
  if ($chain.Count) {
    $last = $chain[-1]
    $hopsTxt = ($chain | ForEach-Object { "$($_.Status) $(Short $_.Url 50)" }) -join '  ->  '
    Info 'Redirects' $hopsTxt
    $backToIdp = @($chain | Where-Object { $_.Index -ge 0 -and (Get-UrlVerdict $_.Url) -eq 'idp' }).Count -gt 0
    if ($last.Index -ge 0) {
      $ls = [int]$last.Status
      $lv = Get-UrlVerdict $last.Url
      $lastBad = $ls -ge 400 -or $lv -eq 'error' -or $backToIdp
      $why = if ($backToIdp) { "The redirects led back to Entra - the app didn't accept the sign-in or lost the session (see Login loop)" }
             else { "The sign-in ended on an error page - the app's reason is in its log or the page below" }
      if ($appFailed) { Info 'Landed on' "$ls $(Short $last.Url 70)" }   # already reported above
      else { Check 'Landed on' "$ls $(Short $last.Url 70)" (-not $lastBad) $why }
    } else {
      Info 'Landed on' "not in the HAR - can't follow the redirects (saved with a filter?)"
    }
  }

  # App's own error text (ACS reply, or the error page it ended on)
  $errText = ''
  if ($appFailed -or $s -lt 300) { $errText = Find-AppError $post.Body }
  if (-not $errText -and $chain.Count -and $chain[-1].Index -ge 0) {
    $le = $entries[$chain[-1].Index]
    if ($lastBad) { $errText = Find-AppError (Get-Body $le) }
  }
  if ($errText) { Warn 'App error text' $errText "This is the app's own message - map it to the matching check above" }
  else { Info 'App error text' 'none found (the reason may only be in the app server log)' }

  # Session cookie set by the ACS reply
  $cookies = @()
  foreach ($h in (Get-Header $pe.response 'set-cookie')) {
    foreach ($c in ($h -split "`n")) {
      if (-not $c.Trim()) { continue }
      $lc = $c.ToLowerInvariant()
      $ss = ''; if ($lc -match 'samesite=(\w+)') { $ss = $Matches[1] }
      $cookies += [pscustomobject]@{
        Name = ($c -split '=', 2)[0].Trim(); Secure = ($lc -match ';\s*secure'); HttpOnly = ($lc -match ';\s*httponly')
        SameSite = $ss; Cleared = ($lc -match 'max-age=0|expires=thu, 01[ -]jan[ -]1970')
      }
    }
  }
  if ($cookies.Count -eq 0) {
    foreach ($c in @($pe.response.cookies)) {
      if (-not $c -or -not $c.name) { continue }
      $cookies += [pscustomobject]@{ Name = $c.name; Secure = [bool]$c.secure; HttpOnly = [bool]$c.httpOnly; SameSite = [string]$c.sameSite; Cleared = $false }
    }
  }
  if ($cookies.Count -eq 0) {
    Info 'Session cookie' "none recorded on the ACS reply - the app set none, or the HAR was saved 'sanitized' (cookies removed)"
  } else {
    foreach ($c in $cookies) {
      $desc = "Secure=$($c.Secure) HttpOnly=$($c.HttpOnly) SameSite=$(if ($c.SameSite) { $c.SameSite } else { '(default Lax)' })"
      if ($c.Cleared) { Info "Cookie $($c.Name)" 'cleared by the app' }
      elseif ($c.SameSite -ieq 'none' -and -not $c.Secure) { Check "Cookie $($c.Name)" $desc $false "SameSite=None without Secure is dropped by browsers - add Secure" }
      elseif (-not $c.Secure -and $post.Url -like 'https://*') { Warn "Cookie $($c.Name)" $desc "Set Secure on session cookies served over HTTPS" }
      else { Info "Cookie $($c.Name)" $desc }
    }
  }

  # Login loop: the app sends the user back to Entra after the ACS POST
  $after = @($reqs | Where-Object { $_.Index -gt $post.Index })
  if ($after.Count) {
    Warn 'Login loop' "$($after.Count) new SAML request(s) after the ACS POST" "The app accepted the POST but didn't keep the session (cookie not set or blocked, SameSite, wrong domain/path) or rejected it silently - check the app log and its session cookie"
  } elseif ($posts.Count -gt 2) {
    Warn 'Many sign-ins' "$($posts.Count) ACS POSTs in one capture" "Repeated sign-ins usually mean a login loop - the app isn't keeping the session"
  }

  # App server clock (HTTP Date header of the ACS reply; may come from a CDN/proxy in front of the app)
  $dh = ToTime (Get-Header $pe.response 'date' | Select-Object -First 1)
  if ($dh -and $tIss) {
    if ($tBef -and $dh -lt $tBef) {
      Warn 'Server clock' "HTTP Date $(Fmt $dh) is before NotBefore $(Fmt $tBef)" "The app server's clock is behind - fix NTP (or allow clock skew in the app)"
    } elseif ($tAft -and $dh -ge $tAft) {
      Warn 'Server clock' "HTTP Date $(Fmt $dh) is after NotOnOrAfter $(Fmt $tAft)" "The app server's clock is ahead, or the response was posted too late"
    } else {
      Info 'Server clock' ("HTTP Date is {0:N0}s after IssueInstant - within the window" -f ($dh - $tIss).TotalSeconds)
    }
  }
}

# =====================================================================
#  7b. Downstream: proxy IdP -> app (chained sign-in only)
#  Not Entra's leg, so nothing here is a FAIL: expected values are [CHAIN] notes (Magenta);
#  only a clear error (non-Success status, 4xx/5xx, error page, loop back to Entra) is a WARN.
# =====================================================================
if ($proxy) {
  $script:area = 'Downstream'
  Out-Line ''
  Out-Line "---- Downstream: $($proxy.Vendor) -> app (not Entra; informational) ----" 'Magenta'
  $panw = $false
  foreach ($dp in $proxy.Posts) {
    $dx = $null
    try { $dx = New-SamlXml (ConvertFrom-SamlValue $dp.Value) } catch { }
    Note 'ACS POST (app)' "$($dp.Url) (#$($dp.Index))"
    if ($dp.Url -match '(?i)^https://[^/]*paloaltonetworks\.com/') { $panw = $true }
    if ($dx) {
      $dIss = Get-SamlIssuer $dp.Value
      Note 'Issuer' "$dIss  ($($proxy.Vendor), not Entra - expected)"
      $dAud = Val "//*[local-name()='Audience']" $dx
      if ($dAud) { Note 'Audience (app Entity ID)' $dAud }
      $dSt = Val "/*/*[local-name()='Status']/*[local-name()='StatusCode']/@Value" $dx
      if ($dSt -like '*:Success') { Note 'Status' 'Success' }
      else { Warn 'Status' ($dSt -replace '.*:', '') "$($proxy.Vendor) refused the sign-in to the app - check $($proxy.Vendor)'s System Log" }
    }
    $de = $dp.Entry
    $ds = [int]$de.response.status
    $dl = Get-Header $de.response 'location' | Select-Object -First 1
    if ($ds -ge 200 -and $ds -lt 300) {
      Note 'App reply' "$ds"
    } elseif ($ds -ge 300 -and $ds -lt 400) {
      $dAbs = $dl
      try { if ($dl) { $dAbs = [Uri]::new([Uri][string]$dp.Url, $dl).AbsoluteUri } } catch { }
      $dv = Get-UrlVerdict $dAbs
      if ($dv -eq 'idp') { Warn 'App reply' "$ds -> $(Short $dl 100)" "The app sent the user back to Entra - it didn't accept $($proxy.Vendor)'s response" }
      elseif ($dv -eq 'error') { Warn 'App reply' "$ds -> $(Short $dl 100)" "The app redirected to an error page - see its log" }
      else { Note 'App reply' "$ds redirect -> $(Short $dl 100)" }
      if ($dAbs -match '(?i)/am/[^?]*\?.*authIndexType=') {
        $tree = ''; if ($dAbs -match '(?i)[?&]authIndexValue=([^&]+)') { $tree = " '$(Unesc $Matches[1])'" }
        Note 'ForgeRock AM' "login journey$tree resumed after the ACS - normal; success is decided by the next /am/json/.../authenticate call"
      }
    } elseif ($ds -eq 0) {
      Info 'App reply' 'no reply recorded'
    } else {
      Warn 'App reply' "$ds $($de.response.statusText)" "The app errored handling $($proxy.Vendor)'s response - read the app's log"
    }
    $dChain = @(Get-RedirectChain $dp.Index)
    if ($dChain.Count -and $dChain[-1].Index -ge 0) {
      $dLast = $dChain[-1]
      $dBad = [int]$dLast.Status -ge 400 -or (Get-UrlVerdict $dLast.Url) -eq 'error'
      if ($dBad) { Warn 'Landed on' "$($dLast.Status) $(Short $dLast.Url 70)" "The sign-in to the app ended on an error page" }
      else { Note 'Landed on' "$($dLast.Status) $(Short $dLast.Url 70)" }
    }
  }
  if ($panw) {
    Note 'Known exception' "Palo Alto CLM: Entra -> Palo Alto's Okta (CIAM) -> CLM (ForgeRock AM). Okta's Issuer and the 302 into /am/?...PanSSO are expected, not errors"
  }
  Note 'Configured in' "$($proxy.Vendor) and the app, not in Entra. If users still can't get in, check $($proxy.Vendor)'s System Log and the app's log"
}

# =====================================================================
#  8. Verdict
# =====================================================================
Write-SamlSection 'Verdict' 'Verdict'
$areaText = [ordered]@{
  'Entra'    = 'Entra ID refused the sign-in (see Entra ID / Status)'
  'Request'  = "The app's SAML request is wrong (see SAML request)"
  'Response' = "Entra's SAML response has a problem (see SAML response)"
  'Match'    = "The response doesn't match what the app asked for (see Request <-> Response)"
  'Cert'     = "Certificate mismatch: the app's certificate or the metadata doesn't match what Entra signs with (see Certificates)"
  'App'      = 'Entra did its part; the problem is between the browser and the app (see App side)'
  'Flow'     = 'The capture is incomplete (see Login timeline)'
}
$lastQ = $null
if (-not $x) {
  $lr = if ($reqView) { $reqView } else { $reqs | Select-Object -Last 1 }
  if ($lr) { $lastQ = $lr.Req }
}
if ($script:fails -eq 0) {
  if (-not $x -and $lastQ -and -not $HarFile) {
    Out-Line "The request is well-formed. Check its values below against the Entra app." 'Green'
    Out-Line "Add -ResponseFile (or use -HarFile) to also check the response and compare both." 'Green'
  } elseif (-not $x -and $lastQ) {
    Out-Line "Entra got the app's request, but no response came back in this capture." 'Yellow'
    Out-Line "Check the request values below against the Entra app. If they all match, capture again and finish the sign-in." 'Yellow'
  } elseif (-not $x) {
    Out-Line 'No SAMLResponse to check. Capture the whole login again with Preserve log on, and save the HAR with content.' 'Yellow'
  } else {
    Out-Line "ALL CHECKS PASSED ($($script:warns) warning(s))." 'Green'
    Out-Line "If the app still fails, compare the values below with the app's config and read the app's server log." 'Green'
  }
} else {
  Out-Line "$($script:fails) check(s) FAILED, $($script:warns) warning(s)." 'Red'
  foreach ($k in $areaText.Keys) {
    if ($script:failAreas[$k]) { Out-Line ("  Broke at: {0}  [{1} fail(s)]" -f $areaText[$k], $script:failAreas[$k]) 'Red' }
  }
}
if ($proxy) {
  Out-Line "Chained sign-in through $($proxy.Name): the checks above are for the Entra leg ($($proxy.Vendor) <-> Entra)." 'Magenta'
  Out-Line "The $($proxy.Vendor) -> app leg is informational (see Downstream) and never fails this verdict." 'Magenta'
}

if ($lastQ) {
  # No response: the request is all we have, so compare it with the Entra app's settings
  Out-Line ''
  Out-Line "Check these in Entra (values from the app's request):" 'Cyan'
  if ($lastQ.Issuer) { Out-Line ("  Issuer      {0,-55} = Basic SAML Configuration > Identifier (Entity ID)  [else AADSTS700016]" -f $lastQ.Issuer) 'White' }
  if ($lastQ.Acs)    { Out-Line ("  ACS URL     {0,-55} = one of the Reply URLs, exactly  [else AADSTS50011]" -f $lastQ.Acs) 'White' }
  if ($lastQ.Destination -match '/([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})/') {
    Out-Line ("  Tenant      {0,-55} = the tenant where the Enterprise app lives" -f $Matches[1]) 'White'
  }
  if ($ExpectedEntityId -and $lastQ.Issuer -ne $ExpectedEntityId) {
    Out-Line "  Note: the app sent '$($lastQ.Issuer)', not -ExpectedEntityId '$ExpectedEntityId'." 'Red'
  }
}

if ($x) {
  Out-Line ''
  if ($proxy) { Out-Line "Confirm these against the Entra app's Basic SAML Configuration and $($proxy.Vendor)'s IdP settings ($($proxy.Vendor) is the 'app' Entra signs in to):" 'Cyan' }
  else { Out-Line "Confirm these against the app's config:" 'Cyan' }
  if ($audience) { Out-Line ("  Audience    {0,-55} = app's Entity ID / Identifier" -f $audience) 'White' }
  if ($dest)     { Out-Line ("  ACS URL     {0,-55} = app's Reply URL" -f $dest) 'White' }
  foreach ($t in $thumbs) { Out-Line ("  Thumbprint  {0,-55} = Entra > Single sign-on > SAML Certificates" -f $t) 'White' }
  if ($tenant)   { Out-Line ("  Tenant      {0,-55} = your Entra tenant ID" -f $tenant) 'White' }
  if (-not ($ExpectedEntityId -or $ExpectedAcsUrl -or $ExpectedThumbprint -or $AppCertFile)) {
    Out-Line "  Tip: pass -ExpectedEntityId / -ExpectedAcsUrl / -AppCertFile (or -ExpectedThumbprint) to check these automatically." 'DarkGray'
  }
}

# =====================================================================
#  9. Export
# =====================================================================
if ($ExportFolder) {
  New-Item -ItemType Directory -Force -Path $ExportFolder | Out-Null
  $reportPath = Join-Path $ExportFolder 'report.txt'
  [IO.File]::WriteAllLines([IO.Path]::GetFullPath($reportPath), $script:lines)
  $written = @($reportPath)
  if ($Redact) {
    Out-Line ''
    Out-Line 'Decoded XML not exported because -Redact is on (it holds user data).' 'DarkGray'
  } else {
    if ($x) {
      $p = Join-Path $ExportFolder 'saml-response.xml'
      try { [IO.File]::WriteAllText([IO.Path]::GetFullPath($p), (Format-Xml $responseText)); $written += $p } catch { }
    }
    $rq = if ($req) { $req } else { $reqView }
    if ($rq -and $rq.Req) {
      $p = Join-Path $ExportFolder 'saml-request.xml'
      try { [IO.File]::WriteAllText([IO.Path]::GetFullPath($p), (Format-Xml $rq.Req.Text)); $written += $p } catch { }
    }
  }
  Write-Host ''
  Write-Host "Exported: $($written -join ', ')" -ForegroundColor Cyan
  if (-not $Redact) { Write-Host "These files hold the user's data and a live token - don't share or commit them." -ForegroundColor Yellow }
}
