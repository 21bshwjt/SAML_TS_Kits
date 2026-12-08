<a id="top"></a>

<div align="center">

# 🔐 SAML TS Kits · Entra ID SAML Troubleshooter

**PowerShell scripts that check a Microsoft Entra ID SAML sign-in end to end: the app's request, Entra's errors, the signed response, and what the app did with it. Each check is a plain PASS / FAIL / WARN line with the fix, ending in a verdict on where the sign-in broke. No setup, no modules, no config.**

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/)
[![Entra ID](https://img.shields.io/badge/Microsoft-Entra_ID-0078D4?logo=microsoft&logoColor=white)](https://learn.microsoft.com/entra/identity/enterprise-apps/plan-sso-deployment)
[![SAML](https://img.shields.io/badge/Protocol-SAML_2.0-6E40C9)](https://learn.microsoft.com/entra/identity-platform/single-sign-on-saml-protocol)
[![Input](https://img.shields.io/badge/Input-HAR_%7C_SAMLRequest_%7C_SAMLResponse-E44D26)](https://learn.microsoft.com/azure/azure-portal/capture-browser-trace)
[![No modules](https://img.shields.io/badge/Dependencies-none-2EA44F)](#prerequisites)
[![Stars](https://img.shields.io/github/stars/21bshwjt/SAML_TS_Kits?style=social)](https://github.com/21bshwjt/SAML_TS_Kits/stargazers)
[![Forks](https://img.shields.io/github/forks/21bshwjt/SAML_TS_Kits?style=social)](https://github.com/21bshwjt/SAML_TS_Kits/network/members)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Follow_me-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/bshwjt/)

[Quick start](#quick-start) · [Sample output](#sample-output) · [How it works](#how-it-works) · [Sign-in flows](AUTH-FLOWS.md) · [What gets checked](#checks) · [Troubleshooting](#troubleshooting)

</div>

---

<a id="toc"></a>
## 📑 Table of contents

- 💡 [Why?](#why)
- ✨ [Features](#features)
- 🖥 [Sample output](#sample-output)
- 🏗 [How it works](#how-it-works)
- 🔀 [Sign-in flows: direct, IdP-initiated, chained via Okta](AUTH-FLOWS.md) *(separate page)*
- 📋 [Prerequisites](#prerequisites)
- 🚀 [Quick start](#quick-start)
- 🎥 [Step 1 · Capture the login](#step-1)
- 🧪 [Step 2 · Run the check](#step-2)
- 📖 [Step 3 · Read the result](#step-3)
- 🔁 [Step 4 · Replay test (optional)](#step-4)
- ✅ [What gets checked](#checks)
- 🧯 [Troubleshooting](#troubleshooting)
- 🧪 [Test the scripts](#testing)
- 🛡 [Security](#security)
- 📁 [Project structure](#project-structure)

<a id="why"></a>
## 💡 Why?

SAML tickets usually look like one of these:

- **Entra shows an error** (AADSTS700016, AADSTS50011, …) and nobody knows which setting is wrong.
- **Entra's sign-in log shows success (error code 0), but the app still fails.**
- **The user is sent round in a loop** between the app and Entra.

The answers are in the SAML request, Entra's pages, the SAML response and the app's reply, but reading Base64 XML and DevTools by hand is slow and easy to get wrong.

`Invoke-SamlTroubleshooter.ps1` reads one **HAR** capture and:

- builds a **timeline** of the sign-in (app → Entra → response → app),
- reads the **AADSTS error** from Entra's page, explains the fix and gives the **Request ID** to search the Sign-in logs,
- **decodes and checks** the request and the response (signature, certificate, time window, claims),
- **compares the request with the response** (Entity ID ↔ Audience, ACS URL ↔ Destination, request ID ↔ InResponseTo),
- shows **what the app did** (HTTP status, redirects, error text, session cookie, login loop), and
- ends with a **verdict**: which step broke, and the values to confirm against the app's configuration.

> [!TIP]
> ⏱ From capture to answer: **about 2 minutes**.

<a id="features"></a>
## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🧭 End-to-end timeline
Every SAML step in order with time and HAR entry number: app → Entra, SAML request, Entra errors, response, POST to the app, app redirects.

</td>
<td width="50%" valign="top">

### 🚨 AADSTS errors explained
Reads the error from Entra's own page, explains the fix, and prints the **Request ID / Correlation ID** to look up in **Entra > Sign-in logs**.

</td>
</tr>
<tr>
<td valign="top">

### 🔗 Request ↔ Response
Checks that the response answers the app's request: request ID, Entity ID, ACS URL, tenant, NameID format, sign-in method, RelayState and clocks.

</td>
<td valign="top">

### ✍ Signature check
Checks the XML signature, makes sure it covers the element it sits in (protects against signature wrapping), flags SHA-1, and shows how long the certificate has left.

</td>
</tr>
<tr>
<td valign="top">

### 🧾 Claims explained
Lists every claim, finds **role** and **group** claims, and flags **group overage** (`groups.link`), empty claims and a `tenantid` mismatch.

</td>
<td valign="top">

### 🌐 App-side view
Whether the app got exactly what Entra sent, its HTTP status, the redirect chain, error text, session cookie and **login-loop** detection.

</td>
</tr>
<tr>
<td valign="top">

### 🎯 Check the app's values
Pass `-ExpectedEntityId`, `-ExpectedAcsUrl` and `-ExpectedThumbprint` from the app's configuration to get a PASS / FAIL for each instead of checking by hand.

</td>
<td valign="top">

### 🕶 Share safely
`-Redact` masks names, emails and object IDs. `-ExportFolder` saves the report and the decoded XML.

</td>
</tr>
<tr>
<td valign="top">

### 📜 Entra ↔ app certificate
With `-AppCertFile`, checks the app trusts the certificate Entra signed with, and **verifies the signature with the app's copy**, the way the app does. Catches a certificate renewal the app missed.

</td>
<td valign="top">

### 🗂 Entra metadata
With `-MetadataFile`, lists every signing certificate Entra publishes, checks the tenant and Login URL, and warns when a renewal certificate isn't in the app yet.

</td>
</tr>
</table>

<a id="sample-output"></a>
## 🖥 Sample output

<sub>Example values only. Shortened.</sub>

```text
SAML sign-in troubleshooter (Microsoft Entra ID)
[INFO] Found                      2 SAML request(s), 1 Entra error(s), 1 Entra response page(s), 1 ACS POST(s)

---- Login timeline ----
  12:19:49  #2    !  Entra error               AADSTS700016: Application with identifier 'urn:my-app-old' was not found...
  12:22:06  #65   2. App -> Entra              302 https://app.contoso.com/login
  12:22:06  #66   3. SAML request (HTTP-Redirect) Issuer=urn:my-app  ID=_a1b2c3d4...
  12:22:45  #110  5. Entra sent SAMLResponse   Status=Success  InResponseTo=_a1b2c3d4...  -> https://app.contoso.com/saml/acs
  12:22:46  #111  6. POST to ACS               https://app.contoso.com/saml/acs -> 302 -> /
  12:22:47  #112  7. App redirect              200 https://app.contoso.com/

---- Entra ID (step 4) ----
[WARN] AADSTS700016               #2: Application with identifier 'urn:my-app-old' was not found in the directory...
       -> An earlier attempt failed, then a later one succeeded. App not found: the Issuer in the app's request
          must equal Basic SAML Configuration > Identifier (Entity ID) of an app in THIS tenant
[INFO] Find it in Sign-in logs    Request ID 11111111-..., Correlation ID 22222222-... at 2026-12-05 12:19:49Z

---- SAML response (Entra -> app, step 5) ----
[PASS] Status                     Success
[PASS] Audience present           urn:my-app
[PASS] Signature on <Assertion>   valid
[PASS] Cert expiry                2029-11-23 (1083 days left)

---- Request <-> Response ----
[PASS] Request ID = InResponseTo  _a1b2c3d4...  =  _a1b2c3d4...
[PASS] Request Issuer = Audience  urn:my-app  =  urn:my-app
[PASS] Request ACS = Destination  https://app.contoso.com/saml/acs  =  https://app.contoso.com/saml/acs

---- App side (steps 6-7) ----
[PASS] App got what Entra sent    identical
[PASS] App accepted (HTTP)        302 -> /
[PASS] Landed on                  200 https://app.contoso.com/

---- Verdict ----
ALL CHECKS PASSED (1 warning(s)).

Confirm these against the app's config:
  Audience    urn:my-app                         = app's Entity ID / Identifier
  ACS URL     https://app.contoso.com/saml/acs   = app's Reply URL
  Thumbprint  AB12CD34EF56AB78...                = Entra > Single sign-on > SAML Certificates
```

<a id="how-it-works"></a>
## 🏗 How it works

```mermaid
flowchart LR
    User[👤 Browser] -->|1-3. SAML request| Entra[🏛 Entra ID]
    Entra -->|4-5. error page, or<br/>form with SAMLResponse| User
    User -->|6. POST SAMLResponse| App[🌐 App ACS URL]
    App -->|7. 302 / 200 / error| User
    User -. DevTools<br/>Save all as HAR .-> HAR[📦 login.har]
    HAR --> Main[🧪 Invoke-SamlTroubleshooter.ps1]
    Files[📄 samlrequest.txt<br/>samlresponse.txt] --> Main
    Main --> Report[✅ Timeline + checks + verdict]
```

| Script | Input | Use it when |
|---|---|---|
| ⭐ `Invoke-SamlTroubleshooter.ps1` | A **HAR**, or `samlrequest.txt` / `samlresponse.txt`, or the clipboard | **Start here.** It checks every step and tells you where the sign-in broke. |
| 🧪 `Check-SamlResponse_HAR.ps1` | A **HAR** | A shorter report: the response plus the app side. |
| 🧪 `Check-SamlResponse.ps1` | SAMLResponse from the **clipboard** or a **file** | A quick check of just the token Entra issued. |

> [!TIP]
> 🔀 **App behind Okta or another proxy IdP?** (for example Palo Alto CLM) See **[Sign-in flows](AUTH-FLOWS.md)**: diagrams of the direct, IdP-initiated and chained flows, a table of how they differ, and how the output marks a chained sign-in.

> [!NOTE]
> All scripts are **read-only and offline**. They don't call Entra, Microsoft Graph or the app; they only read what you give them.

<a id="prerequisites"></a>
## 📋 Prerequisites

| | Requirement | Notes |
|---|---|---|
| 💻 | Windows with **PowerShell 7+** or **Windows PowerShell 5.1** | No modules to install. |
| 🌐 | Edge or Chrome with **DevTools** | To capture the login. |
| 🐙 | Git | To clone the repo. |

If Windows blocks the script the first time, allow it for the current window only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

<a id="quick-start"></a>
## 🚀 Quick start

```powershell
# 1️⃣ Clone
git clone https://github.com/21bshwjt/SAML_TS_Kits.git
cd SAML_TS_Kits

# 2️⃣ Capture the login as login.har (see Step 1)

# 3️⃣ Check it
pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har
```

> [!TIP]
> Know the app's settings? Add them so the script checks them for you:
> `-ExpectedEntityId 'urn:my-app' -ExpectedAcsUrl 'https://app.contoso.com/saml/acs'`

<a id="step-1"></a>
## 🎥 Step 1 · Capture the login

1. Open an **InPrivate / Incognito** window, so you start signed out.
2. Press **F12** to open DevTools, then go to the **Network** tab.
3. Tick **Preserve log**. Without it, the capture is lost when the page redirects.
4. **Start the capture before opening the app**, so the SAML request is captured too. Then sign in until you see the problem.
5. Pick how you want to save it:

<details>
<summary><b>📦 Option A: Save the whole login as a HAR (recommended)</b></summary>
<br/>

Right-click any row in the Network list, choose **Save all as HAR with content**, and save it into this folder as `login.har`.

> [!IMPORTANT]
> Save it **with content**. Without content, Entra's error page and its response page can't be read.

</details>

<details>
<summary><b>📋 Option B: Copy just the SAMLResponse</b></summary>
<br/>

1. In the Network list, find the **POST** to the app's ACS URL (often `.../saml/acs`). Tip: type `saml` in the filter box.
2. Open the **Payload** tab, right-click **SAMLResponse**, and choose **Copy value**.
3. Either leave it on the clipboard, or paste it into `samlresponse.txt` in this folder.

</details>

<details>
<summary><b>📨 Option C: Copy the SAMLRequest</b></summary>
<br/>

1. In the Network list, find the **GET** to `login.microsoftonline.com/<tenant>/saml2`.
2. Right-click it and choose **Copy > Copy URL** (best: this includes RelayState and the request's signature).
   Or open **Payload**, right-click **SAMLRequest**, and choose **Copy value**.
3. Paste it into `samlrequest.txt` in this folder.

Use it on its own to check the request, or with `samlresponse.txt` from the **same** sign-in to compare both.

</details>

<details>
<summary><b>📜 Optional: get the certificates (for the Entra ↔ app check)</b></summary>
<br/>

| File | Where to get it | Parameter |
|---|---|---|
| The Entra certificate **the app trusts** | The app's SAML / SSO settings (IdP or signing certificate): download it, or paste the copied text into a file such as `app-idp-cert.pem`. If the app imported Entra's metadata, use that XML file. | `-AppCertFile` |
| **Entra's metadata** | Entra > Enterprise app > **Single sign-on** > **SAML Certificates** > **Federation Metadata XML** > Download | `-MetadataFile` |

`-AppCertFile` accepts `.cer` (binary or Base64), `.pem` (one or more certificates), plain Base64 text, or metadata XML. The script stays offline: you download the files yourself.

</details>

<a id="step-2"></a>
## 🧪 Step 2 · Run the check

| Input | Command |
|---|---|
| ⭐ HAR file | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har` |
| ⭐ HAR + the app's settings | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -ExpectedEntityId 'urn:my-app' -ExpectedAcsUrl 'https://app.contoso.com/saml/acs'` |
| ⭐ HAR with several SAML apps | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -Acs 'saml/acs'` |
| ⭐ Request + response files | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -RequestFile .\samlrequest.txt -ResponseFile .\samlresponse.txt` |
| ⭐ Request only | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -RequestFile .\samlrequest.txt` |
| ⭐ Response only | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -ResponseFile .\samlresponse.txt` |
| ⭐ Clipboard (response) | `pwsh -File .\Invoke-SamlTroubleshooter.ps1` |
| ⭐ HAR + Entra ↔ app certificate | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -AppCertFile .\app-idp-cert.cer -MetadataFile .\entra-metadata.xml` |
| ⭐ Report to share | `pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -Redact -ExportFolder .\saml-report` |
| 🧪 Short HAR report | `pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har` |
| 🧪 Response from a file | `pwsh -File .\Check-SamlResponse.ps1 -ResponseFile .\samlresponse.txt` |

<details>
<summary><b>⚙ Parameters of Invoke-SamlTroubleshooter.ps1</b></summary>
<br/>

| Parameter | Description |
|---|---|
| `-HarFile` | HAR exported from DevTools. The script finds the request, Entra's pages, the response and the app's reply on its own. |
| `-ResponseFile` | A file holding the SAMLResponse (Base64 from **Copy value**, or decoded XML). |
| `-RequestFile` | A file holding the SAMLRequest: the full Entra URL, the value, or decoded XML. |
| `-Request` | Same as `-RequestFile`, with the URL or value passed on the command line. A file name works too. |
| `-Acs` | Part of the ACS URL, to pick one app when the HAR has more than one. |
| `-ExpectedEntityId` | The Entity ID configured **in the app**. Checks it against the request and the Audience. |
| `-ExpectedAcsUrl` | The ACS URL configured **in the app**. Checks it against the Destination. |
| `-ExpectedThumbprint` | Thumbprint of the Entra certificate uploaded **to the app**. Colons, spaces and case don't matter. |
| `-AppCertFile` | The Entra certificate **the app trusts** (`.cer`, `.pem`, Base64, or the metadata XML the app imported). Checks it's the certificate Entra signed with, and verifies the signature with it. |
| `-MetadataFile` | Entra's **Federation Metadata XML** for the app. Lists Entra's signing certificates and compares them with the response and with `-AppCertFile`. |
| `-Redact` | Masks user values (NameID, names, emails, object IDs) so the output can be shared. |
| `-ExportFolder` | Saves `report.txt`, plus `saml-request.xml` and `saml-response.xml` when `-Redact` is off. |

With no input parameters, the script reads the SAMLResponse from the clipboard. It also spots a **request** given where a response was expected (for example, pasted into `samlresponse.txt`) and checks it as the request.

On Windows PowerShell 5.1, use `powershell -File ...` in place of `pwsh -File ...`.

</details>

<details>
<summary><b>⚙ Parameters of the other two scripts</b></summary>
<br/>

| Script | Parameter | Description |
|---|---|---|
| `Check-SamlResponse_HAR.ps1` | `-HarFile` | HAR exported from DevTools. |
| `Check-SamlResponse_HAR.ps1` | `-ResponseFile` | Alternatively, a file holding just the SAMLResponse. |
| `Check-SamlResponse_HAR.ps1` | `-Acs` | Part of the ACS URL, to pick one app when the HAR has more than one. |
| `Check-SamlResponse.ps1` | `-ResponseFile` | File holding the SAMLResponse. Leave it out to read from the clipboard. |

</details>

<a id="step-3"></a>
## 📖 Step 3 · Read the result

| Tag | Meaning |
|---|---|
| 🟢 `[PASS]` | Fine. |
| 🔴 `[FAIL]` | Broken. The yellow `->` line under it says what to change. |
| 🟡 `[WARN]` | Works, but should be fixed, or worth a look (for example, an earlier failed attempt, SHA-1, a certificate that expires soon). |
| ⚪ `[INFO]` | Context only. |
| 🟣 `[CHAIN]` | Only for an app behind a proxy IdP such as Okta: an expected difference, never a failure. See [Sign-in flows](AUTH-FLOWS.md#output). |

The **Verdict** at the end names the step that broke:

| Verdict says "Broke at:" | Meaning |
|---|---|
| **Entra ID refused the sign-in** | Fix the Entra side first: see the AADSTS code and its hint, and look up the Request ID in **Entra > Sign-in logs**. |
| **The app's SAML request is wrong** | The app sent the wrong Entity ID, ACS URL or binding. Fix the app's SAML settings. |
| **Entra's SAML response has a problem** | Signature, certificate, time window, NameID or claims. |
| **The response doesn't match what the app asked for** | Entity ID or ACS URL differ between the app and Entra, or the request and response come from different sign-ins. |
| **Certificate mismatch** | The app trusts a different certificate than the one Entra signs with, or the metadata is from another tenant or app. Upload Entra's active certificate to the app. |
| **The problem is between the browser and the app** | Entra did its part. The app rejected the response, never received it, or lost the session. Read the app's server log. |

> [!IMPORTANT]
> **ALL CHECKS PASSED** means the sign-in is correct from Entra's side. If the app still fails, compare the **Confirm these** values at the end with the app's configuration, or pass them with `-Expected...`, and read the app's server log.

<a id="step-4"></a>
## 🔁 Step 4 · Replay test (optional)

The scripts show whether **Entra's token is good**. If it is, and the app still fails, the next question is **what does the app do with this exact token?** A replay test answers that: it re-sends the captured SAMLResponse to the app's ACS URL from a small local HTML page, so you can reproduce the failure without going through Entra again. It's useful for:

- watching the app's reply in DevTools while the app team watches the server log,
- sending the **same** token again after the app team changes a setting (Entity ID, certificate, claim mapping), to see if the change fixes it.

**1. Create the page.** Save this as `saml-replay.html` in this folder. The `.gitignore` keeps it out of git, because once filled in it holds a live token.

```html
<!DOCTYPE html>
<html>
<body onload="document.forms[0].submit()">
  <p>Submitting captured SAMLResponse to the app... (replay test)</p>
  <form method="POST" action="https://YOUR-APP/saml/acs">
    <input type="hidden" name="SAMLResponse" value="PASTE_SAMLRESPONSE_VALUE_HERE">

    <!-- RelayState: optional. Only if the app's /saml/acs POST (DevTools > Payload > Form Data)
         shows a RelayState field. If it does, uncomment the next line and paste its value.
         If there's no RelayState in the Form Data, leave this commented out. -->
    <!-- <input type="hidden" name="RelayState" value="PASTE_RELAYSTATE_IF_PRESENT"> -->
  </form>
</body>
</html>
```

**2. Fill in three values:**

| Placeholder | Where to get it |
|---|---|
| `https://YOUR-APP/saml/acs` | The app's ACS URL. The scripts print it as **ACS URL** at the end. |
| `PASTE_SAMLRESPONSE_VALUE_HERE` | DevTools > the POST to the ACS URL > **Payload** > right-click **SAMLResponse** > **Copy value**. |
| `PASTE_RELAYSTATE_IF_PRESENT` | Only if the same Payload shows **RelayState**. Copy its value the same way and uncomment that line. |

**3. Run it.** Open DevTools (**F12** > **Network**, tick **Preserve log**), then open `saml-replay.html` in the **same browser window** you captured the login in. The page posts the form straight away. Look at the ACS POST's status and response, the same way the **App side** section does.

> [!WARNING]
> - ⏰ **It only works while the token is valid.** The response section shows the window (usually about 1 hour after sign-in). After that, any app rejects it as expired, which tells you nothing new.
> - 🔂 **Many apps reject a token they have already seen** (replay protection). If the replay fails with "already used" or "replay" but the first login got further, that's expected. Capture a fresh login instead.
> - 🍪 **SP-initiated logins** (the scripts show `Login type SP-initiated`) are tied to the app's session cookie. Replay in the same browser session, or the app may reject the unknown `InResponseTo`.
> - 🧪 Only replay **your own** test sign-ins against apps you're responsible for. Delete `saml-replay.html` when you're done.

<a id="checks"></a>
## ✅ What gets checked

| Section | Checks |
|---|---|
| 🧭 **Login timeline** ⭐ | Every SAML step in order, with time and HAR entry number; warns when the HAR was saved without content |
| 📨 **SAML request** ⭐ | Issuer (Entity ID) sent; ACS URL uses HTTPS; tenant; asks for HTTP-POST; NameID format and sign-in method asked; ForceAuthn / IsPassive; signed or not (SHA-1 warning); warns when one capture used **different Entity IDs**; warns on a sign-out request |
| 🏛 **Entra ID** ⭐ | AADSTS errors from Entra's pages, each with the fix, plus the Request ID / Correlation ID for the Sign-in logs; an earlier error followed by a success is a WARN; warns when the request reached Entra but nothing came back |
| 📨 **SAML response** | Status = Success; Issuer is an Entra tenant (`https://sts.windows.net/<tenant>/`); the Response and the Assertion have the same issuer; Audience is present; Destination = Recipient; ACS URL uses HTTPS; InResponseTo values match (SP- or IdP-initiated) |
| ⏰ **Time** | The assertion was valid when issued (NotBefore / NotOnOrAfter) and the delivery deadline |
| 👤 **User** | NameID is present and fits its format; warns on `transient` |
| ✍ **Signature** | The signature is valid, it signs its own element, the algorithm (warns on SHA-1), and certificate expiry (warns at under 60 days) |
| 🧾 **Claims** | Lists every claim; finds role and group claims; flags group overage, empty claims, and a mismatch between the `tenantid` claim and the issuer |
| 🔗 **Request ↔ Response** ⭐ | Request ID = InResponseTo; request Issuer = Audience; request ACS URL = Destination; same tenant; NameID format and sign-in method as asked; RelayState round trip; clock order |
| 📜 **Certificates (Entra ↔ app)** ⭐ *(with `-AppCertFile` / `-MetadataFile`)* | The app trusts the signing certificate; the signature verifies with the **app's** certificate; app certificate expiry; metadata entityID = Issuer; the signing certificate is in the metadata; the request went to Entra's Login URL; Entra publishes a renewal certificate the app doesn't have yet |
| 🌐 **App side** *(HAR)* | Entra's form vs. the ACS POST (identical?); whether the browser POSTed at all; the app's HTTP status; redirect chain and the page it landed on; app error text; session cookie flags (SameSite / Secure); **login loop**; app server clock (HTTP Date) |
| 🏁 **Verdict** ⭐ | Which step broke, and the values to confirm against the app (or PASS / FAIL with `-Expected...`) |

<sub>⭐ = `Invoke-SamlTroubleshooter.ps1` only.</sub>

<a id="troubleshooting"></a>
## 🧯 Troubleshooting

| Symptom | Fix |
|---|---|
| 🆔 `AADSTS700016` (app not found) | The app's request Issuer must equal **Basic SAML Configuration > Identifier (Entity ID)**, in the same tenant. The script shows the Issuer the app sent. |
| 🔀 `AADSTS50011` (reply URL mismatch) | Add the ACS URL the app sent to **Basic SAML Configuration > Reply URL**, exactly (scheme, host, path, trailing slash). |
| 👥 `AADSTS50105` (user not assigned) | Add the user or a group under **Enterprise app > Users and groups**, or set **Assignment required** to No. |
| 🔐 `AADSTS75011` (auth method mismatch) | The app's RequestedAuthnContext doesn't match how the user signed in. Remove it from the app's SAML settings. |
| ❌ `Status` FAIL with another AADSTS code | Look up the code, and open the Request ID shown in **Entra > Sign-in logs**. |
| 🪪 `Different Entity IDs` WARN | The app used more than one Entity ID during the capture. Make the app always send the one that matches Entra. |
| 📭 `No response from Entra` WARN | The request reached Entra but nothing came back: the user didn't finish signing in, the error came after the capture stopped, or the HAR was saved without content. Check the request values in the Verdict. |
| 🎯 `Request Issuer = Audience` FAIL, or the app says "invalid audience" | Make the app's Entity ID and Entra's **Identifier (Entity ID)** identical. |
| 🔀 `Request ACS = Destination` / `Recipient = Destination` FAIL | Make the app's ACS URL and Entra's **Reply URL** identical. |
| 🔗 `Request ID = InResponseTo` FAIL | The request and response come from different sign-ins. Copy both from the **same** login. |
| ✍ `Signature ... INVALID` | The response was changed or cut off. Copy it again with **Copy value**, or check for a proxy that rewrites it. |
| 📜 `Cert expiry` FAIL / WARN, or `Thumbprint = expected` FAIL | Renew under **Entra > SAML Certificates**, upload the new certificate to the app, then make it active. |
| 📜 `App trusts signing cert` / `Sig on <Assertion> w/ app cert` FAIL | The app has an old or wrong certificate (often after a renewal in Entra). Download **Certificate (Base64)** from Entra > SAML Certificates and upload it to the app. |
| 📜 `App missing Entra cert` WARN | Entra publishes a second (renewal) certificate. Add it to the app **before** making it active in Entra. |
| 🗂 `Metadata entityID = Issuer` / `Signing cert in metadata` FAIL | The metadata file is old or from another tenant or app. Download it again from this app's **SAML Certificates**. |
| 📨 `-Request` gives "Request decodes FAIL" | Use `-RequestFile .\samlrequest.txt` (or `-Request` with the file name). After `-RequestFile`, always give the file name. |
| ⏰ `Valid when issued` FAIL, or `Clocks` / `Server clock` WARN | Fix the clock on the app server (NTP). |
| 👥 `Group overage` WARN | Filter the group claim to **Groups assigned to the application**. |
| 🔒 `Assertion: Encrypted` | Token encryption is on, so only the app can read the assertion. Turn it off temporarily to inspect. |
| 🚫 `Browser POSTed to app` FAIL | The form never reached the app: a browser extension or CSP blocked it, the tab closed, or Preserve log was off. |
| 🌐 `App accepted (HTTP)` / `Landed on` FAIL | Entra did its part; the app rejected the response. Read the app error text shown, then the app's server log. |
| 🔁 `Login loop` WARN | The app accepted the POST but didn't keep the session (cookie not set or blocked, SameSite, wrong domain/path). Check the app's session cookie and log. |
| 🍪 `Cookie ...` FAIL (SameSite=None without Secure) | Browsers drop that cookie. Add `Secure`. |
| 📨 `Request decodes` FAIL | The SAMLRequest was cut off. Copy the whole URL (**Copy URL**) or the value (**Copy value**) again. |
| 📭 "No SAML traffic found" / "No SAMLResponse to check" | Turn on **Preserve log**, start before opening the app, and save with **Save all as HAR *with content***. |
| 🛑 "Running scripts is disabled" | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that window. |

<a id="testing"></a>
## 🧪 Test the scripts

**1. Run against a good capture.** Expect `ALL CHECKS PASSED`:

```powershell
pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har
powershell -ExecutionPolicy Bypass -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har   # Windows PowerShell 5.1
```

**2. Give a wrong value on purpose.** Expect `FAIL` and "Broke at: The app's SAML request is wrong":

```powershell
pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\login.har -ExpectedEntityId 'urn:wrong'
```

**3. Simulate a missing POST** with a trimmed copy of the HAR. Expect `FAIL Browser POSTed to app`:

```powershell
$h = Get-Content .\login.har -Raw | ConvertFrom-Json
$h.log.entries = @($h.log.entries | Where-Object { $_.request.url -notlike '*saml/acs*' })
$h | ConvertTo-Json -Depth 40 -Compress | Set-Content .\test-nopost.har
pwsh -File .\Invoke-SamlTroubleshooter.ps1 -HarFile .\test-nopost.har
Remove-Item .\test-nopost.har
```

**4. Break a setting in a test app,** capture a new HAR, run the script, then undo the change:

| Change in Entra (Enterprise app > Single sign-on) | Expected result |
|---|---|
| Change the **Reply URL** | `FAIL AADSTS50011` |
| Change the **Identifier (Entity ID)** | `FAIL AADSTS700016` |
| **Assignment required = Yes**, and remove your user | `FAIL AADSTS50105` |
| Set the NameID format to **transient** | `WARN NameID transient` |

<a id="security"></a>
## 🛡 Security

> [!CAUTION]
> A **SAMLResponse** or a **HAR** file is a **live login pass**. It also holds the user's name, email address and tenant ID.

- 🚫 **Don't commit them.** The [`.gitignore`](.gitignore) already blocks `*.har`, `samlresponse*` / `samlrequest*` files, `saml-replay*.html`, the export files (`saml-report*/`, `report.txt`, `saml-request*.xml`, `saml-response*.xml`), certificates and keys (`*.cer`, `*.pem`, …), and Entra metadata files (`*metadata*.xml`, `entra-*.xml`).
- 🚫 **Don't paste them** into chat tools, tickets or websites. To share a report, use `-Redact`.
- 🧹 **Delete them** when you have finished troubleshooting.
- 🔒 The scripts make **no network calls**; everything stays on your machine.

<a id="project-structure"></a>
## 📁 Project structure

```text
📦 SAML_TS_Kits
 ┣ 📜 Invoke-SamlTroubleshooter.ps1   # ⭐ end to end: request, Entra errors, response, app side, verdict
 ┣ 📜 Check-SamlResponse_HAR.ps1      # 🧪 response + app side from a HAR
 ┣ 📜 Check-SamlResponse.ps1          # 🧪 one SAMLResponse (clipboard or file)
 ┣ 📜 .gitignore                      # 🛡 keeps captures, exports, certificates and keys out of git
 ┣ 📜 AUTH-FLOWS.md                   # 🔀 sign-in flows (direct, IdP-initiated, chained via Okta) with diagrams
 ┗ 📜 README.md
```

---

<div align="center">

Built with ❤ using **PowerShell** for **Microsoft Entra ID** admins

⭐ If this saved you a SAML ticket, give the repo a star! Comments and feedback are welcome.

[![Follow me on LinkedIn](https://img.shields.io/badge/Follow_me_on-LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/bshwjt/)

[⬆ Back to top](#top)

</div>
