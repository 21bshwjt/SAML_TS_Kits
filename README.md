<a id="top"></a>

<div align="center">

# 🔐 SAML TS Kits · Entra ID SAML Troubleshooter

**Two PowerShell scripts that decode a Microsoft Entra ID SAML response, check it with plain PASS / FAIL / WARN lines, and tell you how to fix what's wrong. They also show what the app did with the response. No setup, no modules, no config.**

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/)
[![Entra ID](https://img.shields.io/badge/Microsoft-Entra_ID-0078D4?logo=microsoft&logoColor=white)](https://learn.microsoft.com/entra/identity/enterprise-apps/plan-sso-deployment)
[![SAML](https://img.shields.io/badge/Protocol-SAML_2.0-6E40C9)](https://learn.microsoft.com/entra/identity-platform/single-sign-on-saml-protocol)
[![HAR](https://img.shields.io/badge/Input-HAR_%7C_SAMLResponse-E44D26)](https://learn.microsoft.com/azure/azure-portal/capture-browser-trace)
[![No modules](https://img.shields.io/badge/Dependencies-none-2EA44F)](#prerequisites)
[![Stars](https://img.shields.io/github/stars/21bshwjt/SAML_TS_Kits?style=social)](https://github.com/21bshwjt/SAML_TS_Kits/stargazers)
[![Forks](https://img.shields.io/github/forks/21bshwjt/SAML_TS_Kits?style=social)](https://github.com/21bshwjt/SAML_TS_Kits/network/members)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Follow_me-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/bshwjt/)

[Quick start](#quick-start) · [Sample output](#sample-output) · [How it works](#how-it-works) · [What gets checked](#checks) · [Troubleshooting](#troubleshooting)

</div>

---

<a id="toc"></a>
## 📑 Table of contents

- 💡 [Why?](#why)
- ✨ [Features](#features)
- 🖥 [Sample output](#sample-output)
- 🏗 [How it works](#how-it-works)
- 📋 [Prerequisites](#prerequisites)
- 🚀 [Quick start](#quick-start)
- 🎥 [Step 1 · Capture the login](#step-1)
- 🧪 [Step 2 · Run the check](#step-2)
- 📖 [Step 3 · Read the result](#step-3)
- 🔁 [Step 4 · Replay test (optional)](#step-4)
- ✅ [What gets checked](#checks)
- 🧯 [Troubleshooting](#troubleshooting)
- 🛡 [Security](#security)
- 📁 [Project structure](#project-structure)

<a id="why"></a>
## 💡 Why?

A common SAML ticket: **Entra's sign-in log shows success (error code 0), but the app still fails.** The answer is in the SAML response and in the app's reply to it, but reading Base64 XML by hand is slow and easy to get wrong.

These scripts:

- **decode and check** the SAMLResponse for you: status, issuer, audience, ACS URL, time window, signature, certificate and claims,
- **check the signature** against the certificate in the response,
- read a whole **HAR** capture to show **what the app did** (HTTP status, redirect, error text), and
- end with the values **only you can confirm** against the app's configuration.

> [!TIP]
> ⏱ From capture to answer: **about 2 minutes**.

<a id="features"></a>
## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🔎 Zero-config checks
Everything is worked out from the response itself. You don't enter a tenant, Entity ID or certificate first.

</td>
<td width="50%" valign="top">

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

### 🌐 App-side view (HAR)
Shows the app's HTTP status, where it redirected, and any error text in its reply, so you see both sides of the login in one run.

</td>
</tr>
<tr>
<td valign="top">

### 🔁 Entra vs app comparison
Compares the SAMLResponse **Entra sent** (its auto-submit form) with what the **browser POSTed** to the app. It also catches a response the browser never sent.

</td>
<td valign="top">

### 💻 Runs anywhere on Windows
Works in **PowerShell 7+** and **Windows PowerShell 5.1**. It reads the response from the clipboard, a file or a HAR.

</td>
</tr>
</table>

<a id="sample-output"></a>
## 🖥 Sample output

<sub>Example values only.</sub>

```text
Reading SAMLResponse from HAR: .\login.har

---- Response ----
[PASS] Status                 Success
[PASS] Issuer (Entra tenant)  https://sts.windows.net/00000000-0000-0000-0000-000000000000/
[PASS] Audience present       urn:my-saml-app
[PASS] Recipient = Destination https://app.contoso.com/saml/acs
[PASS] ACS URL uses HTTPS     https://app.contoso.com/saml/acs
[INFO] Login type             SP-initiated (started from the app)

---- Signature ----
[PASS] Signature on <Assertion> valid
[PASS] Signs its own element  #_d15f5e77-...
[PASS] Algorithm              rsa-sha256
[PASS] Cert expiry            2029-11-23 (1084 days left)

---- Claims ----
  emailaddress               user@contoso.com
  givenname                  Alex
[INFO] Groups                 No group claim sent (add one in Attributes & Claims if the app needs it)

---- App side (what happened after the response) ----
[INFO] Entra returned it in   https://login.microsoftonline.com/kmsi
[INFO] ACS POST               https://app.contoso.com/saml/acs
[PASS] App got what Entra sent identical
[PASS] App accepted (HTTP)    302 -> /

ALL CHECKS PASSED (0 warning(s)) - the response is well-formed and correctly signed by Entra.

Confirm these against the app's config (only you can):
  Audience    urn:my-saml-app                    = app's Entity ID / Identifier
  ACS URL     https://app.contoso.com/saml/acs   = app's Reply URL
  Thumbprint  6D3D8FE0BF1C8EB2...                = Entra > Single sign-on > SAML Certificates
  Tenant      00000000-0000-...                  = your Entra tenant ID
```

<a id="how-it-works"></a>
## 🏗 How it works

```mermaid
flowchart LR
    User[👤 Browser] -->|1. sign in| Entra[🏛 Entra ID]
    Entra -->|2. auto-submit form<br/>with SAMLResponse| User
    User -->|3. POST SAMLResponse| App[🌐 App ACS URL]
    App -->|4. 302 / 200 / error| User
    User -. DevTools<br/>Save all as HAR .-> HAR[📦 login.har]
    HAR --> HarScript[🧪 Check-SamlResponse_HAR.ps1]
    Clip[📋 Clipboard / samlresponse.txt] --> Script[🧪 Check-SamlResponse.ps1]
    HarScript --> Report[✅ PASS / FAIL / WARN report]
    Script --> Report
```

| Script | Input | Use it when |
|---|---|---|
| 🧪 `Check-SamlResponse.ps1` | SAMLResponse from the **clipboard** or a **file** (Base64 or XML) | You only need to inspect the token Entra issued. |
| 🧪 `Check-SamlResponse_HAR.ps1` | A **HAR** file of the whole login | Entra says success but the app fails. This script also reports the **app side**. |

> [!NOTE]
> Both scripts are **read-only**. They don't call Entra, Microsoft Graph or the app; they only read what you give them.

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
pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har
```

> [!TIP]
> No HAR? Copy the SAMLResponse value in DevTools and run `pwsh -File .\Check-SamlResponse.ps1`. It reads the response from the clipboard.

<a id="step-1"></a>
## 🎥 Step 1 · Capture the login

1. Open an **InPrivate / Incognito** window, so you start signed out.
2. Press **F12** to open DevTools, then go to the **Network** tab.
3. Tick **Preserve log**. Without it, the capture is lost when the page redirects.
4. Go to the app and sign in until you see the problem.
5. Pick how you want to save it:

<details>
<summary><b>📦 Option A: Save the whole login as a HAR (recommended)</b></summary>
<br/>

Right-click any row in the Network list, choose **Save all as HAR with content**, and save it into this folder as `login.har`.

</details>

<details>
<summary><b>📋 Option B: Copy just the SAMLResponse</b></summary>
<br/>

1. In the Network list, find the **POST** to the app's ACS URL (often `.../saml/acs` or `.../saml2`). Tip: type `saml` in the filter box.
2. Open the **Payload** tab, right-click **SAMLResponse**, and choose **Copy value**.
3. Either leave it on the clipboard, or paste it into `samlresponse.txt` in this folder.

</details>

<a id="step-2"></a>
## 🧪 Step 2 · Run the check

| Input | Command |
|---|---|
| 📦 HAR file | `pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har` |
| 📦 HAR with several SAML apps | `pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har -Acs 'saml/acs'` |
| 📋 Clipboard | `pwsh -File .\Check-SamlResponse.ps1` |
| 📄 File (Base64 or XML) | `pwsh -File .\Check-SamlResponse.ps1 -ResponseFile .\samlresponse.txt` |

<details>
<summary><b>⚙ Parameters</b></summary>
<br/>

| Script | Parameter | Description |
|---|---|---|
| `Check-SamlResponse_HAR.ps1` | `-HarFile` | HAR exported from DevTools. The script finds the SAMLResponse and the app's reply on its own. |
| `Check-SamlResponse_HAR.ps1` | `-ResponseFile` | Alternatively, a file holding just the SAMLResponse. |
| `Check-SamlResponse_HAR.ps1` | `-Acs` | Part of the ACS URL, to pick one app when the HAR has more than one. |
| `Check-SamlResponse.ps1` | `-ResponseFile` | File holding the SAMLResponse. Leave it out to read from the clipboard. |

On Windows PowerShell 5.1, use `powershell -File ...` in place of `pwsh -File ...`.

</details>

<a id="step-3"></a>
## 📖 Step 3 · Read the result

| Tag | Meaning |
|---|---|
| 🟢 `[PASS]` | Fine. |
| 🔴 `[FAIL]` | Broken. The yellow `->` line under it says what to change. |
| 🟡 `[WARN]` | Works, but should be fixed (for example, SHA-1 or a certificate that expires soon). |
| ⚪ `[INFO]` | Context only. |

> [!IMPORTANT]
> **ALL CHECKS PASSED** means the token is well-formed and correctly signed by Entra. The app can still reject it if its own settings differ, so compare the **Confirm these** values at the end against the app's configuration.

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

**3. Run it.** Open DevTools (**F12** > **Network**, tick **Preserve log**), then open `saml-replay.html` in the **same browser window** you captured the login in. The page posts the form straight away. Look at the ACS POST's status and response, the same way the HAR script's **App side** section does.

> [!WARNING]
> - ⏰ **It only works while the token is valid.** The **Time** section shows the window (usually about 1 hour after sign-in). After that, any app rejects it as expired, which tells you nothing new.
> - 🔂 **Many apps reject a token they have already seen** (replay protection). If the replay fails with "already used" or "replay" but the first login got further, that's expected. Capture a fresh login instead.
> - 🍪 **SP-initiated logins** (the scripts show `Login type SP-initiated`) are tied to the app's session cookie. Replay in the same browser session, or the app may reject the unknown `InResponseTo`.
> - 🧪 Only replay **your own** test sign-ins against apps you're responsible for. Delete `saml-replay.html` when you're done.

<a id="checks"></a>
## ✅ What gets checked

| Section | Checks |
|---|---|
| 📨 **Response** | Status = Success; Issuer is an Entra tenant (`https://sts.windows.net/<tenant>/`); the Response and the Assertion have the same issuer; Audience is present; Destination = Recipient; ACS URL uses HTTPS; InResponseTo values match (SP- or IdP-initiated) |
| ⏰ **Time** | The assertion was valid when issued (NotBefore / NotOnOrAfter), the window length, and the delivery deadline |
| 👤 **User** | NameID is present and fits its format (for example, an email address for `emailAddress`) |
| ✍ **Signature** | The signature is valid, it signs its own element, the algorithm (warns on SHA-1), and certificate expiry (warns at under 60 days) |
| 🧾 **Claims** | Lists every claim; finds role and group claims; flags group overage, empty claims, and a mismatch between the `tenantid` claim and the issuer |
| 🌐 **App side** *(HAR only)* | Entra's form vs. the ACS POST (identical?), whether the browser POSTed at all, the app's HTTP status, the redirect target, and any error text in the app's reply |

<a id="troubleshooting"></a>
## 🧯 Troubleshooting

| Symptom | Fix |
|---|---|
| ❌ `Status` FAIL with an AADSTS code | Entra refused the sign-in. Look up the code, and check **Entra > Sign-in logs**. |
| 🎯 `Audience present` FAIL, or the app says "invalid audience" | Set **Identifier (Entity ID)** in **Basic SAML Configuration** to exactly what the app expects. |
| 🔀 `Recipient = Destination` FAIL | Set **Reply URL (ACS URL)** in Basic SAML Configuration to the app's ACS URL. |
| ✍ `Signature ... INVALID` | The response was changed or cut off. Copy it again with **Copy value**, or check for a proxy that rewrites it. |
| 📜 `Cert expiry` FAIL / WARN | Renew it under **Entra > SAML Certificates**, upload the new certificate to the app, then make it active. |
| ⏰ `Valid when issued` FAIL | Fix the clock on the app server (NTP). |
| 👥 `Group overage` WARN | Filter the group claim to **Groups assigned to the application**. |
| 🔒 `Assertion: Encrypted` | Token encryption is on, so only the app can read the assertion. Turn it off temporarily to inspect. |
| 🚫 `Browser POSTed to app` FAIL *(HAR)* | The form never reached the app: a browser extension or CSP blocked it, the tab closed, or Preserve log was off. |
| 🌐 `App accepted (HTTP)` FAIL *(HAR)* | Entra did its part; the app rejected the response. Read the app error text shown, then the app's server log. |
| 📭 "No SAMLResponse found in the HAR" | Turn on **Preserve log** and save with **Save all as HAR *with content***. |
| 🧩 "Doesn't start like a SAMLResponse" | Part of the value was lost when copying. Copy it again with **Copy value**, not by selecting the text. |
| 🛑 "Running scripts is disabled" | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that window. |

<a id="security"></a>
## 🛡 Security

> [!CAUTION]
> A **SAMLResponse** or a **HAR** file is a **live login pass**. It also holds the user's name, email address and tenant ID.

- 🚫 **Don't commit them.** The [`.gitignore`](.gitignore) already blocks `*.har`, `samlresponse*.txt/.xml`, `saml-replay*.html`, certificates and keys.
- 🚫 **Don't paste them** into chat tools, tickets or websites.
- 🧹 **Delete them** when you have finished troubleshooting.
- 🔒 The scripts make **no network calls**; everything stays on your machine.

<a id="project-structure"></a>
## 📁 Project structure

```text
📦 SAML_TS_Kits
 ┣ 📜 Check-SamlResponse.ps1       # 🧪 check one SAMLResponse (clipboard or file)
 ┣ 📜 Check-SamlResponse_HAR.ps1   # 🧪 check a whole login from a HAR, including the app side
 ┣ 📜 .gitignore                   # 🛡 keeps captures, certificates and keys out of git
 ┗ 📜 README.md
```

---

<div align="center">

Built with ❤ using **PowerShell** for **Microsoft Entra ID** admins

⭐ If this saved you a SAML ticket, give the repo a star! Comments and feedback are welcome.

[![Follow me on LinkedIn](https://img.shields.io/badge/Follow_me_on-LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/bshwjt/)

[⬆ Back to top](#top)

</div>
