# SAML Troubleshooting Kit for Microsoft Entra ID

Two PowerShell scripts that check a **SAML response from Microsoft Entra ID** and tell you, in plain PASS / FAIL / WARN lines, what is wrong and how to fix it.

You don't need to set anything up. The scripts work everything out from the response itself.

| Script | Use it when |
|---|---|
| `Check-SamlResponse.ps1` | You have **just the SAMLResponse** (copied from DevTools or saved to a file). |
| `Check-SamlResponse_HAR.ps1` | You have a **whole login recorded as a HAR file**. It finds the SAMLResponse by itself and also shows **what the app did** with it. Use this one when Entra says the sign-in worked (error code 0) but the app still fails. |

---

## ⚠️ Security first

A SAMLResponse or a HAR file is a **live login pass**. It also holds the user's name, email address and tenant ID.

- **Don't commit them.** The `.gitignore` in this repo already blocks `*.har` and `samlresponse*.txt`.
- **Don't paste them** into chat tools, tickets or websites.
- Delete them when you have finished troubleshooting.

---

## Requirements

- Windows with **PowerShell 7+** (`pwsh`) or **Windows PowerShell 5.1** (`powershell`)
- A browser with DevTools (Edge or Chrome)
- No modules to install

If Windows blocks the script the first time, allow it for the current window only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

---

## Quick start

```powershell
git clone <this-repo-url>
cd SAML_TS_Kits
```

Then pick **Option A** or **Option B** below.

---

## Option A: Check a whole login (HAR), recommended

### 1. Record the login

1. Open an **InPrivate / Incognito** window, so you start signed out.
2. Press **F12** to open DevTools, then go to the **Network** tab.
3. Tick **Preserve log**. Without it, the capture is lost when the page redirects.
4. Go to the app and sign in until you see the problem.
5. Right-click any row in the Network list and choose **Save all as HAR with content**.
6. Save it into this folder as `login.har`.

### 2. Run the check

```powershell
pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har
```

If the capture contains more than one SAML app, pick the right one with part of its ACS URL:

```powershell
pwsh -File .\Check-SamlResponse_HAR.ps1 -HarFile .\login.har -Acs 'saml/acs'
```

The HAR script also reads the page Entra returned (the auto-submit form). So it can tell you whether:

- the app received **exactly** what Entra sent, or
- Entra issued a response that the browser **never POSTed** to the app.

---

## Option B: Check just the SAMLResponse

### 1. Copy the SAMLResponse

1. Follow steps 1 to 4 of Option A.
2. In the Network list, find the **POST** to the app's ACS URL (often `.../saml/acs` or `.../saml2`).
   Tip: type `saml` in the filter box.
3. Open the **Payload** tab, right-click **SAMLResponse**, and choose **Copy value**.

### 2. Run the check

**From the clipboard** (nothing to save):

```powershell
pwsh -File .\Check-SamlResponse.ps1
```

**From a file:** paste the value into `samlresponse.txt` in this folder, then run:

```powershell
pwsh -File .\Check-SamlResponse.ps1 -ResponseFile .\samlresponse.txt
```

The file can hold the raw Base64 value or the decoded XML.

---

## What gets checked

| Section | Checks |
|---|---|
| **Response** | Status = Success; Issuer is an Entra tenant (`https://sts.windows.net/<tenant>/`); the Response and the Assertion have the same issuer; Audience is present; Destination = Recipient; ACS URL uses HTTPS; InResponseTo values match (SP- or IdP-initiated) |
| **Time** | The assertion was valid when issued (NotBefore / NotOnOrAfter), the window length, and the delivery deadline |
| **User** | NameID is present and fits its format (for example, an email address for `emailAddress`) |
| **Signature** | The signature is valid, it signs its own element (protects against signature wrapping), the algorithm (warns on SHA-1), and certificate expiry (warns at under 60 days) |
| **Claims** | Lists every claim; finds role and group claims; flags group overage (`groups.link`), empty claims, and a mismatch between the `tenantid` claim and the issuer |
| **App side** *(HAR only)* | Entra's page vs. the ACS POST (identical?), the app's HTTP status, the redirect target, and any error text in the app's reply |

At the end, the script prints the values **only you can confirm** against the app's configuration:

```
Audience    urn:your-app                     = app's Entity ID / Identifier
ACS URL     https://your-app/saml/acs        = app's Reply URL
Thumbprint  6D3D8F...                        = Entra > Single sign-on > SAML Certificates
Tenant      xxxxxxxx-xxxx-...                = your Entra tenant ID
```

---

## Reading the result

- `[PASS]`: fine.
- `[FAIL]`: broken. The yellow `->` line under it says what to change.
- `[WARN]`: works, but should be fixed (for example, SHA-1 or a certificate that expires soon).
- `[INFO]`: context only.

### Common failures and fixes

| You see | Fix |
|---|---|
| `Status` FAIL with an AADSTS code | Entra refused the sign-in. Look up the code, and check **Entra > Sign-in logs**. |
| `Audience present` FAIL, or the app says "invalid audience" | Set **Identifier (Entity ID)** in **Basic SAML Configuration** to exactly what the app expects. |
| `Recipient = Destination` FAIL | Set **Reply URL (ACS URL)** in Basic SAML Configuration to the app's ACS URL. |
| `Signature ... INVALID` | The response was changed or cut off. Copy it again with **Copy value**, or check for a proxy that rewrites it. |
| `Cert expiry` FAIL / WARN | Renew it under **Entra > SAML Certificates**, upload the new certificate to the app, then make it active. |
| `Valid when issued` FAIL | Fix the clock on the app server (NTP). |
| `Group overage` WARN | Filter the group claim to **Groups assigned to the application**. |
| `Assertion: Encrypted` | Token encryption is on, so only the app can read the assertion. Turn it off temporarily to inspect. |
| `Browser POSTed to app` FAIL *(HAR)* | The form never reached the app: a browser extension or CSP blocked it, the tab closed, or Preserve log was off. |
| `App accepted (HTTP)` FAIL *(HAR)* | Entra did its part; the app rejected the response. Read the app error text shown, then the app's server log. |

---

## Repository layout

```
SAML_TS_Kits/
├── Check-SamlResponse.ps1       # check a single SAMLResponse (clipboard or file)
├── Check-SamlResponse_HAR.ps1   # check a whole login from a HAR file, including the app side
├── README.md
└── .gitignore                   # keeps *.har and samlresponse*.txt out of git
```
