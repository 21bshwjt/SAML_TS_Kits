<a id="top"></a>

<div align="center">

# 🔀 SAML sign-in flows · what the troubleshooter checks

**The three ways an app signs in with Microsoft Entra ID over SAML, how each one looks in a HAR, and how `Invoke-SamlTroubleshooter.ps1` reports it.**

[⬅ Back to the main README](README.md) · [Compare the flows](#compare) · [Which flow is mine?](#which)

</div>

---

## 📑 Contents

- 1️⃣ [Direct, started from the app (SP-initiated)](#flow-sp)
- 2️⃣ [Direct, started from Entra (IdP-initiated)](#flow-idp)
- 3️⃣ [Chained through a proxy IdP (Okta, Ping, …)](#flow-chain)
- 📊 [Compare the flows](#compare)
- 🔍 [Which flow is mine?](#which)
- 🎨 [How the output marks a chained sign-in](#output)

> [!NOTE]
> **Two words used below**
> - **IdP** (identity provider): the service that signs the user in and issues the SAML response. Here: **Entra ID**, or a proxy such as **Okta**.
> - **SP** (service provider): the app the user wants to use. It sends the SAML request and receives the response at its **ACS URL**.

<a id="flow-sp"></a>
## 1️⃣ Direct, started from the app (SP-initiated)

The most common flow. The user opens the app, the app sends them to Entra, and Entra sends them back with a signed SAML response.

```mermaid
sequenceDiagram
    autonumber
    actor U as 👤 Browser
    participant A as 🌐 App (SP)
    participant E as 🏛 Entra ID
    U->>A: Open the app
    A-->>U: 302 to Entra + SAMLRequest
    U->>E: SAMLRequest (Issuer = app's Entity ID)
    E-->>U: Sign-in page, MFA
    E-->>U: Auto-submit form with SAMLResponse
    U->>A: POST SAMLResponse to the ACS URL
    A-->>U: 302 into the app ✅
```

**Typical for:** most SaaS and in-house apps added from the Entra app gallery or as a custom (non-gallery) SAML app, where the app trusts Entra directly.

<a id="flow-idp"></a>
## 2️⃣ Direct, started from Entra (IdP-initiated)

The user starts from **My Apps** (or **Test this application** in the Entra portal). There is **no SAML request**: Entra sends a response the app never asked for.

```mermaid
sequenceDiagram
    autonumber
    actor U as 👤 Browser
    participant M as 🧩 My Apps
    participant E as 🏛 Entra ID
    participant A as 🌐 App (SP)
    U->>M: Click the app tile
    M->>E: Start sign-in for this app
    E-->>U: Auto-submit form with SAMLResponse (no InResponseTo)
    U->>A: POST SAMLResponse to the ACS URL
    A-->>U: 302 into the app ✅
```

> [!TIP]
> Some apps reject IdP-initiated sign-in on purpose. If My Apps fails but opening the app directly works, that's usually why.

<a id="flow-chain"></a>
## 3️⃣ Chained through a proxy IdP (Okta, Ping, …)

The app does **not** trust Entra directly. It trusts a **proxy IdP** (often Okta), and the proxy sends the user on to Entra. This makes **two SAML sign-ins in a row**: the proxy talks to Entra, and the app talks to the proxy.

**Example:** Palo Alto Networks **CLM**: CLM (ForgeRock AM) → Palo Alto's **Okta** (`sso.paloaltonetworks.com`) → **your Entra**.

```mermaid
sequenceDiagram
    autonumber
    actor U as 👤 Browser
    participant A as 🌐 App (e.g. CLM)
    participant P as 🟣 Proxy IdP (e.g. Okta)
    participant E as 🏛 Entra ID
    U->>A: Open the app
    rect rgba(200, 80, 200, 0.12)
    A-->>U: 302 to the proxy + SAMLRequest #1
    U->>P: SAMLRequest #1 (Issuer = app's Entity ID at the proxy)
    end
    rect rgba(0, 120, 212, 0.12)
    P-->>U: 302 to Entra + SAMLRequest #2
    U->>E: SAMLRequest #2 (Issuer = proxy's Entity ID = Entra app Identifier)
    E-->>U: Sign-in page, MFA
    E-->>U: Form with SAMLResponse #2 (Issuer = sts.windows.net/tenant)
    U->>P: POST SAMLResponse #2 to the proxy's ACS
    end
    rect rgba(200, 80, 200, 0.12)
    P-->>U: Form with SAMLResponse #1 (Issuer = proxy, e.g. okta.com)
    U->>A: POST SAMLResponse #1 to the app's ACS
    A-->>U: 302 into the app ✅
    end
```

🔵 Blue = **the Entra leg**, which you control in Entra.
🟣 Purple = **the proxy ↔ app leg**, which is configured at the proxy and in the app, not in Entra.

**How to spot it in the Entra app** (Enterprise app > Single sign-on > Basic SAML Configuration):

| Setting | Points to the proxy, for example (Okta) |
|---|---|
| Identifier (Entity ID) | `https://www.okta.com/saml2/service-provider/sp…` |
| Reply URL (ACS URL) | `https://<okta-domain>/sso/saml2/0oa…` |

If these point to **Okta** rather than the app's own domain, the sign-in is chained.

<a id="compare"></a>
## 📊 Compare the flows

| | 1️⃣ Direct, from the app | 2️⃣ Direct, from Entra | 3️⃣ Chained via proxy IdP |
|---|---|---|---|
| **Who starts it** | The app | My Apps / Entra | The app |
| **Entra's "app" (Identifier)** | The real app | The real app | The **proxy** (e.g. Okta) |
| **Entra's Reply URL** | The app's ACS | The app's ACS | The **proxy's** ACS |
| **SAML requests in the HAR** | 1 | 0 | **2** (app → proxy, proxy → Entra) |
| **SAML responses in the HAR** | 1 (from Entra) | 1 (from Entra) | **2** (Entra → proxy, proxy → app) |
| **Issuer of the response the app receives** | `https://sts.windows.net/<tenant>/` | `https://sts.windows.net/<tenant>/` | The proxy's (e.g. `http://www.okta.com/exk…`) |
| **`InResponseTo` in the response** | The request's ID | Empty | Each response matches its own request |
| **Certificate the app trusts** | Entra's signing certificate | Entra's signing certificate | The **proxy's** certificate (the proxy trusts Entra's) |
| **Where to look when it fails** | Entra Sign-in logs, then the app's log | Entra Sign-in logs, then the app's log | Entra Sign-in logs, **then the proxy's log** (e.g. Okta System Log), then the app's log |
| **What the troubleshooter checks** | Everything, end to end | Everything (request checks skipped) | The **Entra leg** in full; the proxy → app leg as information only |
| **Normal output** | PASS / FAIL / WARN | PASS / FAIL / WARN, "IdP-initiated" | PASS / FAIL / WARN for Entra, plus 🟣 **`[CHAIN]`** lines |
| **Typical for** | Most gallery and custom SAML apps that trust Entra directly | Any app opened from My Apps or **Test this application** | Apps whose vendor runs its own IdP (often Okta) in front of the app, e.g. Palo Alto CLM via Palo Alto's Okta |

<a id="which"></a>
## 🔍 Which flow is mine?

```mermaid
flowchart TD
    Q1{Does the Entra app's Identifier or<br/>Reply URL point to okta.com,<br/>an Okta domain, or another IdP?}
    Q1 -- Yes --> C[3️⃣ Chained via proxy IdP]
    Q1 -- No --> Q2{Did the user start<br/>from My Apps / Test this application?}
    Q2 -- Yes --> I[2️⃣ Direct, from Entra]
    Q2 -- No --> S[1️⃣ Direct, from the app]
```

You don't have to work it out yourself: the troubleshooter detects a chained sign-in from the HAR and says so at the top of its output.

<a id="output"></a>
## 🎨 How the output marks a chained sign-in

A chained sign-in is detected **only** when the HAR has a SAML response from **Entra** and one from **another IdP**. Every other HAR is checked exactly as before.

| You see | Meaning |
|---|---|
| 🟣 `[CHAIN] Chained sign-in  app -> Okta (…) -> Entra -> Okta -> app` | The proxy was detected. The checks below are for the Entra leg. |
| Section titles such as `SAML request (Okta -> Entra, step 3)` | The proxy is the "app" from Entra's point of view. |
| 🟣 `P.` lines in the **Login timeline** | Steps of the proxy ↔ app leg. |
| 🟣 `[CHAIN] Issuer sent to Okta …  expected` | Two different Entity IDs in one sign-in are normal here. No WARN. |
| 🟣 **Downstream: Okta -> app** section | Facts about the proxy → app leg. It **never adds a FAIL**. It shows a WARN only for a clear error (4xx/5xx, an error page, a loop back to Entra). |
| 🟣 `[CHAIN] ForgeRock AM  login journey 'PanSSO' resumed…` | Apps built on ForgeRock AM (such as CLM) send the user back into their login journey after the ACS. Normal. |
| 🟣 `[CHAIN] Known exception  Palo Alto CLM …` | The Palo Alto CLM chain was recognised. Okta's Issuer and the 302 into `/am/?…PanSSO` are expected. |

Sample (shortened):

```text
[CHAIN] Chained sign-in           app -> Okta (sso.paloaltonetworks.com) -> Entra -> Okta -> app

---- SAML response (Entra -> Okta, step 5) ----
[PASS] Issuer (Entra tenant)      https://sts.windows.net/<tenant>/
[PASS] Audience present           https://www.okta.com/saml2/service-provider/sp...

---- Downstream: Okta -> app (not Entra; informational) ----
[CHAIN] Issuer                    http://www.okta.com/exk...  (Okta, not Entra - expected)
[CHAIN] App reply                 302 redirect -> https://auth.apps.paloaltonetworks.com/am/?realm=/&...PanSSO...
[CHAIN] Known exception           Palo Alto CLM: Entra -> Palo Alto's Okta (CIAM) -> CLM (ForgeRock AM) ...
```

> [!IMPORTANT]
> For a chained sign-in, **ALL CHECKS PASSED** means Entra's part is correct. If users still can't get in, the problem is at the proxy or the app: read the proxy's log (for example the **Okta System Log**) and the app's log.

> [!TIP]
> If you only want to check the **proxy → app** leg the old way, pass `-Acs <part of the app's ACS URL>`. The script then reads only that ACS and skips the chain detection. Expect `Issuer (Entra tenant)` to FAIL in that mode, because that response comes from the proxy.

---

<div align="center">

[⬅ Back to the main README](README.md) · [⬆ Back to top](#top)

</div>
