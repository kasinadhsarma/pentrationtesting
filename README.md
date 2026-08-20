# APK Static Security Analysis — `jackpot5 (5).apk`

**Analysis date:** 2026-08-20
**Analyst:** kasinadhsarma (personal research / educational static analysis)
**Purpose:** This document is written both as a **findings report** and as a **teaching reference** for Android APK static analysis. Every finding is paired with the underlying security concept, why it matters, and how it maps to the industry-standard testing methodology (OWASP MASTG/MASVS), so it's useful beyond this one file.

## Legal & scope note

Static analysis of an APK you already possess — decompiling it, reading its manifest and code — does not require the developer's permission, in the same way security/privacy researchers routinely analyze binaries they possess (e.g. Exodus Privacy, AppCensus). **No live network traffic was intercepted, no dynamic instrumentation was run against a device, and the app's remote backend (`apkweb777.com`) was never contacted.** Dynamic testing (MITM proxying, live traffic interception, attacking the backend) would require authorization from the app/domain owner and is intentionally **out of scope** here.

---

## Part 1 — Methodology

APK static analysis generally follows this pipeline. This is the same pipeline used here, and it's a reusable template for future analyses.

```
 APK file
   │
   ├─► 1. Unzip / inspect container  (unzip, keytool)
   │      → signing certificate, raw manifest binary, resource table
   │
   ├─► 2. Decode manifest + resources  (apktool)
   │      → human-readable AndroidManifest.xml, res/xml/*, smali
   │
   ├─► 3. Decompile bytecode to Java  (jadx)
   │      → readable-ish source (subject to obfuscation)
   │
   ├─► 4. Manual/grep review
   │      → permissions, exported components, hardcoded URLs/secrets,
   │        WebView config, JS bridges, crypto usage, network security config
   │
   └─► 5. Cross-reference against OWASP MASVS/MASTG checklist
          → classify findings by severity and category
```

### Tools used here

| Tool | Version | Role |
|---|---|---|
| [apktool](https://ibotpeaches.github.io/Apktool/) | 2.9.3 | Decodes the compiled binary `AndroidManifest.xml` and `resources.arsc` back into readable XML; disassembles DEX to smali |
| [jadx](https://github.com/skylot/jadx) | 1.5.1 | Decompiles DEX bytecode into (approximate) Java source — far more readable than smali for logic review |
| `keytool` | JDK 21 | Reads the APK's signing certificate (APK Signature Scheme v1/JAR signing) |
| `grep` / manual review | — | Pattern search for secrets, URLs, dangerous API calls (`addJavascriptInterface`, `Cipher`, `loadUrl`, etc.) |

### Commands used

```bash
# 1. Decode manifest + resources
java -jar apktool.jar d -f -o analysis_apktool "jackpot5 (5).apk"

# 2. Decompile Java sources (skip resources, faster — apktool already got those)
jadx -d analysis_jadx "jackpot5 (5).apk" --no-res

# 3. Signing certificate
unzip -p "jackpot5 (5).apk" META-INF/*.RSA | keytool -printcert

# 4. Secret / endpoint hunting
grep -rEo "https?://[a-zA-Z0-9._/%-]+" analysis_jadx/sources | sort -u
grep -rn "addJavascriptInterface\|loadUrl\|WebView" analysis_jadx/sources
grep -rEi "(api[_-]?key|secret|bearer|password\s*=)" analysis_jadx/sources
```

### Why decompiled code looks strange

The output in `analysis_jadx/sources/defpackage/*.java` is heavily obfuscated: class names like `n4`, `jd0`, `w6` instead of meaningful names, and some methods show `Method dump skipped` / `Code decompiled incorrectly`. This is the result of **R8** (Android's default code shrinker/obfuscator since AGP 3.4+), which:
- Renames classes/methods/fields to short meaningless identifiers (`ClassName → n4`)
- Merges unrelated small classes together for size (why `n4` has both `Context t` and unrelated color-space constants)
- Restructures control flow (inlining, switch-based dispatch via a shared `implements in` interface pattern) in ways decompilers can't always reverse cleanly — hence `onCreate()` failing to decompile

This is **not anti-analysis obfuscation specifically aimed at researchers** — it's standard release-build minification (`minifyEnabled true` in Gradle) that happens to make manual review harder as a side effect. Real anti-analysis tooling (e.g. commercial packers, string encryption, native-code hiding) would look different — and notably, this app has *none* of that; the actual secrets (URLs, tokens) sit in plain string literals once you find the right class.

---

## Part 2 — Target overview

| Item | Value |
|---|---|
| File | `jackpot5 (5).apk` |
| Size | ~5.8 MB |
| Package name | `com.jackpotgamgmgapp.mgg` |
| Internal codename | "D10" (`D10Application`, `D10Bridge`, `d10_pixel_store`, `d10://` scheme) |
| Custom code | 2 classes: `D10Application.java`, `MainActivity.java` (everything else is library code: AndroidX, Kotlin stdlib, Adjust SDK, Google Install Referrer) |
| Remote endpoint | `https://www.apkweb777.com?med=mg01` |

**Core architecture:** the entire "app" is a native launcher shell around one `WebView`. All gameplay/UI the user actually sees is server-rendered content from the remote domain. This is the **WebView-wrapper pattern** — legitimate for many hybrid apps, but here it's paired with tracking and security shortcuts that place it in the *gambling-affiliate lead-gen* category rather than a normal hybrid app.

---

## Part 3 — Findings (deep dive)

Each finding includes: the code, **why it matters** (the general security concept — useful for learning, independent of this specific app), and its MASVS/MASTG classification.

### Finding 1 — Clipboard-based ad-attribution scraping
**Severity: Medium (Privacy) · MASVS: MASVS-PRIVACY-1, MASVS-PRIVACY-2**

Code path: `MainActivity` → `defpackage/w6.java` (case `3`) → reads `Context.getSystemService(ClipboardManager)` on startup → regex-matches the clipboard text against a pixel-ID pattern → stores result in `SharedPreferences("d10_pixel_store", "pixel_json")` → exposed to the WebView's JS via `m5.getClipboardPixelData()`:

```java
@JavascriptInterface
public final String getClipboardPixelData() {
    tv tvVar = x6.a;
    x6.a("isD10App", n4.u);
    return n4.u;          // n4.u = "{\"fbc\":...,\"fbp\":...,\"host\":...}"
}
```

and populated in `w6.java`:
```java
n4.u = "{\"fbc\":" + ik0.i(lbVar.a) + ",\"fbp\":" + ik0.i(lbVar.b) + ",\"host\":" + ik0.i(lbVar.c) + "}";
```

**Why this matters (the general concept — "clipboard matching"):** Mobile ad networks sometimes need to link an ad *click* (which happens in a browser or another app) to an app *install* that happens later, without a shared cookie/session. One workaround: when the user clicks an ad, JavaScript on the ad page silently writes a tracking string to the OS clipboard; the advertised app, once installed and opened, reads the clipboard and finds that string, "proving" the install came from that click. The clipboard is **system-wide and unscoped by design** — any app can read it without a runtime permission prompt (pre-Android 10 there wasn't even a visibility restriction; Android 10+ added some background-read limits, and Android 12+ shows a toast when clipboard is read, but no *blocking* consent). This makes it a favorite side-channel for exactly this reason: no permission dialog, no obvious user-facing signal, and it can pick up unrelated sensitive data (a copied password, OTP, address) that happened to be on the clipboard, not just attribution tokens.

**Remediation (what to look for as "done right"):** avoid clipboard-based attribution entirely; use deferred deep links or the [Play Install Referrer API](https://developer.android.com/google/play/installreferrer) (which — notably — this app *also* includes as a dependency but apparently uses clipboard scraping as well/instead).

---

### Finding 2 — Remote WebView debugging left enabled
**Severity: High · MASVS: MASVS-CODE-2 (release-build hardening) · MASTG test: MASTG-TEST-0025**

`defpackage/i8.java:76`:
```java
WebView.setWebContentsDebuggingEnabled(true);
```

**Why this matters:** `setWebContentsDebuggingEnabled(true)` opens the app's WebView to **Chrome remote debugging** — plug the device into a computer with USB debugging on, open `chrome://inspect` in desktop Chrome, and you get full DevTools: live DOM, console, network tab, and — critically — the ability to **execute arbitrary JavaScript in the page's context**, meaning you can call `window.D10Bridge.postMessage(...)` (Finding 3) directly, bypassing whatever the page's own JS would normally send. This flag should always be conditional on `BuildConfig.DEBUG`:
```java
if (BuildConfig.DEBUG) {
    WebView.setWebContentsDebuggingEnabled(true);
}
```
Its presence unconditionally in a minified release build (R8 was clearly run — see Part 1) indicates either a developer oversight or that debug-ability was intentionally kept for internal QA and shipped by mistake. Either way, on a production build this is a real, easily reproducible attack surface for anyone with brief physical/USB access to the device.

**How you'd verify this yourself:** install the APK on a test device/emulator, enable USB debugging, run `adb devices` then open `chrome://inspect/#devices` in desktop Chrome — the WebView will appear as an inspectable target.

---

### Finding 3 — JS bridge exposed over cleartext HTTP (no pinning)
**Severity: High · MASVS: MASVS-NETWORK-1, MASVS-PLATFORM-3 · MASTG tests: MASTG-TEST-0018 (network config), MASTG-TEST-0027 (JS bridge)**

`res/xml/network_security_config.xml`:
```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="true" />
</network-security-config>
```

`defpackage/i8.java` (WebView construction):
```java
WebSettings settings = webView.getSettings();
settings.setJavaScriptEnabled(true);
settings.setDomStorageEnabled(true);
settings.setBlockNetworkImage(false);
...
webView.addJavascriptInterface(new m5(new v8(i)), "D10Bridge");
webView.loadUrl(yh0.a);   // https://www.apkweb777.com?med=mg01
```

**Why this matters (two stacked issues):**

1. **`cleartextTrafficPermitted="true"`** disables Android's default (since API 28) protection that blocks plaintext HTTP. Since Android 9, apps are cleartext-blocked by default specifically *because* HTTP traffic is trivially readable and modifiable by anyone on the same network path (a hostile Wi-Fi AP, a compromised router, an ARP-spoofing attacker on the same LAN). Setting this back to `true` app-wide re-opens that door for every request the app makes — including subresources the WebView might load, redirects, or ad SDK calls — not just the main page.
2. **`addJavascriptInterface`** binds a Java object directly into the page's `window` namespace, callable from *any JavaScript running in that WebView* — that includes the legitimate page, but also any script an attacker manages to inject (via the cleartext channel above, via a compromised CDN the page includes, via XSS on the remote site, etc.). This API has a well-known history: prior to Android 4.2 (API 17), `addJavascriptInterface` allowed arbitrary reflection-based code execution via Java reflection from JS (`CVE-2012-6636` and related), which is why Android now requires the `@JavascriptInterface` annotation (present here, correctly) to explicitly opt in each exposed method. Annotation-gating limits it to the four methods reviewed in Finding 4 — but combined with #1, the *transport* those methods are reachable over isn't trustworthy.

**The combined risk:** an attacker with a MITM position (same coffee-shop Wi-Fi, malicious VPN, DNS hijack) could intercept the plaintext-eligible parts of this app's traffic and inject content that calls the exposed bridge methods, or manipulate what page loads in the first place.

---

### Finding 4 — `D10Bridge` surface (what JS in the page can actually call)
**Severity: Medium (depends on `postMessage` handler, not fully verifiable statically) · MASVS: MASVS-PLATFORM-3**

Full exposed surface (`defpackage/m5.java`):

| Method | What it does | Risk |
|---|---|---|
| `getAssetCacheData()` | Reads and returns the contents of `d10_asset_cache.json` from app-private storage | Low on its own — but demonstrates the page can pull local files through the bridge |
| `getClipboardPixelData()` | Returns clipboard-scraped attribution JSON (see Finding 1) | Privacy — see Finding 1 |
| `isD10App()` | Returns `true` — lets the remote page detect "am I running inside the real app vs. a plain browser" | Low — fingerprinting only |
| `postMessage(String)` | Posts an arbitrary string to a `Handler` on the main thread for further (unverified) processing | **Unknown** — the receiving code path (`t1` handler, further dispatch into heavily obfuscated `v8.h()`) could not be fully decompiled (2304 bytes of skipped bytecode, R8 control-flow restructuring). This is exactly the kind of generic "postMessage-style" bridge method that, in other apps, has been the entry point for command injection, arbitrary URL loads, or privilege-escalating actions — **it needs dynamic testing to characterize**, not assumed to be benign or malicious. |

**Educational note on `postMessage` bridges specifically:** a single generic string-in method is a common (and reasonable) design for a native↔web bridge — it's the same shape as the browser's own `window.postMessage`. The security question is never "does a postMessage bridge exist" but "what does the receiving code do with the string" — parse as JSON and dispatch to a fixed whitelist of safe actions = fine; `eval`-like dynamic dispatch, file writes, or triggering payment/account actions based on unvalidated content = not fine. This app's implementation couldn't be statically resolved, so it's flagged as **needs verification**, not confirmed-bad.

---

### Finding 5 — Launcher-icon switching
**Severity: Medium (Deceptive pattern) · MASVS: n/a (behavioral/policy concern rather than a technical vulnerability)**

`AndroidManifest.xml`:
```xml
<activity-alias android:enabled="false" android:name=".LauncherIcon3" android:targetActivity=".ui.MainActivity" .../>
<activity-alias android:enabled="true"  android:name=".LauncherIcon2" android:targetActivity=".ui.MainActivity" .../>
<activity-alias android:enabled="false" android:name=".LauncherIcon1" android:targetActivity=".ui.MainActivity" .../>
```

**Why this matters:** Android lets an app register multiple `activity-alias` entries, each with its own icon/label, and toggle which are `enabled` at runtime via `PackageManager.setComponentEnabledSetting()`. The *legitimate* use is seasonal/branding icon changes. The pattern becomes a red flag when combined with everything else here, because it's the same mechanism used by apps that want to:
- Present one identity to app-store reviewers and a different one after install
- Rename/re-icon themselves after installation so a user scrolling their app drawer doesn't recognize what they installed, making the app harder to intentionally find and uninstall

No code was found in this APK that actively *calls* `setComponentEnabledSetting()` at runtime (the aliases exist but weren't observed being toggled from device — this would require dynamic testing to confirm whether it self-modifies), so this is flagged based on the **static presence of the capability and its correlation with known-deceptive app patterns**, not proof of active runtime icon-swapping.

---

### Finding 6 — `allowBackup="true"`
**Severity: Low/Medium · MASVS: MASVS-STORAGE-1 · MASTG test: MASTG-TEST-0006**

**Why this matters:** when `allowBackup` is `true` (the default if unset, but explicitly set here), and the device has USB debugging enabled, anyone with physical/USB access can run:
```bash
adb backup -f backup.ab com.jackpotgamgmgapp.mgg
```
without root, extracting the app's private data directory — including the `d10_pixel_store` SharedPreferences (clipboard-derived tracking data) and any WebView-persisted storage/cookies from the remote site. Apps handling sensitive data are expected to set `android:allowBackup="false"` or define a `<full-backup-content>` XML that explicitly excludes sensitive paths.

---

### Finding 7 — Exported deep-link activity
**Severity: Needs dynamic verification · MASVS: MASVS-PLATFORM-1 · MASTG test: MASTG-TEST-0026 (deep links / IPC)**

```xml
<activity android:exported="true" android:name=".ui.MainActivity">
    <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="d10"/>
    </intent-filter>
</activity>
```

**Why this matters:** `exported="true"` + `BROWSABLE` means *any* other app, or a link tapped in a browser/messaging app, can launch `MainActivity` with attacker-chosen `Intent` extras/data via `d10://...`. The classic vulnerability class here is **WebView URL-scheme hijacking**: if the deep-link data is used, even partially, to construct the URL passed to `webView.loadUrl(...)`, an attacker-crafted `d10://` link could redirect the WebView to an arbitrary attacker-controlled page — which, combined with Finding 3's exposed bridge, would let an attacker's own web page call the native bridge instead of the legitimate `apkweb777.com` page.

This APK's `MainActivity.onCreate()` resisted full decompilation (see Part 1's note on R8), so **whether intent data actually reaches `webView.loadUrl()` could not be confirmed statically**. Verifying this requires dynamic testing:
```bash
adb shell am start -a android.intent.action.VIEW -d "d10://evil-payload-here" com.jackpotgamgmgapp.mgg
```
run in an isolated emulator, observing whether the loaded URL changes.

---

### Finding 8 — Throwaway signing certificate
**Severity: Informational · MASVS: n/a**

```
Owner:  C=1, ST=1, L=1, O=1, OU=1, CN=1
Issuer: C=1, ST=1, L=1, O=1, OU=1, CN=1
Serial: 1
Valid:  2026-01-29 → 2051-01-23
SHA256: 53:C9:09:AF:31:02:FF:F2:37:35:08:1C:F7:98:F9:0B:0B:D8:35:65:01:FA:1F:15:E6:44:D5:23:90:CD:E5:39
```

**Why this matters:** Android requires every APK to be cryptographically signed, but places no requirement that the certificate's subject fields be truthful — they're self-declared. Legitimate developers/companies typically populate `CN`/`O` with their real org name; placeholder single-character values (`C=1, O=1...`) are the signature of a certificate generated by an **automated APK-building/reskinning tool** rather than a deliberately-configured developer identity. This is consistent with — though not proof of — a template/factory app-generation pipeline, matching the overall pattern seen in Findings 1–5.

---

## Part 4 — Manifest reference

```
package: com.jackpotgamgmgapp.mgg
compileSdkVersion: 36 (Android 16)

permissions:
  ✓ INTERNET
  ✓ ACCESS_NETWORK_STATE
  ✓ ACCESS_WIFI_STATE
  ✓ com.google.android.gms.permission.AD_ID
  ✓ com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE
  ✓ <own-package>.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION  (signature-level, auto-generated by AGP for unexported dynamic receivers — benign)

  ✗ NOT requested: SMS, CONTACTS, STORAGE, CAMERA, MICROPHONE, ACCOUNTS,
    SYSTEM_ALERT_WINDOW (overlay), BIND_ACCESSIBILITY_SERVICE, CALL_LOG, LOCATION

application:
  allowBackup: true                                    → Finding 6
  networkSecurityConfig: cleartextTrafficPermitted=true → Finding 3
  MainActivity: exported=true, scheme="d10://", VIEW/BROWSABLE → Finding 7
  3x activity-alias (LauncherIcon1/2/3)                 → Finding 5
  providers: AdjustSDK lifecycle, AndroidX startup, Compose resources (all exported=false — correctly locked down)
  receiver: ProfileInstallReceiver (androidx.profileinstaller — standard AGP boilerplate, not app-specific, requires DUMP permission, low risk)
```

**Notably absent permission set is a meaningful signal**: this rules out entire classes of Android malware (SMS-fraud trojans, contact harvesters, accessibility-abuse banking trojans, overlay-based phishing). Whatever this app's business model is, it isn't device-takeover malware — it's a tracking-heavy marketing funnel, which is a different (lower-severity, but not zero-severity) category of concern.

---

## Part 5 — Third-party SDKs identified

| SDK | Purpose | Notes |
|---|---|---|
| **Adjust** | Mobile attribution/analytics | App token `qg16mk6vclq8` hardcoded — normal for this SDK (it's a public identifier, not a secret; the real secret stays server-side at Adjust) |
| **Facebook attribution constants** | `fbc`/`fbp` click-ID matching | Consumed via clipboard, see Finding 1 |
| **Google Play Install Referrer API** | Standard, privacy-respecting attribution mechanism | Present but apparently *not* relied on exclusively — clipboard scraping duplicates its purpose |
| **Jetpack Compose** | UI framework | Used only for the WebView container shell — no native gameplay logic exists |

---

## Part 6 — Overall assessment

This APK is best classified as an **unlicensed/unverified real-money-gambling affiliate funnel**: a disposable, likely template-generated wrapper app whose function is to drive installs and ad-attributed clicks to `apkweb777.com` for commission, wrapped in privacy-invasive tracking (Finding 1) and shipped with careless production security defaults (Findings 2–3).

It does **not** exhibit the technical signature of device-takeover malware (banking trojan, spyware, ransomware) — the permission set and code surface don't support that classification. The realistic risk categories are:
1. **Privacy** — clipboard scraping, ad-network-grade tracking without clear disclosure.
2. **Network/MITM exposure** — cleartext HTTP allowed + JS bridge, exploitable on hostile networks.
3. **Legitimacy of the underlying gambling service** — entirely opaque from the APK alone, since all gameplay/payment logic lives server-side at `apkweb777.com`. This is where actual "is this a scam" risk would concentrate, and it's out of scope for static APK analysis.

## Part 7 — Recommendations

- Do not install/run this APK on a device with real accounts, payment methods, or anything sensitive on the clipboard.
- If dynamic testing is desired to resolve the "needs verification" items (Findings 4 and 7), scope it explicitly: isolated factory-reset emulator, no personal data, and treat interaction with the live `apkweb777.com` backend as a separate authorization decision — this document intentionally stopped short of that.
- As a general takeaway for evaluating similar APKs: manifest permissions + `cleartextTrafficPermitted` + presence/absence of `addJavascriptInterface` + signing cert subject fields is a fast, purely-static triage checklist that gets you most of the way to a risk classification before any decompilation is needed.

## Appendix — Further learning

- [OWASP MASTG (Mobile Application Security Testing Guide)](https://mas.owasp.org/MASTG/) — the methodology this report's MASVS/MASTG references are drawn from
- [OWASP MASVS](https://mas.owasp.org/MASVS/) — the requirements checklist behind MASTG's tests
- [Android `WebView` security best practices](https://developer.android.com/develop/ui/views/layout/webapps/webview#UsingJavaScript) — official guidance on `addJavascriptInterface` / cleartext / debugging flags
- [Android Network Security Configuration](https://developer.android.com/privacy-and-security/security-config) — how `cleartextTrafficPermitted` and pinning work

## Appendix — Directory layout produced by this analysis

```
pentrationtesting/
├── jackpot5 (5).apk        # original file
├── README.md                # this report
├── analysis_apktool/        # decoded manifest, resources, smali
├── analysis_jadx/            # decompiled Java sources
└── tools/
    ├── apktool.jar
    └── jadx/
```
