# apple-purchase-receipt-verifier (Java)

Verify Apple in-app purchases locally: no calls to Apple's servers. Checks a
StoreKit 2 signed JWS or a legacy PKCS#7 app receipt against pinned Apple root
certificates and hands back what Apple signed.

This is a verifier, not business logic. It answers one question: did Apple
sign this data? If so, it returns the data, unfiltered by bundle id,
environment or product. Every policy decision, bundle id, environment,
product id, device binding, refunds, idempotency, is yours; see
[What to check after verification](#what-to-check-after-verification).

New to certificates, receipts or this code?
[WALKTHROUGH.md](WALKTHROUGH.md) explains them from scratch and follows a
real receipt through the code, in under an hour;
[WALKTHROUGH-QUICK.md](WALKTHROUGH-QUICK.md) is the 10-minute version.

```xml
<dependency>
  <groupId>io.github.emindeniz99</groupId>
  <artifactId>apple-purchase-receipt-verifier</artifactId>
  <version>0.14.1</version> <!-- x-release-please-version -->
</dependency>
```

Java **8** is the compiled target (`maven.compiler.release=8`), built and
tested with any modern JDK.

Do not put this jar and `apple-purchase-receipt-verifier-wasm` on one
classpath: they have the same class names, so whichever jar's classes load
first answers. The `-wasm` jar's `Verifier.create` refuses to start when it
sees this jar; this jar runs no such check.

**On Spring Boot**, Boot's BOM decides your Jackson version, not this
library. The floor is jackson-core 2.16 (see
[Dependency floors](#vendoring)). Spring Boot 3.0 to 3.2 manage an older
jackson-core, 2.14 or 2.15, and there `Verifier.create` throws
`IllegalStateException`. On Boot 3.x, set Boot's `jackson-bom.version`
property to 2.16.2 or newer. It moves every Jackson artifact together.
Maven:

```xml
<properties>
  <jackson-bom.version>2.16.2</jackson-bom.version>
</properties>
```

Gradle:

```groovy
ext['jackson-bom.version'] = '2.16.2'
```

Every Boot line in open-source support, 4.0 and 4.1, already manages a
newer Jackson 2 and needs nothing.

## Quick start

```java
import io.github.emindeniz99.applepurchasereceiptverifier.Config;
import io.github.emindeniz99.applepurchasereceiptverifier.Environment;
import io.github.emindeniz99.applepurchasereceiptverifier.Failure;
import io.github.emindeniz99.applepurchasereceiptverifier.JsonPayload;
import io.github.emindeniz99.applepurchasereceiptverifier.ReceiptPayload;
import io.github.emindeniz99.applepurchasereceiptverifier.VerificationResult;
import io.github.emindeniz99.applepurchasereceiptverifier.Verifier;

// Build once, at startup, and share it: Verifier is immutable and thread-safe.
Verifier verifier = Verifier.create(Config.defaults());

// A legacy PKCS#7 app receipt, as StoreKit hands it to the app.
VerificationResult<ReceiptPayload> receiptResult = verifier.verifyReceipt(receiptBase64);
if (receiptResult.verified()) {
    ReceiptPayload receipt = receiptResult.payload();
    System.out.println(receipt.bundleId() + " " + receipt.inApp().size());
} else {
    Failure failure = receiptResult.failure();
    System.out.println(failure.reason() + ": " + failure.message());
}

// A StoreKit 2 signed transaction, renewal info, app transaction or notification.
VerificationResult<JsonPayload> jwsResult = verifier.verifySignedData(jws);
if (jwsResult.verified()) {
    String json = jwsResult.payload().json();       // parse it yourself, see below
}

// The deprecated verifyReceipt HTTP contract, answered locally.
String responseJson = verifier.verifyReceiptEndpoint(Environment.PRODUCTION, requestJson);
```

**No method throws for any input.** A `null` or empty `base64` / `jws` /
`requestJson` is input and fails as `Reason.MALFORMED` (status 21002 from the
endpoint), the same as a garbled one. An unexpected runtime exception inside the library is reported by where
it happened. In `verifyReceipt` or `verifySignedData`, before the signature
has verified, it refuses the input with the reason of the step that threw:
`Reason.UNTRUSTED_CHAIN` while the chain is walked, built or validated,
`Reason.INVALID_CERTIFICATE` for an `x5c` entry or a certificate's key that
does not decode, `Reason.INVALID_SIGNATURE` in a receipt's CMS signature
check, and `Reason.MALFORMED` anywhere else, parsing and screening among
them. It is never `Reason.INTERNAL_ERROR`: input nobody vouched for must not
be able to raise the internal-error alarm at will. While the signed content
is read, it is `Reason.UNREADABLE_PAYLOAD`; anywhere else (a clock that
throws, for example), `Reason.INTERNAL_ERROR`. Only a JVM error escapes
(`OutOfMemoryError`, or `StackOverflowError` on a thread whose stack is
smaller than about 160 KB; [Resource bounds](#resource-bounds)), besides the `NullPointerException` a
`null` `Environment` or `Config` throws: a programming mistake, not something
a receipt can cause.

**A custom clock**, for tests or for pinning `request_date`:

```java
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

Config config = Config.builder()
        .clock(Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC))
        .build();
Verifier verifier = Verifier.create(config);
```

`Config.defaults()` uses Apple's three bundled, pinned roots and
`Clock.systemUTC()`. The clock is read once per call, before the input is
looked at, and used for two things: the chain-validity instant when the
receipt or JWS states no signing date, and `request_date` in the endpoint
response. It never
decides whether a certificate is expired when the input states a date; see
[Trust anchors](#trust-anchors).

`Verifier.create` and `Config.defaults()` fail at startup, not per call:
`Config.defaults()` throws a `LinkageError` if bcprov is missing or the
bundled roots do not parse, and `Verifier.create`
throws `IllegalArgumentException` for an empty root set, since a verifier
with no roots would answer `UNTRUSTED_CHAIN` to everything and nobody would
notice until production. `Verifier.create` also builds the Jackson
factory, touches the BouncyCastle provider and a bcpkix class, checks that
bcprov is 1.86 or later and that BouncyCastle's ASN.1 nesting bound admits a
genuine receipt, and probes the crypto runtime (see [Running in
production](#running-in-production)), so a jackson-core below 2.16, a
missing BouncyCastle jar, a bcprov below 1.86, a nesting bound below 9 or a
time-zone database without America/Los_Angeles (the endpoint renders
Pacific-time dates) throws `IllegalStateException` there rather than on the
first call.

## Which method to call

| You have | Call |
|---|---|
| A legacy PKCS#7 app receipt (`receipt-data`, as StoreKit hands it to the app) | `verifyReceipt(base64)` |
| A StoreKit 2 signed transaction, renewal info, app transaction, or App Store Server Notification | `verifySignedData(jws)` |
| A `verifyReceipt`-style HTTP request body (`{"receipt-data": "..."}`) that your own server needs to answer | `verifyReceiptEndpoint(environment, requestJson)` |

`verifyReceiptEndpoint` runs `verifyReceipt` underneath and renders the
result in Apple's wire format; call it only when you are reproducing that
HTTP contract. Everything else should call `verifyReceipt` or
`verifySignedData` directly and read the typed payload.

## What to check after verification

The library checks only that Apple signed the bytes. A `verified()` result is
not by itself a reason to grant anything: check, in your own code, every
time:

| Check | How |
|---|---|
| Bundle id | `receipt.bundleId()` (or, in a JWS payload, the `bundleId` claim in `json()`) equals your app's id |
| Environment | `receipt.environment()` for a receipt, `payload.environment()` for a JWS: `PRODUCTION`, `SANDBOX`, or `null` when Apple's value names neither (an `Xcode` receipt, a `LocalTesting` JWS); `value()` gives Apple's string, `Production` or `Sandbox`, for a log. For a JWS the verifier reads the top-level `environment` claim, a notification's `data.environment` or a summary notification's `summary.environment`, the first that is present. Decide whether to accept `SANDBOX` at all, and scope what you grant from it: TestFlight, including public-link installs, buys in sandbox for free, and App Review runs production builds against sandbox |
| Product id | The purchase or transaction names a product you actually sell |
| Idempotency | Key grants on the transaction id (`transactionId` claim, or `InAppPurchase.transactionId()`), not on the receipt or JWS bytes: a legacy receipt is BER, so one signed receipt has more than one byte spelling, and Apple retries a notification for days, so the same `notificationUUID` arrives more than once. A retry by the same user for a transaction already granted to them should answer "granted" again without granting twice; the same transaction from another user is a replay and is denied |

Nothing here is optional. `verifyReceipt` and `verifySignedData` take no
bundle id, environment or product parameter, so skipping one of these checks
means accepting a genuine, correctly signed receipt or transaction from a
different app, environment or product.

## The device-hash example

A receipt's device binding (attribute 5) is `SHA-1(deviceId ‖ opaqueValue ‖
bundleIdBytes)`, over the exact octets the receipt carries. `opaqueValue()`,
`bundleIdBytes()` and `sha1Hash()` return those octets so you can compute and
compare it yourself; the library takes no device id parameter and does not
check it for you.

`deviceId` is the raw 16 bytes of `identifierForVendor`, most significant
first, not its UUID string and not hex:

```java
import io.github.emindeniz99.applepurchasereceiptverifier.ReceiptPayload;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

static boolean deviceHashMatches(ReceiptPayload receipt, String identifierForVendor)
        throws NoSuchAlgorithmException {
    UUID idfv = UUID.fromString(identifierForVendor);   // "E621E1F8-C36C-495A-93FC-0C247A3E6E5F"
    byte[] deviceId = ByteBuffer.allocate(16)
            .putLong(idfv.getMostSignificantBits())
            .putLong(idfv.getLeastSignificantBits())
            .array();

    byte[] opaqueValue = receipt.opaqueValue();
    byte[] bundleIdBytes = receipt.bundleIdBytes();
    byte[] sha1Hash = receipt.sha1Hash();
    if (opaqueValue == null || bundleIdBytes == null || sha1Hash == null) {
        return false;                                   // the receipt lacks an attribute the check needs
    }
    MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
    sha1.update(deviceId);
    sha1.update(opaqueValue);
    sha1.update(bundleIdBytes);
    return MessageDigest.isEqual(sha1.digest(), sha1Hash);   // constant-time compare
}
```

The check is optional because a server does not always have the client's
device id: on iOS, iPadOS, tvOS and watchOS (including an iOS app running on
an Apple silicon Mac) it is `identifierForVendor`; on macOS and Mac Catalyst
it is the primary network interface's MAC address from `copy_mac_address`.

## Decoding a receipt

`ReceiptPayload` and `InAppPurchase` decode every attribute the library
models, plus `unknownAttributes()` for everything it does not. The rules,
the same for both:

- A missing attribute decodes to `null`. The library invents no values.
- Dates are epoch milliseconds, UTC, with an `Ms` suffix. A receipt date
  is an RFC 3339 `date-time`; a fraction is truncated to the millisecond
  and an offset converted to UTC. An **empty** date string
  means "not set" and decodes to `null` with nothing kept raw. A
  **non-empty** date string that does not parse also decodes to `null`, but
  its raw bytes are kept in `unknownAttributes`.
- The trial and intro-offer flags are `Boolean`: `0` is `false`, any other
  value is `true`.
- A known attribute that appears more than once: the **first** occurrence in
  receipt order wins, for the typed field and (for attribute 12) for the
  chain-validity date. Every later copy is kept raw.
- Nothing Apple signed is lost. `unknownAttributes()` (an in-app purchase's
  own, for an in-app attribute) holds the raw value octets of an attribute
  type the library does not model, the second and later copies of a known
  attribute, and a known attribute whose value does not parse (whose typed
  field is then `null`), keyed by attribute type, in receipt order. A fresh
  defensive copy on every call.
- So `inApp()` lists the purchases that decode. A purchase that does not
  is kept raw under key 17 of the receipt's `unknownAttributes()`; a caller
  that needs every purchase checks that key as well.
- 64-bit ids (`appItemId`, `downloadId`, `versionExternalIdentifier`,
  `webOrderLineItemId`) are `Long`, not `int`: genuine receipts carry
  18-digit `downloadId` values.
- `cancellationReason()` (attribute 1720) is a nullable `Long`, matching
  its ASN.1 INTEGER. `toJson()` renders it as a number; the Apple-compatible
  endpoint renders it as a decimal string.

`ReceiptPayload.toJson()` renders the payload as JSON, written by
jackson-core's generator. It holds the full purchase data; the caller
decides what to write where. The JSON value is the contract, not the
bytes: key order, whitespace and escaping style are free. The 64-bit ids above are JSON
strings (dates stay numbers: epoch milliseconds do not exceed 2^53 until
roughly the year 287,000), bytes are padded standard base64, a missing value
is `null` rather than an omitted key. `unknown_attributes` is an object
keyed by the decimal attribute type. Parse it and compare values, never the
string.

## App Store Server Notifications V2

A notification is a JWS with no dedicated model, so it goes through
`verifySignedData` like any other. Its payload nests two more JWS inside
`data`: `signedTransactionInfo` and `signedRenewalInfo`, each its own signed
claim set that needs its own verification. Apple POSTs
`{"signedPayload": "<JWS>"}`.

A `TEST` notification (sent when you request one from App Store Connect)
carries **neither** nested field: `data` is a summary with no transaction to
act on.

```java
import io.github.emindeniz99.applepurchasereceiptverifier.Config;
import io.github.emindeniz99.applepurchasereceiptverifier.Failure;
import io.github.emindeniz99.applepurchasereceiptverifier.JsonPayload;
import io.github.emindeniz99.applepurchasereceiptverifier.Reason;
import io.github.emindeniz99.applepurchasereceiptverifier.VerificationResult;
import io.github.emindeniz99.applepurchasereceiptverifier.Verifier;

import com.apple.itunes.storekit.model.Data;
import com.apple.itunes.storekit.model.Environment;
import com.apple.itunes.storekit.model.JWSRenewalInfoDecodedPayload;
import com.apple.itunes.storekit.model.JWSTransactionDecodedPayload;
import com.apple.itunes.storekit.model.ResponseBodyV2DecodedPayload;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;

public class Notifications {
    private final Verifier verifier = Verifier.create(Config.defaults());
    private final ObjectMapper mapper = new ObjectMapper();

    /** signedPayload from the POST body; returns the HTTP status to answer Apple with. */
    public int handle(String signedPayload) {
        VerificationResult<JsonPayload> outer = verifier.verifySignedData(signedPayload);
        if (!outer.verified()) {
            return status(outer.failure());
        }
        ResponseBodyV2DecodedPayload notification;
        try {
            notification = mapper.readValue(outer.payload().json(), ResponseBodyV2DecodedPayload.class);
        } catch (IOException e) {
            return 400;   // Apple signed it, but this app's model can't read it
        }
        // Dedupe on notificationUUID: Apple retries an unacknowledged
        // notification for days, so the same one arrives more than once.
        if (seen(notification.getNotificationUUID())) {
            return 200;
        }
        Data data = notification.getData();
        if (data == null) {
            markSeen(notification.getNotificationUUID());
            return 200;   // a summary notification, or a TEST notification: nothing nested to verify
        }
        if (!"com.example.app".equals(data.getBundleId())) {
            return 400;   // verifySignedData checked no claim: check identity yourself
        }
        if (data.getEnvironment() != Environment.PRODUCTION) {
            return 400;   // a sandbox notification reached the production handler
        }

        if (data.getSignedTransactionInfo() != null) {
            VerificationResult<JsonPayload> tx = verifier.verifySignedData(data.getSignedTransactionInfo());
            if (!tx.verified()) {
                return status(tx.failure());
            }
            try {
                JWSTransactionDecodedPayload transaction =
                        mapper.readValue(tx.payload().json(), JWSTransactionDecodedPayload.class);
                applyTransaction(notification.getRawNotificationType(), transaction);
            } catch (IOException e) {
                return 400;
            }
        }
        if (data.getSignedRenewalInfo() != null) {
            VerificationResult<JsonPayload> renewal = verifier.verifySignedData(data.getSignedRenewalInfo());
            if (!renewal.verified()) {
                return status(renewal.failure());
            }
            try {
                JWSRenewalInfoDecodedPayload info =
                        mapper.readValue(renewal.payload().json(), JWSRenewalInfoDecodedPayload.class);
                applyRenewalInfo(info);
            } catch (IOException e) {
                return 400;
            }
        }
        markSeen(notification.getNotificationUUID());   // only after the work is done
        return 200;
    }

    /**
     * INTERNAL_ERROR and UNREADABLE_PAYLOAD are not Apple's fault or an
     * attack: the library failed, or Apple signed what it cannot read. Page,
     * and Apple's retries give you days to ship a fix. Anything else: deny.
     */
    private static int status(Failure failure) {
        Reason reason = failure.reason();
        return reason == Reason.INTERNAL_ERROR || reason == Reason.UNREADABLE_PAYLOAD ? 500 : 400;
    }

    private void applyTransaction(String notificationType, JWSTransactionDecodedPayload transaction) { /* your code */ }
    private void applyRenewalInfo(JWSRenewalInfoDecodedPayload info) { /* your code */ }
    private boolean seen(String notificationUuid) { return false; /* your storage */ }
    private void markSeen(String notificationUuid) { /* your storage */ }
}
```

Two deliveries of one notification can race past the `seen` check, so
whatever `applyTransaction` and `applyRenewalInfo` do must be idempotent
themselves; the dedupe store only saves the repeated work.

## Deserialising a JWS payload into a typed model

`JsonPayload.json()` is the verified payload exactly as Apple signed it: a
plain `String`, not a parsed object. The library ships no typed JWS models
and no parse helper, on purpose, so it never lags a claim Apple adds.
[Apple's own `app-store-server-library`](https://github.com/apple/app-store-server-library-java)
publishes and maintains those model classes
(`com.apple.itunes.storekit.model.JWSTransactionDecodedPayload`,
`JWSRenewalInfoDecodedPayload`, `AppTransaction`, and the notification models
used above); parse `json()` into them with a plain Jackson `ObjectMapper`:

```java
import com.apple.itunes.storekit.model.JWSTransactionDecodedPayload;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

ObjectMapper mapper = new ObjectMapper();

VerificationResult<JsonPayload> result = verifier.verifySignedData(jws);
if (result.verified()) {
    try {
        JWSTransactionDecodedPayload transaction =
                mapper.readValue(result.payload().json(), JWSTransactionDecodedPayload.class);
        System.out.println(transaction.getProductId() + " " + transaction.getExpiresDate());
    } catch (JsonProcessingException e) {
        // Apple signed it, but this app's model can't read it: alert, don't retry.
    }
}
```

Apple's model classes ship every date claim (`signedDate`, `purchaseDate`,
`expiresDate`, `revocationDate`) as `Long` epoch milliseconds, exactly as
signed; there is no "is active" helper, so read `revocationDate()` and
`expiresDate()` against your own clock.

Two things to weigh before adding it: **Apple's library brings
`jackson-databind` 2 with it**, which this library deliberately does not
depend on; that dependency is your choice, not this library's. And **Apple's library needs
Java 11**, above this library's Java 8 floor, so it is only an option where
your own consumer already runs 11 or later. Where it is not, declare your own
struct or class for the claims you read and deserialise into that instead.

## The verifyReceipt-compatible endpoint

```java
String responseJson = verifier.verifyReceiptEndpoint(Environment.PRODUCTION, requestJson);
```

Input is a `verifyReceipt` request body, `{"receipt-data": "...", ...}`.
Output is the response JSON Apple's endpoint for that environment would
return, as a `String`, for every input, never a thrown exception. Apple's
own `password` and `exclude-old-transactions` fields are read and ignored.
Duplicate member names are last-wins: where this request body repeats
`receipt-data`, a JWS header repeats `alg` or `x5c`, or a JWS payload
repeats `signedDate` or `receiptCreationDate`, the last occurrence is the
value used.

`environment` picks which of Apple's two URLs this call imitates and drives
the 21007/21008 routing below; `request_date` in the response comes from the
`Config` clock, read at most once per call. `web_order_line_item_id` is omitted from
an in-app purchase entry when attribute 1711 is `0`, as Apple omits it for
consumables.

Status, from the verification outcome:

| Outcome | Status |
|---|---|
| Verified, receipt's environment matches this endpoint's | 0 |
| Verified, a sandbox receipt answered by a `PRODUCTION` endpoint | 21007 |
| Verified, a production receipt answered by a `SANDBOX` endpoint | 21008 |
| Verified, but an in-app purchase (attribute 17) does not decode | 21009 |
| `Reason.MALFORMED`, `Reason.TOO_LARGE` | 21002 |
| `Reason.INVALID_SIGNATURE`, `Reason.UNTRUSTED_CHAIN`, `Reason.INVALID_CERTIFICATE`, `Reason.INVALID_CERTIFICATE_PURPOSE`, `Reason.CERTIFICATE_REVOKED` | 21003 |
| `Reason.UNREADABLE_PAYLOAD`, `Reason.INTERNAL_ERROR` | 21009 |

A receipt whose `receipt_type` is missing or unknown counts as
non-production: 21007 on `PRODUCTION`, status 0 on `SANDBOX`.

This endpoint never returns Apple's 21005 or the 21100-21199 range: those
mean Apple's own servers failed, and there is no remote server here to fail.
**21009 is deterministic for the same input: alert on it, do not retry.**
`AppleStatus` names every status code Apple documents, with its Javadoc
saying which ones this endpoint can actually return, so you do not have to
write `21007` by hand.

To answer for the other environment, call `verifyReceiptEndpoint` again
with the other `Environment`, or call `verifyReceipt` once yourself and
decide with `receipt.environment()`.

## The error vocabulary

`VerificationResult<T>` never throws for a rejected input; it carries either
the payload or a `Failure`:

```java
VerificationResult<ReceiptPayload> result = verifier.verifyReceipt(base64);
if (!result.verified()) {
    Failure failure = result.failure();
    switch (failure.reason()) {
        case INTERNAL_ERROR:
        case UNREADABLE_PAYLOAD:
            page(failure);                  // deterministic: do not retry
            break;
        default:
            deny(failure.reason());
    }
}
```

`Failure.message()` is safe to log as is (it never quotes the input's bytes,
so there is nothing in it to neutralise; a message may state a date or a
count the input declared) but is not meant to be parsed; match
on `reason()`, never on the message text, and store a reason by `name()`,
never by `ordinal()`.

| `Reason` | Meaning |
|---|---|
| `MALFORMED` | The base64, ASN.1, CMS or JWS structure is broken, or a structural bound was exceeded (JSON nesting past Jackson's 1,000, ASN.1 nesting past BouncyCastle's bound, more than 10 embedded certificates, more than 4 SignerInfos). Decided before any signature check. When BouncyCastle or Jackson threw an unchecked exception, the message is `unexpected <class>` and `Failure.cause()` carries that exception, for debugging. The cause's message is BouncyCastle's and may quote fragments of the unverified input (tag numbers, lengths, a DN), so treat it like the receipt bytes when logging |
| `TOO_LARGE` | Over a fixed size cap: 3,145,728 UTF-8 bytes for a receipt or an endpoint request body, 262,144 for a JWS. Decided before anything is decoded |
| `INVALID_SIGNATURE` | The signature does not match the signed content |
| `UNTRUSTED_CHAIN` | The certificate chain does not reach a pinned root |
| `INVALID_CERTIFICATE` | A certificate the check depends on does not decode, or is expired or not yet valid at the signing instant |
| `INVALID_CERTIFICATE_PURPOSE` | A certificate that chains to a pinned root but is the wrong kind: the leaf lacks Apple's signing marker OID, the intermediate lacks Apple's WWDR marker OID, or a root issued the leaf with no intermediate between them. This is what keeps a genuine developer certificate, which chains to the same roots, from signing a receipt or JWS |
| `UNREADABLE_PAYLOAD` | The signature and chain verified, so the payload bytes are Apple's, but they do not parse. `Failure.cause()` carries the parser's exception when a parser threw one; a payload refused on its shape (not UTF-8 JSON text, not a JSON object, an attribute that is not a SET) has none. Deterministic: alert, do not retry |
| `INTERNAL_ERROR` | The library itself failed before it could decide, for example a clock that threw. `Failure.cause()` carries the exception. Deterministic: alert, do not retry |
| `CERTIFICATE_REVOKED` | The chain and signature verified, but a certificate below the trust anchor is revoked: on the built-in list, on a list passed through `revocationLists`, or in `distrust`. The message names the serial and the layer (`built-in list`, `distrust` or `Apple's list`). Decided before the payload is read. Deny and alert: Apple's key may have leaked ([Certificate revocation](#certificate-revocation)) |

The set is closed: adding or removing a `Reason` is a breaking change.
0.14.0 added `CERTIFICATE_REVOKED`, after `INTERNAL_ERROR`; a `switch`
with a `default` branch, like the one above, already denies it.

## Trust anchors

`Config.defaults()` trusts all three published Apple roots (Apple Inc. Root
CA, Apple Root CA - G2, Apple Root CA - G3), compiled into `AppleRootCerts`
as base64 constants, so no resource on the classpath can stand in for them.
Apple documents the JWS chain as ending in "an Apple root certificate"
rather than naming one, so narrowing the set would fail closed, silently,
the day Apple re-anchored a path. `AppleRootCertsTest` pins the three to
Apple's published SHA-256 fingerprints and to the repository's `certs/`.

Certificate validity is judged at the payload's own signing instant (a
receipt's creation date, or a JWS's `signedDate`, else an app transaction's
`receiptCreationDate`), not at verification time, so a payload signed before
a root expires keeps verifying after it:

| Root | Expires (UTC) | Anchors today |
|---|---|---|
| Apple Inc. Root CA | 2035-02-09 | legacy receipts |
| Apple Root CA - G2 | 2039-04-30 | neither path today |
| Apple Root CA - G3 | 2039-04-30 | JWS |

A payload signed after Apple moves to a new root needs that root in the
anchor set: bump this library, or pass your own set through
`Config.builder().roots(...)`.

A chain must also carry Apple's two marker OIDs, 1.2.840.113635.100.6.2.1
on the intermediate and 1.2.840.113635.100.6.11.1 on the leaf, or the
answer is `INVALID_CERTIFICATE_PURPOSE`. That is Apple's own rule for JWS:
its `app-store-server-library` checks the same two. Apple's legacy-receipt
procedure does not ask for them; the library requires them on receipts too. Not every intermediate on
Apple's PKI page carries the first. "Apple Worldwide Developer Relations
CA - G2" (ECC, under Apple Root CA - G3) carries
1.2.840.113635.100.6.2.15 instead, so a leaf under it is
`INVALID_CERTIFICATE_PURPOSE` here, as it is in Apple's library.

Since 0.14.0 a certificate Apple has revoked fails as
`CERTIFICATE_REVOKED`, checked offline against a built-in list, against
Apple's lists when you pass them, and against your own `distrust` entries
([Certificate revocation](#certificate-revocation)). There is no OCSP and
the library opens no connection. Use the App Store Server API for refunds,
refund revocations and subscription state, none of which a signature can
express.

ES256 signatures are accepted in both of their equivalent forms (low-S and
high-S). The alternate form is the same key signing the same bytes, not a
forgery; Apple documents no low-S rule, so refusing one form could refuse
genuine JWS.

### One platform caveat: BouncyCastle, not the JDK's PKIX

Every cryptographic lookup in this library, certificate parsing, chain
building and validation, the CMS and ES256 signature checks, and every
digest, names a private `BouncyCastleProvider` instance that this library
never registers with `Security`. `jdk.certpath.disabledAlgorithms` and the
host's provider order can never make BouncyCastle accept a certificate,
chain or signature it would otherwise refuse. One JVM service can make it
refuse a genuine one: when BouncyCastle first decodes an RSA public key
it draws from the JVM's default `SecureRandom` for a primality check
(recent keys are cached, so a warm process draws nothing). A default
`SecureRandom` whose provider throws makes that decode fail, and the
genuine receipt then answers `UNTRUSTED_CHAIN`, not `INTERNAL_ERROR`,
because the failure surfaces as "no pinned root vouches for the
signer". The runtime probe in `Verifier.create` decodes the bundled RSA
roots' keys first, so on such a JVM `create` throws instead.

Why it matters: the genuine legacy Apple receipt chain is SHA-1 end to end
(the leaf and the WWDR intermediate are both `sha1WithRSAEncryption`). RHEL
and Fedora system crypto policies, and many hardened enterprise
`java.security` files, disable SHA-1 outright through
`jdk.certpath.disabledAlgorithms`. Built against the JDK's own PKIX code,
every genuine legacy receipt fails on such a host as `UNTRUSTED_CHAIN`, as
if it were forged. BouncyCastle's PKIX code does not read that property, so
this library keeps verifying real receipts under a policy like:

```
jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1, RSA keySize < 1024
```

The trade-off is deliberate: an administrator cannot restrict what this
library accepts through `jdk.certpath.disabledAlgorithms` or the provider
order. BouncyCastle does read its own `org.bouncycastle.*` settings, from
`java.security`, a thread-local override or a system property, in that
order. None of them can make a forged signature verify. Some refuse more,
some accept odd encodings of signed content, some move resource bounds.
Keep them unset in production. `Verifier.create` refuses a nesting bound
too low for a genuine receipt, and the [startup
self-test](#running-in-production) catches a JVM-wide setting that
refuses the canary's inputs, including one changed after create. A
thread-local override is seen only on its own thread.

The settings BouncyCastle reads on this library's paths (bcprov, bcutil
and bcpkix name about 65 in all in 1.86 and about 80 in 1.87; those for
TLS, PGP, PKCS#12 and the rest are never reached):

| Setting | Default | Effect when a host sets it | Can a forged signature verify? |
|---|---|---|---|
| `org.bouncycastle.asn1.max_cons_depth` | 64 | Lower refuses deeper input; below 9 it refuses every genuine receipt, so `Verifier.create` throws (see [Resource bounds](#resource-bounds)). Much higher lets the parser recurse deeper, up to a `StackOverflowError`, which is an `Error` and escapes the call | No |
| `org.bouncycastle.asn1.max_limit` | sized from the input | Lower can only refuse input | No |
| `org.bouncycastle.asn1.allow_unsafe_integer` | off | On accepts INTEGERs that are not minimally encoded. A padded integer in a signed payload then fills a typed field instead of staying raw. This loosens parsing, but only of content a valid signature covers | No |
| `org.bouncycastle.x509.allow_non-der_tbscert` | unset or `true`: the parsed TBS is re-encoded as DER for the signature check, on both paths, so a genuinely signed certificate sent in BER verifies | `false` rebuilds the TBS from its fields first, stricter. Neither can make a forged signature verify | No |
| `org.bouncycastle.asn1.allow_non_der_time` | on: a UTCTime or GeneralizedTime not in DER form is written out as received. Unset, BouncyCastle 1.87 refuses on read a date whose day its month does not have (the 30th of February), which 1.86 rolled into the next month | `false` throws where such a time must be written as DER, so input that carries one can be refused. Stricter. `true` makes 1.87 read a day that does not exist as 1.86 did | No |
| `org.bouncycastle.cms.max_digest_algorithms` (1.87) | 0, no bound | Bounds how many digest algorithms one SignedData's signers may have the content hashed under. The library gives each SignerInfo a SignedData of its own, so it sees one, and no bound of 1 or more refuses anything | No |
| `org.bouncycastle.x509.allow_empty_issuer_cert`, `org.bouncycastle.x509.ignore_repeated_extensions`, `org.bouncycastle.x509.allow_absent_equiv_NULL`, `org.bouncycastle.asn1.allow_zoneless_utctime`, `org.bouncycastle.asn1.allow_wrong_oid_enc` | off | On loosens certificate and time parsing: an empty issuer, a repeated extension (read on every certificate decode), absent and NULL algorithm parameters taken as equal. The certificate must still chain to a pinned root and verify | No |
| `org.bouncycastle.pkcs1.strict_digestinfo` | off: the receipt's RSA check accepts a DigestInfo without its NULL parameters | On refuses that form. Stricter | No |
| `org.bouncycastle.rsa.max_size` (16384 bits), `org.bouncycastle.rsa.allow_unsafe_mod`, `org.bouncycastle.rsa.max_mr_tests`, `org.bouncycastle.ec.fp_max_size`, `org.bouncycastle.ec.fp_certainty`, `org.bouncycastle.ec.max_f2m_field_size` | BouncyCastle's | Move the key size and key validation bounds, or refuse keys. A key is decoded only after a pinned root, or a CA it vouched for, has vouched for its certificate | No |
| `org.bouncycastle.x509.max_cert_path_build_nodes` | 262,144 | Lower can only refuse a chain build. A receipt's build sees at most 10 certificates, each already authenticated | No |
| `org.bouncycastle.x509.max_policy_nodes` | 8,192 | Lower can only refuse a chain whose policy tree grows past it. Apple's certificates carry policies, so a very low value refuses genuine input | No |
| A provider registered with `Security` as `"BC"` | none | BouncyCastle's PKIX builder and validator run their internal checks on that instance instead of their own. It is the same class, or a subclass; only in-process code that changes that instance could matter | No |

## Certificate revocation

Since 0.14.0 every verify call checks each certificate below the trust
anchor against three sources, offline, after the chain and the signature
and before the payload is read. The contract is
[docs/design/revocation.md](../docs/design/revocation.md).

- **The built-in list.** `AppleRevocations` holds the repository's
  `certs/revocations.json`, compiled in, so no classpath resource can
  replace it, and it cannot be turned off. It grows with releases. On
  2026-12-22 none of its nineteen entries is a certificate seen on a
  genuine App Store chain.
- **Apple's lists**, passed as `revocationLists`: CRL files exactly as you
  downloaded them (DER), any order, at most 16 of 1 MiB each.
- **`distrust`**: `new RevokedCertificate(issuerId, serial)`, for a
  revocation you learn of before a release carries it. The issuer id is
  the lowercase hex SHA-256 of the issuing CA's subject Name followed by
  its SubjectPublicKeyInfo, both as encoded in that CA's certificate; the
  serial is hex, either case. At most 1,000. The ids of Apple's CAs, and a
  command for any other, are in
  [Getting an issuer id](../docs/design/revocation.md#getting-an-issuer-id):
  a wrong id is accepted and revokes nothing.

A listed certificate is revoked whatever the list's age and whatever the
dates on its entry, because whoever holds a leaked key also picks the
payload's date. A `certificateHold` entry counts only while its list is
fresh at the `Config` clock; a `removeFromCRL` entry never counts, nor
does one whose reason says the certificate only went out of use
(`affiliationChanged`, `superseded`, `cessationOfOperation`). A
missing or stale list never fails a call.

`Verifier.create` throws `IllegalArgumentException`, naming the setting
and its index, when a list is not a DER CRL, is over a bound, is signed by
no configured issuer, or is older than the newest list the built-in file
records for that issuer (Apple's stale `www.apple.com/appleca/root.crl`,
still linked from its PKI page, is refused this way), when an added issuer
does not qualify, or when a `distrust` entry is malformed. A genuine list
in a format the library does not read (version 1, no `nextUpdate`, a
distribution point, a delta, an unknown critical extension) is ignored,
not refused, so a change at Apple cannot stop your service from starting.
An added issuer that is itself revoked is set aside with any list it
signed, not refused: a path through it fails with `CERTIFICATE_REVOKED`.

Two read-only properties tell you what to fetch and whether it is in
force:

- `verifier.revocationUrls()`: the lists to download. With the default
  roots, `http://crl.apple.com/root.crl`, `applerootcag3.crl`,
  `wwdrg5.crl` and `wwdrg6.crl` on the same host. Each list is
  authenticated by its issuer's signature, so plain HTTP is fine.
- `verifier.revocationValidUntil()`: the earliest `nextUpdate` of the
  lists in force, as an `Instant`, or null when one is missing. Alert on
  null or on an instant in the past.

The library has no HTTP client, timer or setter. Refresh by building a new
verifier and swapping the reference; keep serving with the old one when a
download or a build fails:

```java
AtomicReference<Verifier> current = new AtomicReference<>(Verifier.create(Config.defaults()));

// On your scheduler, for example every 6 hours:
void refresh() {
    List<byte[]> lists = new ArrayList<>();
    for (String url : current.get().revocationUrls()) {
        lists.add(download(url));          // your HTTP client, with a timeout
    }
    try {
        current.set(Verifier.create(Config.builder().revocationLists(lists).build()));
    } catch (IllegalArgumentException refused) {
        alert(refused);                    // keep the verifier you have
    }
}
```

`revocationIssuers(Collection<X509Certificate>)` adds a CA that signs
lists, for a new Apple intermediate before a release knows it or for a
test PKI. It must be signed by a configured root, be a CA with `cRLSign`,
carry Apple's WWDR marker OID 1.2.840.113635.100.6.2.1 and not be revoked
itself. Its own list URL cannot be known from its certificate (Apple names
it on the certificates it signs), so add that URL to your download list
by hand.

Two limits hold for every package. A missing or stale list passes, so a
network attacker who withholds the lists, or keeps feeding an old one,
reduces the check to the built-in list and `distrust`; only monitoring of
`revocationValidUntil()` sees it. And the built-in list reaches you at the
speed of releases. [THREAT-MODEL.md](../THREAT-MODEL.md) §3.10 has the
rest.

One Java-only difference: a certificate whose Name is not DER (the parts
of one RDN out of order) verifies here only as a trust anchor, because
BouncyCastle re-encodes a certificate before checking its signature. The
issuer id is computed over the certificate's bytes as given; a root you
parsed with BouncyCastle rather than the JDK has already been re-encoded,
so pass the JDK's `X509Certificate` when the id must match the original
bytes.

## Resource bounds

Fixed constants, not configurable, except the ASN.1 nesting bound (below
the table) and BouncyCastle's other settings ([listed
above](#one-platform-caveat-bouncycastle-not-the-jdks-pkix)). The three
JSON bounds are jackson-core's default `StreamReadConstraints`, built into
the library's own reader factory, so a process-wide
`StreamReadConstraints.overrideDefaultStreamReadConstraints` does not
reach them; Jackson's string and document limits are above the size caps,
so the caps are what bound a JSON document's length. The three
size caps are checked before anything is decoded; the others as the
structure they bound is read:

| Bound | Value | `Reason` |
|---|---|---|
| Receipt base64, UTF-8 bytes | 3,145,728 | `TOO_LARGE` |
| Endpoint request body, UTF-8 bytes | 3,145,728 | `TOO_LARGE` (status 21002) |
| JWS, UTF-8 bytes | 262,144 | `TOO_LARGE` |
| JSON nesting depth, the outer object included | 1,000 (Jackson's default) | `MALFORMED` (JWS header, request body); a JWS payload is carried to the signature: `UNREADABLE_PAYLOAD` if it verifies |
| JSON member name, characters | 50,000 (Jackson's default) | as nesting depth |
| JSON number, characters | 1,000 (Jackson's default) | as nesting depth |
| ASN.1 nesting, constructed values | BouncyCastle's, 64 by default | `MALFORMED` (receipt envelope), `UNREADABLE_PAYLOAD` (signed receipt content), `INVALID_CERTIFICATE` (an `x5c` entry) |
| Certificates embedded in a receipt | 10 | `MALFORMED` |
| Receipt signer's depth below a pinned root, certificates each signed by the one above | none of its own: the path builder gets no maximum length, as the Rust core has none, so the cap of 10 embedded certificates is what ends a path, at ten below the root when the root is left out of the receipt. Until 2026-12-01 the JDK's default `maxPathLength` of 5 applied, and BouncyCastle 1.86 refused an eighth certificate under it | `MALFORMED`, from the certificate cap |
| SignerInfos in a receipt | 4 | `MALFORMED` |
| Extensions on one certificate, counted before it is parsed | 1,000 | The certificate is passed over: in a receipt's bag it names no signer and vouches for nothing (`MALFORMED`, "signer certificate not embedded", when it was the signer's), and an `x5c` leaf or intermediate stands for nothing (`UNTRUSTED_CHAIN`); `x5c[2]` is decoded but never used, so one over the cap is passed over without effect. Passed over even when the rest of it would not parse |
| Attributes on one SignerInfo, signed and unsigned together | 1,000 | The SignerInfo is left out; `MALFORMED`, "signer certificate not embedded", when none is left |

**Thread stack.** BouncyCastle's ASN.1 parser recurses, so a legal input
nested up to the bound needs stack: on OpenJDK 21 a SignerInfo
`digestAlgorithm` nested 55 deep overflows a 152 KB stack and parses on
160 KB, and a genuine receipt, a JWS and an endpoint call all complete on
64 KB. The
JVM's default is 1 MB. A host that gives its worker threads a small
`-Xss` or `Thread` stack size should keep it at 256 KB or more, plus
what its own framework's frames use; below that a hostile input ends
the call with a `StackOverflowError`, which is an `Error`, not a
`Failure`. The figures were measured on one JVM and one input shape;
frame sizes differ between the interpreter and the JIT and between
HotSpot and OpenJ9, so another JVM may need more. The same failure comes
from the other side: a host that raises
`org.bouncycastle.asn1.max_cons_depth` far above its default of 64 lets
a deeply nested input recurse past whatever stack the thread has, with
the same uncaught `StackOverflowError`, so do not raise it.

The ASN.1 nesting bound is BouncyCastle's
`org.bouncycastle.asn1.max_cons_depth`, 64 unless the host sets it. It is
read each time BouncyCastle opens an ASN.1 stream, from `java.security`
first, then a thread-local override, then the system property of that
name. Its count depends
on the shape by one: 65 nested SETs parse
when the innermost is empty and are refused when it holds a value. A
genuine Apple receipt nests 9 deep: a host that
sets the property below 9 would refuse every genuine receipt as
`MALFORMED`, so `Verifier.create` parses a value nested 9 deep and throws
`IllegalStateException` if BouncyCastle refuses it. A host that lowers
the property after create is not caught by create; the
[canary](#running-in-production) catches it.

**What the nesting costs.** Measured 2026-10-31 on OpenJDK 21 with
bcprov 1.86 in one shared 4-core container, by `WorstCaseDepthCostTest`'s
shape after 30 warm-up calls: a receipt at the 3 MiB cap filled with
nested SETs takes a median of 104, 177, 264 and 478 ms to refuse at 2,
16, 32 and 59 levels. A genuine receipt at the cap verifies in about
33 ms. The JIT barely helps: the first call at 59 levels took 457 ms. The
cost grows with the bytes and the depth and stops at the bound, and the
library has no depth guard of its own (DECISIONS.md R20 says why). A
host that needs a lower ceiling bounds concurrent calls and the time per
call, as `aprv-server` does.

Apple's own endpoint answers a request body of exactly 3,145,728 bytes and
sends HTTP 413 for 3,145,729 (measured 2026-09-23 against both of Apple's
verifyReceipt URLs; counted in UTF-8 bytes, not characters). Any HTTP layer
in front of `verifyReceiptEndpoint`, load balancer, reverse proxy, servlet
container, must accept at least that much, or it refuses receipts Apple
would have answered.

## Running in production

A checklist for a service that puts this library behind an HTTP endpoint.
Figures marked approximate were measured on OpenJDK 21, one thread,
BouncyCastle 1.86; expect yours to differ by machine.

**Self-test at startup, then keep it running as a canary.** Verify a
known-good Apple-signed receipt and a known-good Apple-signed JWS at startup,
and fail readiness unless both are `verified()`. Repeat every minute. The
two receipts `receipt-sandbox-legacy.b64` and `receipt-sandbox-g5.b64` under
the repository's `fixtures/public-receipts/` chain to the real
Apple roots and keep verifying, because validity is judged at their own
signing date. A vendored build keeps `fixtures/` at test scope, so a
production canary ships those two files as main resources, with
`LICENSE-upstream` beside them. It checks `verified()` only: both are
sandbox receipts with other developers' bundle ids, so the bundle id and
environment checks from
[What to check after verification](#what-to-check-after-verification) would
reject them. The repository has no JWS signed by a real Apple root (the
vendored Apple JWS fixtures are signed by a test CA), so keep one from your
own sandbox, such as a transaction you bought there. Why: the crypto
engines come from the library's own BouncyCastle instance, so a missing one
is not expected; if one were missing, both paths would answer a refusal
(`MALFORMED`, `INVALID_CERTIFICATE`, `UNTRUSTED_CHAIN` or
`INVALID_SIGNATURE`). And an
unchecked exception BouncyCastle throws while parsing is reported as a
verdict on the input. That is by design, so hostile input cannot page you.
It also means a broken host and an attack wave look alike in the counters.
`Failure.cause()` carries the exception when there is one (`INTERNAL_ERROR`,
and `UNREADABLE_PAYLOAD` when a parser threw), which explains one call but does not separate the two in
aggregate. A known-good input that must verify is what tells them apart.

**Let `Verifier.create` fail a broken runtime at deployment.** By default
`Verifier.create` asks the library's BouncyCastle provider for the SHA-256
digest, the ES256 signature, the X.509 certificate factory, the PKIX path
validator and builder and the Collection cert store, and checks the signature
of each of the three bundled Apple roots, the SHA-1 one included. It needs no
receipt or JWS. It checks the bundled roots, not the roots in your `Config`,
so a deployment with custom roots whose runtime lacks their signature
algorithm passes the probe and then answers `UNTRUSTED_CHAIN` to every
input that reaches the chain check: no signature by such a root verifies,
so nothing chains to it. If any
step fails, as on a stripped JRE, a
FIPS-mode JDK that refuses the provider or a corrupt jar, it throws
`IllegalStateException`, so the deploy fails instead of the first
request. `Config.builder().runtimeProbe(false)` turns the
probe off and saves only its share of start-up time; the bcprov version check
and the nesting check stay on, since neither asks the provider for an engine.
With the probe off, a
broken runtime shows up on the first call instead, as a refusal (see the
self-test above), or as `UNTRUSTED_CHAIN` when what is
broken is the default `SecureRandom`
([above](#one-platform-caveat-bouncycastle-not-the-jdks-pkix)). The probe does not replace the
self-test above: it proves the engines exist, not that a real receipt parses.

**Bound body size and concurrency at the edge.** Reject bodies above
3 MiB (3,145,728 bytes, the library's cap; see
[Resource bounds](#resource-bounds)), or lower if your product never sees
large receipts. Put a `Semaphore` (or a bounded executor) of about twice the
core count around the verify call. Why: memory, not CPU, is the limit. A
1 MB genuine receipt costs about 30 ms and about 30 MB of allocation per
call, a cap-sized one about 70 ms and 75 MB (approximate), so 100 such calls
at once exhaust a normal heap. Hostile input is not cheap to reject
either. Before the chain is trusted, the library decodes the payload's
whole attribute SET to find the receipt's creation date, the instant the
chain is judged at, and BouncyCastle builds the full tree to do it. A
cap-sized forgery built from many tiny attributes costs a few hundred
milliseconds and 150 to 200 MB of allocation per call on one 4 vCPU
machine; the
CPU time scales with the host, the allocation less so. Size the heap
against the concurrency limit: such a receipt adds about 66 MiB of peak
heap per call in flight, the most of any shape measured. A cap-sized
forgery whose signed content is a branching tree of constructed (BER)
OCTET STRINGs, of which BouncyCastle keeps a flattened copy at every node,
adds about 56 MiB. With 66 MiB a call,
a semaphore of 8 needs about 530 MiB of headroom above what the
application itself uses. The body cap and the concurrency limit are what
bound that, and they are the deployment's job.

**Warm up before taking traffic.** Build the `Verifier` at startup, not
lazily on the first request. `Verifier.create` takes about 450 ms cold, the
first receipt about 150 ms and the first JWS about 75 ms (approximate).
Those are OpenJDK 21 on one machine. Temurin 17 on a 4-vCPU box measured 2
to 3 times slower: `create` 1.0 to 1.3 s, the first receipt 170 to 240 ms
and the second call 50 to 75 ms. Size by your own measurement. Calls settle
only after about 1,000 to 2,000 of them, when the JIT has compiled the hot
paths. At 10 requests a second that is minutes of slower
answers after every deploy, so verify a known receipt and JWS that many
times before the instance reports ready.

**Export metrics and alert on the right ones.** Count results per `Reason`,
and keep a latency histogram and an input-size histogram. Page on
`INTERNAL_ERROR` and `UNREADABLE_PAYLOAD` (both status 21009 from the
endpoint): each is deterministic and points at the host, the library or a
change in Apple's format, not at the client. Alert, without paging, on a shift in the ratio of
`MALFORMED` (21002) and of 21003: that is either a client bug or someone
probing.

**Enforce the dependency set in the service build.** BouncyCastle
`bcpkix`, `bcprov` and `bcutil` at one version, and no duplicate
`org.bouncycastle` classes: a `jdk15on` jar and a `jdk18on` jar on one
classpath make `verifyReceipt` fail with a `LinkageError`, which the
never-throws contract does not cover. `jackson-core` 2.16 or newer. Make
the build fail on a violation rather than relying on review. See
[Vendoring](#vendoring) for why each floor exists.

**Write down the residual risk.** The validity instant is the payload's
own date, so a leaked historical Apple leaf key verifies a payload
back-dated into that key's validity window until the key is revoked in a
source this verifier reads: the built-in list (a release), a list you
pass (a refresh), or your `distrust` entries. Pass Apple's lists and alert
when `revocationValidUntil()` is null or in the past
([Certificate revocation](#certificate-revocation)); page on
`CERTIFICATE_REVOKED`. Watch Apple's published roots
(https://www.apple.com/certificateauthority/) for a change, and own the
root set in service config through `Config.builder().roots(...)` so a new root is
a config change, not a dependency bump.

**Prefer Java 17 or 21.** Java 8 is supported, but there
`Provider.getService` is synchronized, and every call makes several lookups
on the library's private BouncyCastle provider, so concurrent calls
serialise on it.

**Runtime notes: OpenJ9.** The vendor matrix in CI runs HotSpot JVMs only
(Temurin, Zulu, Corretto and the rest). IBM Semeru is not in it: on OpenJ9
0.61.0 (measured on 8.0.504, 21.0.12 and 25.0.4) the JIT can miscompile
BouncyCastle 1.86's `DERSet.encode` once the method is hot enough to be
recompiled at its highest optimisation levels. From then on every DER SET
the JVM encodes carries the length byte `0xFF`. Certificate checks
re-encode names, so signatures stop verifying: `Verifier.create` throws
`IllegalStateException`, and a verifier built before the miscompile
refuses genuine receipts. The failure is closed. No unsigned input was
accepted in any of the measured runs. It happens in some processes and
not in others, depending on when the JIT recompiles, and a second OpenJ9
bug seen in the same runs hangs the JVM inside a JIT thread. The library
is not tested on OpenJ9. If you run it there anyway, pass
`-Xjit:exclude={org/bouncycastle/asn1/DERSet.*}`, which stopped the
miscompile in every measured run, and keep the canary in the self-test
above running: it is what detects this on a host that has not. OpenJ9
honours only the last `-Xjit:` option, so merge the exclusion into any
`-Xjit:` options you already pass. Evidence:
[docs/evidence/2026-10-13-openj9-derset-jit.md](../docs/evidence/2026-10-13-openj9-derset-jit.md).

The worst-case CPU for one call is measured in the next section.

## Measured worst-case CPU

Measured on 2026-09-27 with `java-bench`'s `WorstCaseBenchmark`, which times
every shared case in `fixtures/cases.json` that carries a time budget:
oversized untrusted keys, a cross-signed certificate mesh, and the encoding
oddities inside certificates. OpenJDK 21.0.10, JMH 1.37, one thread, on a
shared 4-vCPU KVM guest (Intel Xeon Processor @ 2.10GHz). The JIT is warm:
each case runs once and is checked, then five 1-second warm-up iterations,
then five 1-second measured iterations in one fork. The genuine receipt
comes from `ReceiptBenchmark` (the same settings, two forks).

| Call | Mean | Slowest iteration |
|---|---:|---:|
| Slowest hostile case: `receipt/verify-genuine-padded-with-oversized-strangers` (a valid receipt carrying oversized certificates it does not need) | 2.4 ms | 2.7 ms |
| Next: `receipt/reject-untrusted-oversized-intermediates` | 1.2 ms | 1.4 ms |
| Slowest hostile JWS: `signed-data/intermediate-with-an-indefinite-certificate-length-does-not-crash` | 1.1 ms | 1.1 ms |
| Every other budgeted case | under 1.1 ms | under 1.2 ms |
| For scale: `verifyReceipt` on the genuine 187-purchase legacy receipt | 3.1 ms | 3.4 ms |
| For scale: `verifyReceiptEndpoint` on the same receipt | 4.0 ms | 4.4 ms |

No hostile case in the table costs more than an ordinary large receipt.
A case added since does:
`receipt/reject-signer-id-whose-issuer-reorders-the-certificate-rdns`, a
78 KB receipt whose two SignerIds and only certificate carry issuer
names of 1500 RDNs. Timed warm on 2026-10-12 with a plain loop, not JMH, on
another machine, it took about 11 ms a call where the legacy receipt
took 5 ms. For these cases the cost of a call follows the size of the input,
which the caps in [Resource bounds](#resource-bounds) limit; that is a
measurement over this suite, not a proof for every structure an attacker
can build. These are warm-JVM figures; see
[Running in production](#running-in-production) for the cold start. The
machine was shared with other work, so treat them as an order of magnitude.

Some unsigned parts of a receipt or a JWS once cost seconds, or an
`OutOfMemoryError`, inside BouncyCastle before anything was trusted. Each
bullet gives what that input costs today at the cap, measured on
2026-10-13 and 2026-10-14 with a plain loop, not JMH, on a 4 vCPU machine.
The figures from before each change are in the repository's
`docs/evidence/2026-10-13-java-digest-cost.md`,
`docs/evidence/2026-10-13-java-pretrust-reencoding.md` and
`docs/evidence/2026-10-13-java-pretrust-shape.md`, and, for the copies of
the root, in `THREAT-MODEL.md` at the repository root.

- A SignerInfo naming one of the eight slow digests BouncyCastle
  implements (GOST R 34.11-94, MD2, Whirlpool, GOST R 34.11-2012 and
  DSTU 7564) is refused before a byte is digested, as `INVALID_SIGNATURE`,
  for less than a SHA-256 receipt costs. The slowest digest still
  accepted, RIPEMD-160, costs 0.17 to 0.21 s warm and up to 0.44 s cold
  for a receipt with four SignerInfos naming Apple's receipt-signing
  certificate: the digest runs once per SignerInfo whose certificate
  passes the chain and marker checks.
- A SignerInfo whose signature label names one of those digests
  (md2WithRSAEncryption, a GOST or Streebog label, RSASSA-PSS over one of
  them) is refused before its signed attributes are hashed, as
  `INVALID_SIGNATURE`.
- A SignerInfo labelled RSASSA-PSS with a saltLength the signer's key
  cannot hold (RFC 8017) is refused before anything is allocated, as
  `INVALID_SIGNATURE`; a PSS signature whose salt fits verifies.
- A SignerInfo labelled with the generic composite OID
  (1.3.6.1.4.1.18227.2.1) is refused before any part is built, as
  `INVALID_SIGNATURE`. The per-pair composite OIDs of the LAMPS draft stay
  accepted.
- A SignerInfo whose issuer holds anything but strings is left out, and a
  bag entry is read as parsed, not re-encoded to DER: either input costs
  its parse, 0.25 to 0.9 s.
- A SignerInfo whose issuer holds an attribute that is not a type and one
  value makes the receipt `MALFORMED`, whatever its other SignerInfos
  hold, as in the core. BouncyCastle 1.87 refuses such an attribute; 1.86
  reads its first two elements, so the library counts them itself.
- A bag certificate whose names hold anything but strings, or whose
  algorithm parameters hold a SET, is passed over before it is converted:
  about its parse, 0.4 to 0.85 s, and up to 1.1 s for a value nested 50
  deep.
- A certificate labelled RSASSA-PSS with a saltLength its issuer's key
  cannot hold, or labelled with the generic composite OID, is signed by
  nobody, before anything is built.
- A certificate whose signature label names one of those digests
  (md2WithRSAEncryption under an RSA root, a GOST label under an EC one) is
  signed by nobody, before a byte is digested, and a copy of a root or of
  an accepted CA is not tried as an issuer again: a cap-sized stranger
  labelled md2WithRSAEncryption beside seven copies of the root costs 0.05
  to 0.2 s.
- A SignerInfo's signed attributes are hashed as sent, not re-encoded to
  DER: 0.5 to 0.9 s for one cap-sized nested attribute.

## Testing with synthetic receipts

Your own logic and wiring tests need none of this: mock `Verifier` and build
a `ReceiptPayload` by hand, or replay a sandbox receipt from your own app
(see [What to check after verification](#what-to-check-after-verification)).

Each payload type has one constructor containing all its fields. In
`ReceiptPayload`, pass `preorderDateMs` after `originalPurchaseDateMs`; in
`InAppPurchase`, pass `cancellationReason` after `cancellationDateMs`.
Use `null` when the value is absent.

For an end-to-end test, one that signs its own fake receipt or JWS and feeds
it through a real `Verifier`, add the `tests` test-jar classifier this
library publishes alongside the main jar. It ships `TestPki`, the same
synthetic-PKI signer this library's own suite uses:

```xml
<dependency>
  <groupId>io.github.emindeniz99</groupId>
  <artifactId>apple-purchase-receipt-verifier</artifactId>
  <version>0.14.1</version> <!-- x-release-please-version -->
  <classifier>tests</classifier>
  <type>test-jar</type>
  <scope>test</scope>
</dependency>
```

`TestPki` builds and signs certificates with the BouncyCastle jars the main
artifact already brings at compile scope, so declare nothing more. Do not
add `bcpkix`, `bcprov` or `bcutil` at test scope "for the tests": Maven
gives a dependency you declare directly the scope you declare, so the jar
drops off your runtime classpath and the service fails at start-up in
production (`Config.defaults()` or `Verifier.create` throws).

`TestPki` is a public class in
`io.github.emindeniz99.applepurchasereceiptverifier`; import it from any
package. Only the members below are public; the rest is this library's own
fixture machinery:

| Member | Builds |
|---|---|
| `TestPki.receipt()` | A fresh root/intermediate/leaf chain carrying Apple's marker OIDs, for CMS receipts |
| `TestPki.jws()` | The same, for a StoreKit 2 JWS |
| `TestPki.receiptPayload(bundleId, appVersion, opaque, sha1Hash, creationDate, inAppSets)` | A receipt attribute SET |
| `TestPki.inAppPurchase(quantity, productId, transactionId, originalTransactionId, purchaseDate, expiresDate)` | One in-app purchase attribute SET, for `inAppSets` above |
| `TestPki.claims(key, value, ...)` | An insertion-ordered claims map, for `signJws` |
| `pki.signReceipt(payload)` | CMS-signs a receipt payload with this chain |
| `pki.signJws(claims)` | Signs claims as a compact ES256 JWS with this chain in `x5c` |
| `pki.root` | The chain's trust anchor, to pin with `Config.builder().roots(...)` |
| `pki.intermediate` | The chain's intermediate, which issued `pki.leaf` |
| `pki.leaf` | The certificate that signs this chain's receipts and JWS |

```java
package io.github.emindeniz99.applepurchasereceiptverifier;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Collections;

// The receipt's own creation date pins the chain-validity instant, so the
// fixed clock below just has to be an instant TestPki.receipt()'s one-year
// chain actually covers: "now" always is.
Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

TestPki pki = TestPki.receipt();
byte[] payload = TestPki.receiptPayload(
        "com.example.app",
        "1.0",
        new byte[] {1, 2, 3, 4},   // opaqueValue
        new byte[] {5, 6, 7, 8},   // sha1Hash
        now.toString(),
        Collections.<byte[]>emptyList());
String receiptBase64 = Base64.getEncoder().encodeToString(pki.signReceipt(payload));

Config config = Config.builder()
        .roots(Collections.singleton(pki.root))
        .clock(Clock.fixed(now, ZoneOffset.UTC))
        .build();
Verifier verifier = Verifier.create(config);

VerificationResult<ReceiptPayload> result = verifier.verifyReceipt(receiptBase64);
// result.verified() is true; result.payload().bundleId() is "com.example.app"
```

This example is compile-checked against the built classes in
`ReadmeSyntheticReceiptExampleTest`, in `src/test/java`.

## Vendoring

The library is one package with no generated code, so copying
`src/main/java` and `src/shared/java` into another build works. The second
directory holds the config, result and payload classes; both are the same
package. What a vendored copy has
to carry with it, in short:

1. Copy both source directories into one source root.
2. Declare `jackson-core` 2.16+, `bcprov`, `bcutil` and `bcpkix` at one
   1.86+ release, and `org.jspecify:jspecify` (compile time only: Maven
   `provided`, Gradle `compileOnly`).
3. To run the tests, copy `src/test/java`, add JUnit 5 (any current 5.x) and
   `jackson-databind` (the version of your `jackson-core`) at test scope, and
   copy the repository's `fixtures/` and `certs/` beside your project
   directory (below). Compile as UTF-8, because some test sources hold
   non-ASCII text: set `project.build.sourceEncoding` in your own build
   (Gradle: `options.encoding`). A US-ASCII build does not compile the tests.
4. On every BouncyCastle upgrade, re-check the behaviours listed below.

**Licence and package name.** The MIT notice has to travel with the
sources, so copy `java/LICENSE` with them, and
`fixtures/public-receipts/LICENSE-upstream` with any receipt you ship. The
same licence lets you move the classes to a package of your own, and a
relocated copy cannot clash with the published jar if that arrives
transitively. That is the same-class-names problem the warning about the
`-wasm` jar describes at the top.

**Dependency floors.** `jspecify` carries the `@Nullable` annotations; the
library's pom declares it `optional`, since nothing reads it at run time, but the
sources do not compile without it.
`jackson-core` 2.16 or later: the JSON readers use its default `StreamReadConstraints` (the member-name bound arrived in 2.16,
the others in 2.15), and below it `Verifier.create` throws
`IllegalStateException`.
BouncyCastle `bcprov`, `bcutil` and `bcpkix` 1.86 or later, and below 1.86
`Verifier.create` throws `IllegalStateException` naming the bcprov it
found; with `bcutil` or `bcpkix` missing altogether it throws the same,
instead of the first `verifyReceipt` throwing a `NoClassDefFoundError`. 1.84 added the ASN.1 nesting bound (bcprov 1.81 throws
`StackOverflowError` out of `verifyReceipt` on a deeply nested receipt), and
1.85 fixed CVE-2026-12860, in the RSA PKCS#1 signature check the receipt
path uses. 1.85 also fixed CVE-2026-13506, in a lazy-parse path that only
CRL code reaches. Since 0.14.0 this library reads revocation lists with
BouncyCastle's ASN.1 `CertificateList`, not `X509CRL`; whether that reaches
the CVE's path is not established, and the 1.86 floor carries the fix
either way.
The pom declares all three jars, so Maven's nearest-wins rule no longer
lets another library's older bcprov replace them unnoticed; a BOM or your
own `dependencyManagement` still can, and the check at create is what
catches that. The check reads bcprov's version only; keep `bcutil` and
`bcpkix` at the same release.
The pom pins 1.87, and CI runs the suite on 1.86 as well (the
`java-bouncycastle-floor` job). 1.87 fixes CVE-2026-103611: comparing two
X.500 names took time quadratic in their RDN count, on names the sender
of a receipt chooses. The two releases answer alike on every genuine
receipt and JWS in the shared cases. They differ on two kinds of input
Apple does not send:
1.87 accepts an optional ASN.1 field once and in order, so a SignedData
with its certificates field twice, or a certificate with its extensions
field twice, verifies under 1.86 and is `MALFORMED` (in `x5c`,
`INVALID_CERTIFICATE`) under 1.87, as in the Rust core; and 1.87 refuses
a certificate date whose day its month does not have, which 1.86 rolled
into the next month (BouncyCastle's release notes; no test here). The
releases also count a path builder's maximum length differently, which
the library avoids by setting none.
A time-zone database that has America/Los_Angeles, which the endpoint's
Pacific-time dates need: a trimmed runtime (jlink, a slim container image)
without it makes `Verifier.create` throw `IllegalStateException`.

**What to re-check on a BouncyCastle upgrade.** The resource bounds and
two decode rules rest on behaviours of BouncyCastle 1.86, the floor, that
are not API contracts; where 1.87, the pin, differs, the bullet says so.
Each bullet
names one, the class that relies on it, and the test that pins it, or
"no test". Thread safety is not on the list: apart from the
provider instance, every BouncyCastle object is built per call, including
the CMS verifier builder, the PKIX validator and path builder (it keeps
per-build counters), the `CertificateFactory` (it keeps stream state
between calls) and every `Signature`.

- BouncyCastle bounds the nesting of every constructed value, definite or
  indefinite length, at 64 by default (`org.bouncycastle.asn1.max_cons_depth`),
  and throws an `IOException` past it. That bound is the library's only
  ASN.1 nesting bound, for the envelope, the payload, each x5c entry and
  every value BouncyCastle decodes inside them (an extension value inside
  a certificate, for example), so it must still exist, and still throw an
  `IOException`, after an upgrade. `Verifier.create` checks only that the
  bound admits 9 levels, what a genuine receipt needs; that it exists at
  all rests on the 1.86 floor. Tests:
  `ReceiptDecoderTest.asn1NestedPastBouncyCastlesBoundIsRefusedAsADefect`,
  `BouncyCastleFloorTest.createRefusesANestingBoundGenuineReceiptsDoNotFit`.
- The signature BIT STRING of a certificate is decoded lazily, so the
  decoders read it once on purpose (`PreTrustScreen.readCertificate`, for
  the bag and for x5c). Tests:
  `CertificateDecodeTest.aNonSignerCertificateWithAnUnalignedSignatureIsInvalidReceiptFormat`,
  `CertificateDecodeTest.anX5cLeafWithAnUnalignedSignatureIsInvalidCertificate`.
- `IA5String` does not check that its bytes are seven-bit, so
  `ReceiptDecoder.decodeString` does. Test:
  `ReceiptDecoderTest.anIa5StringWithAByteFrom0x80UpIsKeptRaw`.
- Converting a certificate to a JCA `X509Certificate`
  (`JcaX509CertificateConverter`) does not decode its key;
  `getPublicKey()` does. `ReceiptCertificates.decode` and
  `JwsCore.decodeChain` convert every entry before any is vouched for, so
  the top-down rule in `AppleTrust` rests on this. Tests:
  `UnauthenticatedKeyCostTest.aGenuineReceiptPaddedWithHugeKeysVerifiesQuickly`,
  `UnauthenticatedKeyCostTest.aJwsWhoseCertificatesHaveHugeKeysIsRefusedQuickly`.
- A SignerId in subjectKeyIdentifier form matches on the extension's
  octets, or on a SHA-1 of the encoded SubjectPublicKeyInfo, and decodes no
  key (`ReceiptCertificates.signers`). No test.
- `BCStrictStyle.areEqual` compares two names RDN by RDN, in order, in
  linear time. `ReceiptCertificates.signers` uses it for the
  issuer-and-serial form in place of `SignerId.match`. Test, for reordered
  names only:
  `UnauthenticatedKeyCostTest.aSignerIdWhoseIssuerReordersTheCertificatesRdnsIsRefusedQuickly`.
  No test times two equal long names.
- `SignerInformationStore` keys its signers by SignerId, and comparing two
  issuer names costs time quadratic in their RDN count (1.86; 1.87 scans
  its signers and compares names in N log N).
  `ReceiptCore.oneSigner` gives each SignerInfo a store of its own, which
  compares nothing. Test:
  `UnauthenticatedKeyCostTest.twoSignerIdsWhoseIssuersReorderEachOthersRdnsAreRefusedQuickly`.
- Of the digests the CMS layer resolves, the eight in
  `ReceiptCore.REFUSED_DIGESTS` cost 2.9 to 25 times SHA-256 and every other
  one at most 2.6 times. A signature label is refused by the digest
  `DefaultDigestAlgorithmIdentifierFinder` finds for it
  (`ReceiptCore.namesRefusedDigest`), so a release that adds a slow digest
  needs it on the list, and one that adds a slow label needs the finder to
  map it. Tests: `DigestDenylistCostTest`,
  `UnauthenticatedKeyCostTest.aCertificateLabelledGost2001UnderAnEcRootIsSignedByNobody`.
- `SignerInformation` reads its signed attributes for hashing through the
  overridable `getEncodedSignedAttributes()`, and a subclass can read the
  protected `signedAttributeSet`. `ReceiptCore.SignedAsSent` overrides it to
  hash them as sent, not re-encoded to DER. Test:
  `UnauthenticatedKeyCostTest.aSignerInfoWhoseSignedAttributesHoldNestedSetsIsHashedAsSent`.
- The CMS verifier hands `ContentVerifierProvider.get` the algorithm it is
  about to build: the one its name for the SignerInfo's labels resolves to,
  with the signatureAlgorithm's unsigned parameters.
  `ReceiptCore.signerVerifier` refuses the generic composite label and an
  RSASSA-PSS salt the key cannot hold there. Tests:
  `UnauthenticatedKeyCostTest.aSignerInfoWithAnEacPssLabelAndAHugeSaltIsRefusedBeforeAnythingIsAllocated`,
  `UnauthenticatedKeyCostTest.aSignerInfoWithACompositeLabelOfManyPartsIsRefusedBeforeTheContentIsRead`.
- `X509Certificate.verify` refuses a certificate whose outer
  signatureAlgorithm differs from its TBS's before it builds a verifier
  from the outer one. `AppleTrust.signedBy` screens the TBS label (the
  composite and refused-digest labels, `AppleTrust.saltFits`) and relies
  on this for the outer one. Test:
  `UnauthenticatedKeyCostTest.aCertificateWhoseOuterLabelDiffersFromItsTbsLabelIsSignedByNobody`.
- A certificate's extensions and a SignerInfo's attributes go into a
  `java.util.Hashtable` keyed by OID, where OIDs of one hash make building
  the table quadratic (1.86; 1.87 keeps both in a `TreeMap`).
  `PreTrustScreen.MAX_OID_TABLE_ENTRIES` is set from an
  estimate read off the sources. No test times the table. These pin the cap:
  `UnauthenticatedKeyCostTest.aSignerCertificateAtTheExtensionCapVerifiesAndOneOverIsPassedOver`,
  `UnauthenticatedKeyCostTest.aSignerInfoAtTheAttributeCapVerifiesAndOneOverIsLeftOut`.
- The certificate parser reads a tagged first TBS field as the version,
  whatever its tag number, and reads extensions only from a later `[3]`
  field. `PreTrustScreen.tooManyExtensions` counts every `[3]` after the
  first field. Tests:
  `UnauthenticatedKeyCostTest.everyExtensionsFieldOfTheTbsCounts`,
  `UnauthenticatedKeyCostTest.aVersionTaggedThreeIsNotCountedAsExtensions`.
- The X.509 object keeps extension values as octets until they are asked
  for, so `PreTrustScreen.convertible` screens only names and algorithm
  parameters. Test:
  `UnauthenticatedKeyCostTest.aBagCertificateWithNestedSetsInsideAnExtensionStaysCheap`.
- DER encoding of an RDN's SET OF values encodes each value once and sorts
  the encodings in N log N. It is the one SET `PreTrustScreen.convertible`
  cannot leave out. Test:
  `UnauthenticatedKeyCostTest.aBagCertificateWithOneWideRdnStaysCheap`.
- Parsing an EXTERNAL puts any element that is not an OID, an INTEGER or a
  tagged object in its data value descriptor, so `PreTrustScreen.holdsSet`
  looks there and in the content. Tests:
  `UnauthenticatedKeyCostTest.aBagCertificateWhoseKeyParametersHoldNestedSetsInAnExternalIsPassedOverUnconverted`,
  `UnauthenticatedKeyCostTest.aSignerInfoWhoseSignatureParametersHoldNestedSetsInAnExternalIsLeftOut`.
- The PKIX path builder takes -1 as "no maximum path length"
  (`ReceiptCore.validateChain`), and returns a path as long as the
  certificate cap admits. Under a maximum the releases disagree: 1.86
  counts every certificate and lets one more through than the number
  says, 1.87 counts the CAs that are not self-issued, as RFC 5280 does.
  A release that stopped honouring -1 would refuse the shared cases
  `receipt/accept-a-path-of-seven` and `receipt/accept-a-path-of-eight`.
  The builder matches issuers by name and tries every ordering, so its
  work on same-named CAs grows fast, but only certificates a pinned root
  vouches for reach it
  (`docs/evidence/2026-12-01-java-unbounded-path-builder.md`).
  Tests: `ReceiptVerificationTest.acceptsAPathOfSevenTheBuilderValidates`,
  `ReceiptVerificationTest.acceptsAPathOfEightAndOneAsLongAsTheCertificateCapAdmits`,
  `ReceiptVerificationTest.acceptsSelfIssuedCasOnAPathOfEight`.
- The ASN.1 classes read a structure's fields as the release's parser
  does: 1.87 refuses an optional field that is repeated or out of order
  and an element after the last, where 1.86 let a repeated field replace
  the first and ignored the rest. `PreTrustScreen.stringsOnly` counts the
  elements of a name attribute so that both releases refuse one of three.
  Under 1.86 the count is also a cost bound, and the reason it stays
  while 1.86 is the floor: 1.86 reads an attribute's first two elements
  and keeps the third in the encoding, so nested SETs behind a string
  value passed the screen and were sorted when the certificate's names
  were DER-encoded, 2.3 to 2.7 s for a name near the cap against 0.4 s
  with the count
  (`docs/evidence/2026-12-03-bc186-name-attribute-third-element.md`).
  Tests:
  `ReceiptSignerInfoTest.aStrangerSignerInfoWhoseIssuerIsNotANameIsMalformed`,
  `UnauthenticatedKeyCostTest.aBagCertificateWhoseNameHidesNestedSetsBehindAStringIsRefusedBeforeItIsConverted`.

**The trust anchors are compiled in.** The three roots are base64
constants in `AppleRootCerts`. To add a root Apple publishes, add its
`.cer` to the repository's `certs/`, add its base64 as a constant and to
the `parse(...)` call, and add the fingerprint Apple lists on its PKI page
(check it with `sha256sum` on the DER file) to `AppleRootCertsTest`, which
pins the set against both.

**The tests need the shared fixtures.** They read the directory
`-Daprv.fixtures.dir=...` names. Maven forwards that property to the tests;
Gradle needs `test { systemProperty 'aprv.fixtures.dir', '...' }`. With the
property unset, as under an IDE's own JUnit runner, they read `../fixtures`
relative to the test JVM's working directory if it holds `cases.json`, else
the nearest `fixtures/` holding `cases.json` at or above the directory the
compiled tests sit in. So an IDE run with `fixtures/` at your project root,
or beside your project directory, needs no runner setting. Maven always
passes the property (the pom defaults it to `fixtures/` beside the project
directory), so under Maven any other layout needs `-Daprv.fixtures.dir=...`.
A vendored copy that keeps the data inside its own module can put
`fixtures/` and `certs/` under `src/test/resources/`: the build copies them
beside the compiled tests, where the lookup finds them, and its own build
then passes no property. The subset they
use is `cases.json`, `generated/`, `generated-0.7/`, `limits/`,
`public-receipts/` and `apple-official/`; `cases.schema.json` is not
read. `AppleRootCertsTest` also reads `certs/`, the sibling of the
fixtures directory. If either directory is missing, the tests that read it
fail with one message that names the path expected and points here; they do
not skip. Two tests read the build itself, relative to the working
directory. `TrustStoreIsolationTest` scans the library's package
directory, the test's own package, under whichever of `src/main/java` and
`src/shared/java` exists. So step 1's merged root passes when it is
`src/main/java`, a relocated copy scans its own package and not the rest
of the host's sources, and the test fails only when neither root holds
the package.
`BouncyCastleFloorTest` has one method that reads `./pom.xml` for
`<bouncycastle.version>X.Y[.Z]</bouncycastle.version>` and compares it with
the bcprov loaded; it is the one test to adapt to your own build. Declare
that property in your pom and it passes unchanged. With hardcoded versions
or a Gradle build, drop or rewrite that one method.

**The generators are not tests, and `mvn test` writes nothing.** The
classes named `*Fixture` or `*Fixtures` (other than `TestFixtures`) are
`main` programs with no `@Test`, so Maven never runs them. They are what
produced the committed files under `fixtures/`. Run one by hand and it
has no guard: given an output directory as its first argument (the
fixtures root, for `ReceiptBase64CapFixture`) it writes there; given none
it overwrites the committed files in `fixtures/generated/` or
`fixtures/generated-0.7/` (and `fixtures/limits/`, for
`ReceiptBase64CapFixture`) with files signed by fresh keys. That changes
the `contentSha256` recorded in `cases.json`, so
`ConformanceCasesTest` fails until those hashes are updated. The one test
among them,
`FixtureGeneratorTest`, writes `fixtures/generated/` only with
`-Dfixtures.generate=true`; without it the test is skipped, which is the
one skip every `mvn test` reports. Two of the generator classes are also
helpers that tests call, so they are not optional; the next paragraph says
which.

**Vendoring only part of the tests.** The generators can stay upstream.
Take the `*Test.java` files, `ConformanceCasesTest` among them, and the
helpers they share: `TestPki`, `Checks`, `TestFixtures`,
`SyntheticReceipts` and `HostPolicyProbe` (the child JVM of
`HostPolicyTest`), with `fixtures/` and `certs/` beside them as above.
Two generators go with them, because a test compiles against each:
`LargeReceiptFixture` (`InputSizeBoundsTest`) and `StandardShapeFixtures`
(`StandardShapesTest`); both need only `TestPki` and `TestFixtures`.
`FixtureGeneratorTest` and the other `*Fixture(s)` classes can be left
out: with them removed, the suite compiles and runs with no test
skipped, `BouncyCastleFloorTest` among them, provided your pom declares that
property. `HostPolicyTest` and
`TrustStoreIsolationTest` start a child JVM from `java.home` and skip
where there is no `java` binary there.

## Stability

The version is `0.x`: the API can still change between minor versions.
Fixed regardless, by the shared cases in `fixtures/cases.json`: the endpoint's wire
output (statuses, fields, value types, date formatting; key order is not
part of the contract), the `Reason` set, the size bounds, and `Long` epoch
milliseconds for every date. Everything else, method names, exception-free
error handling, and performance, may change in a minor version.

## Licence

MIT, see [LICENSE](./LICENSE).
