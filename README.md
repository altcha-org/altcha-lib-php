# ALTCHA PHP Library

A lightweight PHP library for creating and verifying [ALTCHA](https://altcha.org) challenges using key derivation functions (PBKDF2, Argon2id, Scrypt).

## Compatibility

- PHP 8.1+

## Migrating from V1 to V2

- [`MIGRATION-v1.md`](/MIGRATION-v1.md)

## Example

- [Basic Server](/examples/server.php)
- [Server Signature](/examples/server_verify.php)
- [ALTCHA Sentinel](/examples/server_sentinel.php)

## Installation

```sh
composer require altcha-org/altcha
```

## Usage

```php
<?php

require 'vendor/autoload.php';

use AltchaOrg\Altcha\Altcha;
use AltchaOrg\Altcha\CreateChallengeOptions;
use AltchaOrg\Altcha\SolveChallengeOptions;
use AltchaOrg\Altcha\VerifySolutionOptions;
use AltchaOrg\Altcha\Payload;
use AltchaOrg\Altcha\Algorithm\Pbkdf2;

$pbkdf2 = new Pbkdf2();
$altcha = new Altcha(
    hmacSignatureSecret: 'secret',
    hmacKeySignatureSecret: 'key-secret', // optional, enables fast verification path
);

// Create a new challenge
// Modify the cost and counter depending on the algorithm
$challenge = $altcha->createChallenge(new CreateChallengeOptions(
    algorithm: $pbkdf2,
    cost: 5000,
    counter: random_int(5000, 10000),
    expiresAt: time() + 600,
));

// Solve the challenge (client-side in production)
$solution = $altcha->solveChallenge(new SolveChallengeOptions(
    algorithm: $pbkdf2,
    challenge: $challenge,
));

// Verify the solution (server-side)
if ($solution !== null) {
    $payload = new Payload($challenge, $solution);
    $result = $altcha->verifySolution(new VerifySolutionOptions(
        algorithm: $pbkdf2,
        payload: $payload,
    ));

    if ($result->verified) {
        echo "Solution verified!\n";
    }
}
```

`VerifySolutionOptions::$payload` also accepts the raw base64-encoded string posted by the widget, or a decoded associative array — no manual parsing required:

```php
// $_POST['altcha'] is the base64-encoded payload string from the widget
$result = $altcha->verifySolution(new VerifySolutionOptions(
    payload: $_POST['altcha'],
    algorithm: $pbkdf2,
));
```

Verification is stateless: a solved payload stays valid until `expiresAt` and can be submitted again. Always set `expiresAt` (the default is no expiry). To accept each challenge only once, store its `signature` (unique per challenge) until it expires and reject repeats. Don't key on the raw payload string: the same solution can be encoded in many ways (JSON formatting, `counter` ± 2³²).

## API

### `Altcha`

```php
$altcha = new Altcha(
    hmacSignatureSecret: 'secret',
    hmacKeySignatureSecret: 'key-secret', // enables fast verification path
    hmacAlgorithm: HmacAlgorithm::SHA256, // default
);
```

`hmacSignatureSecret` is required for verification: without it (or with `''`), `createChallenge` returns unsigned challenges and `verifySolution` always fails with `invalidSignature`. Omit it only when creating/solving challenges you never verify (e.g. `Obfuscator`).

### `Altcha::createChallenge(CreateChallengeOptions $options): Challenge`

Creates a new challenge.

#### `CreateChallengeOptions`

| Parameter | Type | Default | Description |
|---|---|---|---|
| `algorithm` | `DeriveKeyInterface` | required | Key derivation algorithm |
| `cost` | `int` | required | Iterations/time cost |
| `counter` | `?int` | `null` | Counter for deterministic mode |
| `data` | `?array` | `null` | Custom metadata, a JSON object of scalar/`null` values (as in `altcha-lib` JS); signed in the same canonical form as JS. Strings must be valid UTF-8 (otherwise `JsonException`) |
| `expiresAt` | `DateTimeInterface\|int\|float\|null` | `null` | Unix timestamp (seconds, fractional allowed) for expiration; `0` means no expiry |
| `keyLength` | `int` | `32` | Derived key length in bytes |
| `keyPrefixLength` | `int` | `keyLength / 2` | Key prefix length in bytes |
| `memoryCost` | `?int` | `null` | Memory cost (Argon2id/Scrypt) |
| `nonce` | `?string` | `null` | Custom nonce (hex) |
| `parallelism` | `?int` | `null` | Parallelism factor (Scrypt) |
| `salt` | `?string` | `null` | Custom salt (hex) |

When `counter` is provided and `hmacKeySignatureSecret` is set, the challenge includes a `keySignature` (HMAC of the raw derived key bytes, compatible with `altcha-lib` for JS) for fast verification. Verification then only checks the submitted key against `keySignature` and skips re-derivation; a mismatch fails as `invalidSolution` with no fallback.

**Returns:** `Challenge` with `parameters` (`ChallengeParameters`) and `signature`.

### `Altcha::solveChallenge(SolveChallengeOptions $options): ?Solution`

Iterates counter values to find a derived key matching the challenge prefix.

#### `SolveChallengeOptions`

| Parameter | Type | Default | Description |
|---|---|---|---|
| `algorithm` | `DeriveKeyInterface` | required | Key derivation algorithm |
| `challenge` | `Challenge` | required | The challenge to solve |
| `start` | `int` | `0` | Initial counter value |
| `step` | `int` | `1` | Counter increment per iteration |
| `timeout` | `float` | `30.0` | Timeout in seconds |

**Returns:** `Solution` with `counter`, `derivedKey` (hex), and `time` (seconds). Returns `null` if no match is found.

### `Altcha::verifySolution(VerifySolutionOptions $options): VerifySolutionResult`

Verifies a solution against its challenge.

#### `VerifySolutionOptions`

| Parameter | Type | Default | Description |
|---|---|---|---|
| `algorithm` | `DeriveKeyInterface` | required | Key derivation algorithm; must match the challenge's signed `algorithm`, otherwise verification fails with `invalidSolution` |
| `payload` | `Payload\|string\|array` | required | Challenge + solution pair — a `Payload` object, a raw base64-encoded payload string (as posted by the widget), or a decoded associative array. Throws `InvalidArgumentException` if a string/array can't be parsed into a valid payload. |

#### `VerifySolutionResult`

| Property | Type | Description |
|---|---|---|
| `verified` | `bool` | Whether the solution is valid |
| `expired` | `bool` | Whether the challenge has expired |
| `invalidSignature` | `?bool` | Whether the challenge signature is invalid |
| `invalidSolution` | `?bool` | Whether the derived key doesn't match |
| `time` | `float` | Verification time in seconds |

### Key Derivation Algorithms

All algorithms implement `DeriveKeyInterface`.

#### PBKDF2

```php
use AltchaOrg\Altcha\Algorithm\Pbkdf2;
use AltchaOrg\Altcha\HmacAlgorithm;

new Pbkdf2();                        // PBKDF2/SHA-256
new Pbkdf2(HmacAlgorithm::SHA384);  // PBKDF2/SHA-384
new Pbkdf2(HmacAlgorithm::SHA512);  // PBKDF2/SHA-512
```

#### Argon2id

Requires `ext-sodium` (typically bundled with PHP).

```php
use AltchaOrg\Altcha\Algorithm\Argon2id;

new Argon2id();
```

Uses `memoryCost` from challenge options.

#### Scrypt

Requires `ext-scrypt` ([php-scrypt](https://github.com/DomBlack/php-scrypt)).

```php
use AltchaOrg\Altcha\Algorithm\Scrypt;

new Scrypt();
```

Uses `memoryCost` (r, default: 8) and `parallelism` (p, default: 1) from challenge options.

### `HmacAlgorithm`

Enum used for HMAC signing and PBKDF2 hash selection:

- `HmacAlgorithm::SHA256` - `SHA-256`
- `HmacAlgorithm::SHA384` - `SHA-384`
- `HmacAlgorithm::SHA512` - `SHA-512`

### `ServerSignature::verifyServerSignature(string|array $data, string $hmacKey, HmacAlgorithm $hmacAlgorithm = HmacAlgorithm::SHA256): ServerSignatureVerification`

Verifies a server signature payload.

#### `ServerSignatureVerification`

| Property | Type | Description |
|---|---|---|
| `verified` | `bool` | Whether the signature is valid, not expired, and solution verified |
| `expired` | `bool` | Whether the verification data has expired (or has no numeric `expire`) |
| `invalidSignature` | `bool` | Whether the HMAC signature is invalid |
| `invalidSolution` | `bool` | Whether the solution was not verified |
| `time` | `float` | Verification time in seconds |
| `verificationData` | `?ServerSignatureVerificationData` | Parsed verification data |

Verification data is parsed generically from URL-encoded params with auto-detected types (`bool`, `int`, `float`, `string`, `array` for `fields`/`reasons`). Access values via property or array syntax. Verification is stateless; to accept a payload only once, store its `signature` until `expire` and reject repeats.

```php
use AltchaOrg\Altcha\ServerSignature;

$result = ServerSignature::verifyServerSignature($payload, 'server-secret');

if ($result->verified) {
    $result->verificationData->expire;          // int
    $result->verificationData->score;           // float
    $result->verificationData->verified;        // bool
    $result->verificationData->fields;          // array
    $result->verificationData->classification;  // string
    $result->verificationData['email'];         // array access also works
}
```

### `ServerSignature::verifyFieldsHash(array $formData, array $fields, string $fieldsHash, HmacAlgorithm $hmacAlgorithm = HmacAlgorithm::SHA256): bool`

Verifies the hash of specific form fields.

```php
$isValid = ServerSignature::verifyFieldsHash(
    formData: ['name' => 'John', 'email' => 'john@example.com'],
    fields: ['name', 'email'],
    fieldsHash: hash('sha256', "John\njohn@example.com"),
);
```

### `Sentinel::verify(VerifyServerOptions $options): VerifyServerResult`

Verifies a payload remotely by calling [ALTCHA Sentinel](https://altcha.org)'s verify signature API, instead of verifying the HMAC signature locally. Useful when Sentinel issues and signs challenges directly, so your server doesn't need to hold the HMAC secret at all. Both Sentinel v2 (`POST /v2/verify/signature`) and Sentinel v1 (`POST /v1/verify/signature`) are supported; they differ in how the request is authenticated.

#### Sentinel v2

```php
use AltchaOrg\Altcha\Sentinel;
use AltchaOrg\Altcha\VerifyServerApiKey;
use AltchaOrg\Altcha\VerifyServerOptions;

$result = Sentinel::verify(new VerifyServerOptions(
    payload: $_POST['altcha'], // raw base64 string from POST /v2/verify, or a decoded array
    url: 'https://sentinel.example.com/v2/verify/signature',
    apiKey: new VerifyServerApiKey($sentinelApiKeyId, $sentinelApiKeySecret), // restricted or full key
    timeout: 10.0,
    retries: 2,
));

if ($result->verified) {
    // ...
}
```

- `apiKey` is a `restricted` or `full` API key of the account that owns the payload's (public) API key. It is sent as `Authorization: Basic base64(id:secret)`. Sentinel v2 rejects unauthenticated requests to `/v2/verify/signature` (`API_KEY_REQUIRED`).
- The request body is `{"payload": …}`. `secret` is not sent when `apiKey` is set.
- Sentinel v2 returns `verificationData` nested (`{"device": {"browser": …}}`). `Sentinel::verify` flattens it to the signed dotted keys (`$result->verificationData['device.browser']`); lists such as `fields` and `reasons` stay arrays.

#### Sentinel v1

```php
use AltchaOrg\Altcha\Sentinel;
use AltchaOrg\Altcha\VerifyServerOptions;

$result = Sentinel::verify(new VerifyServerOptions(
    payload: $_POST['altcha'], // raw base64 string from POST /v1/verify, or a decoded array
    url: 'https://sentinel.example.com/v1/verify/signature',
    secret: $sentinelApiKeySecret, // optional, checked against the payload's API key
    timeout: 10.0,
    retries: 2,
));

if ($result->verified) {
    // ...
}
```

- `/v1/verify/signature` takes no credentials. `secret` (the API key secret) is optional and is sent in the request body as `{"payload": …, "secret": …}`; Sentinel answers `WRONG_API_KEY_SECRET` when it is not the payload key's secret.
- This also applies to the `/v1/verify/signature` alias Sentinel v2 serves with `[server] v1_compat = true`.

#### `VerifyServerOptions`

| Parameter | Type | Default | Description |
|---|---|---|---|
| `payload` | `string\|array` | required | The payload to verify, as received from the client (raw base64 string or decoded array) |
| `url` | `string` | required | Full URL of the Sentinel endpoint: `/v2/verify/signature` (v2) or `/v1/verify/signature` (v1) |
| `secret` | `?string` | `null` | Sentinel v1 only: API key secret sent in the body and checked against the payload's API key. Ignored when `apiKey` is set |
| `httpClient` | `?HttpClientInterface` | `null` | Custom HTTP client. Defaults to a built-in stream-based client requiring no extra extension |
| `headers` | `array<string, string>` | `[]` | Additional headers to send with the request. Override the `Authorization` header set from `apiKey` |
| `timeout` | `float` | `10.0` | Per-attempt request timeout in seconds |
| `retries` | `int` | `0` | Number of retry attempts after the first try |
| `retryDelay` | `int` | `300` | Base delay in milliseconds between retries |
| `retryBackoff` | `RetryBackoff` | `RetryBackoff::Exponential` | Backoff strategy (`Fixed` or `Exponential`) applied to `retryDelay` |
| `apiKey` | `?VerifyServerApiKey` | `null` | Sentinel v2 only: `new VerifyServerApiKey(id, secret)` of a `restricted` or `full` API key, sent as HTTP Basic credentials |

#### Errors and retries

`4xx` responses (bad payload, missing or wrong credentials, rate limit) are definitive and returned immediately with `verified: false`. Redirects are not followed by the built-in client (they would forward the `Authorization` header to another host): a `3xx` is returned the same way, with `reason` `HTTP_<status>`. Network errors, `5xx` responses and unparseable bodies are retried up to `retries` times (with backoff). On an error response, `reason` is the `code` of Sentinel's error body (`{"code", "error", "statusCode"}`), e.g. `API_KEY_REQUIRED`; if the body has no `code` (as with Sentinel v1), its `error`; otherwise `HTTP_<status>`.

#### `VerifyServerResult`

| Property | Type | Description |
|---|---|---|
| `verified` | `bool` | Whether the payload was successfully verified |
| `apiKey` | `?string` | API key associated with the verification |
| `reason` | `?string` | Why verification failed: Sentinel's `reason` (e.g. `PAYLOAD_ALREADY_USED`, `INVALID_PAYLOAD`, `API_KEY_NOT_ALLOWED` (v2), `WRONG_API_KEY_SECRET` (v1)), the error code of a `4xx`/`5xx` response, or a network error message |
| `verificationData` | `?ServerSignatureVerificationData` | Verification data returned by Sentinel, flattened to dotted keys (`device.browser`) |

To use your own HTTP client (e.g. Guzzle, Symfony HttpClient) instead of the built-in stream-based one, implement `AltchaOrg\Altcha\Http\HttpClientInterface` and pass it via `httpClient`:

```php
use AltchaOrg\Altcha\Http\HttpClientInterface;
use AltchaOrg\Altcha\Http\HttpResponse;

class MyHttpClient implements HttpClientInterface
{
    public function send(string $url, string $method, array $headers, string $body, float $timeout): HttpResponse
    {
        // ... perform the request with your client of choice ...
        return new HttpResponse($statusCode, $responseBody);
    }
}
```

### `Payload`

Wraps a `Challenge` and `Solution` pair for verification and serialization.

```php
$payload = new Payload($challenge, $solution);

$payload->toArray();   // array
$payload->toJson();    // JSON string
$payload->toBase64();  // base64-encoded JSON
```

## V1 API

The V1 API is available under the `AltchaOrg\Altcha\V1` namespace. It uses simple hash-based challenges (SHA-1, SHA-256, SHA-512) instead of key derivation functions.

## Tests

```sh
vendor/bin/phpunit tests
```

## License

MIT
