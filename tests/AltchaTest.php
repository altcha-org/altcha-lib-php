<?php

namespace AltchaOrg\Altcha\Tests;

use AltchaOrg\Altcha\Algorithm\Pbkdf2;
use AltchaOrg\Altcha\Algorithm\Sha;
use AltchaOrg\Altcha\Algorithm\ShaAlgorithm;
use AltchaOrg\Altcha\Altcha;
use AltchaOrg\Altcha\Challenge;
use AltchaOrg\Altcha\ChallengeParameters;
use AltchaOrg\Altcha\CreateChallengeOptions;
use AltchaOrg\Altcha\HmacAlgorithm;
use AltchaOrg\Altcha\Payload;
use AltchaOrg\Altcha\ServerSignature;
use AltchaOrg\Altcha\Solution;
use AltchaOrg\Altcha\SolveChallengeOptions;
use AltchaOrg\Altcha\VerifySolutionOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class AltchaTest extends TestCase
{
    private Altcha $altcha;
    private Pbkdf2 $pbkdf2;

    protected function setUp(): void
    {
        $this->pbkdf2 = new Pbkdf2();
        $this->altcha = new Altcha('test-secret', 'test-key-secret');
    }

    public function testCreateChallenge(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 1000,
            keyPrefixLength: 1,
        ));

        self::assertEquals('PBKDF2/SHA-256', $challenge->parameters->algorithm);
        self::assertNotEmpty($challenge->parameters->nonce);
        self::assertNotEmpty($challenge->parameters->salt);
        self::assertEquals(1000, $challenge->parameters->cost);
        self::assertEquals(32, $challenge->parameters->keyLength);
        self::assertNotEmpty($challenge->parameters->keyPrefix);
        self::assertNotNull($challenge->signature);
    }

    public function testCreateChallengeDeterministic(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 1000,
            keyPrefixLength: 1,
            counter: 42,
            nonce: 'aabbccdd00112233aabbccdd00112233',
            salt: '11223344556677889900aabbccddeeff',
        ));

        self::assertEquals('aabbccdd00112233aabbccdd00112233', $challenge->parameters->nonce);
        self::assertEquals('11223344556677889900aabbccddeeff', $challenge->parameters->salt);
        self::assertNotNull($challenge->parameters->keySignature);

        // The prefix should be derived from the actual key
        self::assertNotEmpty($challenge->parameters->keyPrefix);
    }

    public function testSolveAndVerifyRoundTrip(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));

        self::assertInstanceOf(Solution::class, $solution);
        self::assertNotEmpty($solution->derivedKey);
        self::assertNotNull($solution->time);
        self::assertGreaterThanOrEqual(0, $solution->time);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $this->pbkdf2,
        ));

        self::assertTrue($result->verified);
        self::assertFalse($result->expired);
        self::assertNull($result->invalidSignature);
        self::assertNull($result->invalidSolution);
    }

    public function testSolveWithRandomPrefix(): void
    {
        // Non-deterministic: random prefix, solver must search
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            keyPrefixLength: 1,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));

        // With 1-byte prefix (256 possibilities), should almost always find a match
        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);

        // Verify without keySignature (no hmacKeySignatureSecret for random prefix)
        $altchaNoKeySecret = new Altcha('test-secret');
        $challenge2 = $altchaNoKeySecret->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            keyPrefixLength: 1,
        ));

        $solution2 = $altchaNoKeySecret->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge2,
            algorithm: $this->pbkdf2,
        ));

        if (null !== $solution2) {
            $payload2 = new Payload($challenge2, $solution2);
            $result2 = $altchaNoKeySecret->verifySolution(new VerifySolutionOptions(
                payload: $payload2,
                algorithm: $this->pbkdf2,
            ));
            self::assertTrue($result2->verified);
        }
    }

    public function testExpiration(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
            expiresAt: time() - 10, // expired 10 seconds ago
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $this->pbkdf2,
        ));

        self::assertFalse($result->verified);
        self::assertTrue($result->expired);
    }

    public function testExpiresAtMatchesJsSemantics(): void
    {
        // altcha-lib (JS): `expiresAt && expiresAt < Date.now() / 1000` — 0 means no expiry, negative is
        // expired, fractional values are allowed and compared against fractional seconds (no 1 s grace).
        $cases = [
            'zero: no expiry' => [0, false],
            'negative' => [-1, true],
            'fractional, half a second ago' => [microtime(true) - 0.5, true],
            'fractional, future' => [microtime(true) + 600.25, false],
        ];

        foreach ($cases as $name => [$expiresAt, $expired]) {
            $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
                algorithm: $this->pbkdf2,
                cost: 100,
                counter: 5,
                expiresAt: $expiresAt,
            ));
            $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
                challenge: $challenge,
                algorithm: $this->pbkdf2,
            ));
            self::assertInstanceOf(Solution::class, $solution);

            // Base64 round trip: a fractional expiresAt must survive decoding and stay covered by the signature.
            $result = $this->altcha->verifySolution(new VerifySolutionOptions(
                payload: (new Payload($challenge, $solution))->toBase64(),
                algorithm: $this->pbkdf2,
            ));

            self::assertSame($expired, $result->expired, $name);
            self::assertSame(!$expired, $result->verified, $name);
        }
    }

    public function testInvalidSignature(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        // Tamper with the challenge signature
        $tamperedChallenge = new Challenge($challenge->parameters, 'invalid_signature');
        $payload = new Payload($tamperedChallenge, $solution);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $this->pbkdf2,
        ));

        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSignature);
    }

    public function testMissingSignatureIsRejected(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        // Strip signature from challenge — must not bypass verification
        $strippedChallenge = new Challenge($challenge->parameters, null);
        $payload = new Payload($strippedChallenge, $solution);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $this->pbkdf2,
        ));

        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSignature);
    }

    public function testVerifierWithoutSignatureSecretRejectsEverything(): void
    {
        // Without a signature secret the parameters can't be authenticated, so a client could pick
        // its own keyPrefix/cost. Verification must fail closed, like altcha-lib (JS).
        foreach ([null, ''] as $secret) {
            $altcha = new Altcha($secret);
            $challenge = $altcha->createChallenge(new CreateChallengeOptions(
                algorithm: $this->pbkdf2,
                cost: 100,
                counter: 5,
            ));
            self::assertNull($challenge->signature);

            $solution = $altcha->solveChallenge(new SolveChallengeOptions(
                challenge: $challenge,
                algorithm: $this->pbkdf2,
            ));
            self::assertInstanceOf(Solution::class, $solution);

            foreach ([null, 'deadbeef'] as $signature) {
                $result = $altcha->verifySolution(new VerifySolutionOptions(
                    payload: new Payload(new Challenge($challenge->parameters, $signature), $solution),
                    algorithm: $this->pbkdf2,
                ));

                self::assertFalse($result->verified);
                self::assertTrue($result->invalidSignature);
            }
        }
    }

    public function testInvalidSolution(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        // Create a fake solution with wrong counter
        $fakeSolution = new Solution(999999, 'deadbeef');
        $payload = new Payload($challenge, $fakeSolution);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $this->pbkdf2,
        ));

        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSolution);
    }

    public function testCanonicalJsonMatchesJsLibrary(): void
    {
        // Expected strings produced by altcha-lib (JS) canonicalJSON() for the same parameters.
        $base = '"algorithm":"PBKDF2/SHA-256","cost":1,';
        $tail = ',"keyLength":32,"keyPrefix":"00","nonce":"aa","salt":"bb"}';
        $cases = [
            // Key order (array-index keys first, UTF-16 order), JS number formatting, U+2028, fractional expiresAt
            [
                '{"10":1,"9":2,"b":"\u2028/","a":null,"😀":true,"！":18446744073709551616,"tiny":1e-7,"small":0.000001,"i":1152921504606846976,"f":0.30000000000000004}',
                '{' . $base . "\"data\":{\"9\":2,\"10\":1,\"a\":null,\"b\":\"\u{2028}/\",\"f\":0.30000000000000004,\"i\":1152921504606847000,\"small\":0.000001,\"tiny\":1e-7,\"😀\":true,\"！\":18446744073709552000},\"expiresAt\":1790903243.159" . $tail,
            ],
            ['{}', '{' . $base . '"data":{},"expiresAt":1790903243.159' . $tail],
            ['{"0":"a","1":"b"}', '{' . $base . '"data":{"0":"a","1":"b"},"expiresAt":1790903243.159' . $tail],
            // Objects inside lists keep insertion order (index keys first), like JS sortKeys(); 2^-24 and 2^89
            // have a shorter round-trip form above the value
            [
                '{"q":6.1897001964269014e+26,"p":5.9604644775390625e-8,"l":[{"z":1,"1":"x","a":{"y":1,"b":2}}]}',
                '{' . $base . '"data":{"l":[{"1":"x","z":1,"a":{"y":1,"b":2}}],"p":5.960464477539063e-8,"q":6.189700196426902e+26},"expiresAt":1790903243.159' . $tail,
            ],
        ];

        foreach ($cases as [$dataJson, $expected]) {
            $wire = '{' . $base . '"data":' . $dataJson . ',"expiresAt":1790903243.159' . $tail;
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($wire, true, 512, \JSON_THROW_ON_ERROR);
            $params = ChallengeParameters::fromArray($decoded);

            self::assertSame($expected, $params->toCanonicalJson(), $dataJson);
            // The wire format keeps `data` an object, so a JS verifier canonicalizes it the same way.
            /** @var array{parameters: array<string, mixed>} $rewired */
            $rewired = json_decode((new Challenge($params, null))->toJson(), true, 512, \JSON_THROW_ON_ERROR);
            self::assertSame($expected, ChallengeParameters::fromArray($rewired['parameters'])->toCanonicalJson(), $dataJson);
        }
    }

    public function testChallengeParametersFromArray(): void
    {
        $arr = [
            'algorithm' => 'PBKDF2/SHA-256',
            'nonce' => 'abc',
            'salt' => 'def',
            'cost' => 500,
            'keyLength' => 16,
            'keyPrefix' => 'aa',
            'expiresAt' => 1234567890,
            'data' => ['foo' => 'bar'],
        ];

        $params = ChallengeParameters::fromArray($arr);

        self::assertEquals('PBKDF2/SHA-256', $params->algorithm);
        self::assertEquals('abc', $params->nonce);
        self::assertEquals('def', $params->salt);
        self::assertEquals(500, $params->cost);
        self::assertEquals(16, $params->keyLength);
        self::assertEquals('aa', $params->keyPrefix);
        self::assertEquals(1234567890, $params->expiresAt);
        self::assertEquals(['foo' => 'bar'], $params->data);
    }

    public function testPbkdf2DeriveKey(): void
    {
        $params = new ChallengeParameters(
            algorithm: 'PBKDF2/SHA-256',
            nonce: 'aabb',
            salt: 'ccdd',
            cost: 1000,
            keyLength: 32,
            keyPrefix: '',
        );

        $result = $this->pbkdf2->deriveKey($params, (string) hex2bin('ccdd'), (string) hex2bin('aabb') . pack('N', 0));

        self::assertEquals(32, \strlen($result->derivedKey));
        self::assertNull($result->parameterOverrides);
    }

    public function testPbkdf2Sha384(): void
    {
        $pbkdf2 = new Pbkdf2(HmacAlgorithm::SHA384);

        self::assertEquals('PBKDF2/SHA-384', $pbkdf2->getAlgorithmName());

        $params = new ChallengeParameters(
            algorithm: 'PBKDF2/SHA-384',
            nonce: 'aabb',
            salt: 'ccdd',
            cost: 100,
            keyLength: 48,
            keyPrefix: '',
        );

        $result = $pbkdf2->deriveKey($params, (string) hex2bin('ccdd'), (string) hex2bin('aabb') . pack('N', 0));
        self::assertEquals(48, \strlen($result->derivedKey));
    }

    public function testPbkdf2Sha512(): void
    {
        $pbkdf2 = new Pbkdf2(HmacAlgorithm::SHA512);

        self::assertEquals('PBKDF2/SHA-512', $pbkdf2->getAlgorithmName());
    }

    public function testPayloadSerialization(): void
    {
        $params = new ChallengeParameters(
            algorithm: 'PBKDF2/SHA-256',
            nonce: 'abc',
            salt: 'def',
            cost: 100,
            keyLength: 32,
            keyPrefix: 'ff',
        );
        $challenge = new Challenge($params, 'sig123');
        $solution = new Solution(42, 'deadbeef', 0.5);

        $payload = new Payload($challenge, $solution);

        $json = $payload->toJson();
        /** @var array<string, array<string, mixed>> $decoded */
        $decoded = json_decode($json, true);

        self::assertArrayHasKey('challenge', $decoded);
        self::assertArrayHasKey('solution', $decoded);
        self::assertEquals(42, $decoded['solution']['counter']);
        self::assertEquals('deadbeef', $decoded['solution']['derivedKey']);

        $base64 = $payload->toBase64();
        self::assertEquals($json, base64_decode($base64));
    }

    public function testVerifySolutionWithKeySignatureFastPath(): void
    {
        // Deterministic mode generates keySignature for fast verification
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 10,
        ));

        self::assertNotNull($challenge->parameters->keySignature);

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $this->pbkdf2,
        ));

        self::assertTrue($result->verified);
    }

    public function testKeySignatureMatchesJsLibrary(): void
    {
        // Vector produced by altcha-lib (JS): HMAC-SHA256('test-key-secret', raw derived key bytes)
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 1000,
            counter: 42,
            nonce: 'aabbccdd00112233aabbccdd00112233',
            salt: '11223344556677889900aabbccddeeff',
        ));

        self::assertSame('5407a44a6e9f4a8e4698cb44cfae6292476524b61f3ce219fbb407267c951caa', $challenge->parameters->keySignature);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: new Payload($challenge, new Solution(42, 'f2e25aab6d5e504747ad0f52b1ce42afd99d8014634f263ea42b206300037acf')),
            algorithm: $this->pbkdf2,
        ));

        self::assertTrue($result->verified);
    }

    public function testKeySignatureMismatchDoesNotFallBackToDerivation(): void
    {
        // Same challenge-signing secret, different key-signing secret: the solution is valid,
        // but the keySignature cannot match, and (like altcha-lib JS) the mismatch is final.
        $minter = new Altcha('test-secret', 'other-key-secret');
        $challenge = $minter->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 10,
        ));
        $solution = $minter->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));
        self::assertInstanceOf(Solution::class, $solution);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: new Payload($challenge, $solution),
            algorithm: $this->pbkdf2,
        ));

        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSolution);
    }

    public function testOddLengthKeyPrefix(): void
    {
        $altcha = new Altcha('test-secret');
        $challenge = $altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            keyPrefix: 'a',
        ));
        $params = $challenge->parameters;

        $solution = $altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));
        self::assertInstanceOf(Solution::class, $solution);
        self::assertStringStartsWith('a', $solution->derivedKey);
        self::assertTrue($altcha->verifySolution(new VerifySolutionOptions(
            payload: new Payload($challenge, $solution),
            algorithm: $this->pbkdf2,
        ))->verified);

        // A genuinely derived key that does not start with the half-byte prefix must be rejected
        for ($counter = 0;; $counter++) {
            $key = bin2hex($this->pbkdf2->deriveKey($params, (string) hex2bin($params->salt), hex2bin($params->nonce) . pack('N', $counter))->derivedKey);
            if (!str_starts_with($key, 'a')) {
                break;
            }
        }

        $result = $altcha->verifySolution(new VerifySolutionOptions(
            payload: new Payload($challenge, new Solution($counter, $key)),
            algorithm: $this->pbkdf2,
        ));
        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSolution);
    }

    public function testServerSignatureVerification(): void
    {
        $hmacKey = 'server-secret';
        $algorithm = HmacAlgorithm::SHA256;
        $expires = time() + 60;
        $verificationData = 'verified=true&expire=' . $expires . '&score=0.5&fields=field1,field2&classification=GOOD';

        $hash = hash($algorithm->hashAlgo(), $verificationData, true);
        $signature = bin2hex(hash_hmac($algorithm->hashAlgo(), $hash, $hmacKey, true));

        $result = ServerSignature::verifyServerSignature([
            'algorithm' => $algorithm->value,
            'verificationData' => $verificationData,
            'signature' => $signature,
            'verified' => true,
        ], $hmacKey);

        self::assertTrue($result->verified);
        self::assertFalse($result->expired);
        self::assertFalse($result->invalidSignature);
        self::assertFalse($result->invalidSolution);
        self::assertGreaterThan(0.0, $result->time);
        self::assertNotNull($result->verificationData);
        self::assertTrue($result->verificationData->verified);
        self::assertEquals($expires, $result->verificationData->expire);
        self::assertEquals(0.5, $result->verificationData->score);
        self::assertEquals(['field1', 'field2'], $result->verificationData->fields);
        self::assertEquals('GOOD', $result->verificationData->classification);
        self::assertEquals('GOOD', $result->verificationData['classification']);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRejectedVerifiedValues(): iterable
    {
        yield 'false' => ['verified=false'];
        yield 'zero' => ['verified=0'];
        yield 'one' => ['verified=1'];
        yield 'non-boolean string' => ['verified=no'];
        yield 'array' => ['verified[]=true'];
        yield 'missing' => ['score=0.5'];
    }

    #[DataProvider('provideRejectedVerifiedValues')]
    public function testServerSignatureRejectsSignedNotVerified(string $verifiedParam): void
    {
        $hmacKey = 'server-secret';
        $algorithm = HmacAlgorithm::SHA256;
        $verificationData = $verifiedParam . '&expire=' . (time() + 60);

        $hash = hash($algorithm->hashAlgo(), $verificationData, true);
        $signature = bin2hex(hash_hmac($algorithm->hashAlgo(), $hash, $hmacKey, true));

        // Outer "verified" is unsigned and client-controlled; it must not override the signed value.
        $result = ServerSignature::verifyServerSignature(base64_encode(json_encode([
            'algorithm' => $algorithm->value,
            'verificationData' => $verificationData,
            'signature' => $signature,
            'verified' => true,
        ]) ?: ''), $hmacKey);

        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSolution);
        self::assertFalse($result->invalidSignature);
    }

    public function testServerSignatureInvalid(): void
    {
        $result = ServerSignature::verifyServerSignature('invalid', 'key');
        self::assertFalse($result->verified);

        $result = ServerSignature::verifyServerSignature([
            'algorithm' => 'md5',
            'verificationData' => 'asd',
            'signature' => 'sig',
            'verified' => true,
        ], 'key');
        self::assertFalse($result->verified);
    }

    public function testServerSignatureExpired(): void
    {
        $hmacKey = 'server-secret';
        $algorithm = HmacAlgorithm::SHA256;
        $expires = time() - 60; // expired
        $verificationData = 'verified=true&expire=' . $expires;

        $hash = hash($algorithm->hashAlgo(), $verificationData, true);
        $signature = bin2hex(hash_hmac($algorithm->hashAlgo(), $hash, $hmacKey, true));

        $result = ServerSignature::verifyServerSignature([
            'algorithm' => $algorithm->value,
            'verificationData' => $verificationData,
            'signature' => $signature,
            'verified' => true,
        ], $hmacKey);

        self::assertFalse($result->verified);
        self::assertTrue($result->expired);
        self::assertFalse($result->invalidSignature);
        self::assertFalse($result->invalidSolution);
    }

    public function testServerSignatureWithoutExpireIsExpired(): void
    {
        $hmacKey = 'server-secret';
        $verificationData = 'verified=true';
        $hash = hash('sha256', $verificationData, true);
        $signature = bin2hex(hash_hmac('sha256', $hash, $hmacKey, true));

        $result = ServerSignature::verifyServerSignature([
            'algorithm' => HmacAlgorithm::SHA256->value,
            'verificationData' => $verificationData,
            'signature' => $signature,
            'verified' => true,
        ], $hmacKey);

        self::assertFalse($result->verified);
        self::assertTrue($result->expired);
        self::assertFalse($result->invalidSignature);
    }

    public function testCreateChallengeKeepsKeyPrefixZero(): void
    {
        $sha = new Sha();
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $sha,
            cost: 1,
            keyPrefix: '0',
        ));

        self::assertSame('0', $challenge->parameters->keyPrefix);

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $sha,
            timeout: 5.0,
        ));
        self::assertNotNull($solution);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: new Payload($challenge, $solution),
            algorithm: $sha,
        ));
        self::assertTrue($result->verified);
    }

    public function testVerifySolutionRejectsChallengeForOtherAlgorithm(): void
    {
        // A cheap SHA-256 challenge, solved for the verifier's PBKDF2, must not pass as a PBKDF2 challenge.
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: new Sha(),
            cost: 1,
            keyPrefix: '0',
        ));
        $pbkdf2 = new Pbkdf2();
        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $pbkdf2,
            timeout: 5.0,
        ));
        self::assertNotNull($solution);

        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: new Payload($challenge, $solution),
            algorithm: $pbkdf2,
        ));

        self::assertFalse($result->verified);
        self::assertTrue($result->invalidSolution);
        self::assertNull($result->invalidSignature);
    }

    public function testVerifyFieldsHash(): void
    {
        $formData = [
            'field1' => 'value1',
            'field2' => 'value2',
        ];

        $fields = ['field1', 'field2'];
        $fieldsHash = hash('sha256', "value1\nvalue2");

        $isValid = ServerSignature::verifyFieldsHash($formData, $fields, $fieldsHash);

        self::assertTrue($isValid);
    }

    public function testChallengeWithData(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 1,
            data: ['foo' => 'bar'],
        ));

        self::assertEquals(['foo' => 'bar'], $challenge->parameters->data);

        $json = $challenge->parameters->toCanonicalJson();
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($json, true);
        self::assertEquals(['foo' => 'bar'], $decoded['data']);
    }

    public function testShaAlgorithmNames(): void
    {
        self::assertEquals('SHA-1', (new Sha(ShaAlgorithm::SHA1))->getAlgorithmName());
        self::assertEquals('SHA-256', (new Sha(ShaAlgorithm::SHA256))->getAlgorithmName());
        self::assertEquals('SHA-384', (new Sha(ShaAlgorithm::SHA384))->getAlgorithmName());
        self::assertEquals('SHA-512', (new Sha(ShaAlgorithm::SHA512))->getAlgorithmName());
    }

    public function testShaDeriveKey(): void
    {
        $sha = new Sha(ShaAlgorithm::SHA256);

        $params = new ChallengeParameters(
            algorithm: 'SHA-256',
            nonce: 'aabb',
            salt: 'ccdd',
            cost: 0,
            keyLength: 32,
            keyPrefix: '',
        );

        $result = $sha->deriveKey($params, (string) hex2bin('ccdd'), (string) hex2bin('aabb') . pack('N', 0));

        self::assertEquals(32, \strlen($result->derivedKey));
        self::assertNull($result->parameterOverrides);
    }

    public function testShaSolveAndVerifyRoundTrip(): void
    {
        $sha = new Sha(ShaAlgorithm::SHA256);

        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $sha,
            cost: 0,
            counter: 5,
        ));

        self::assertEquals('SHA-256', $challenge->parameters->algorithm);

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $sha,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $sha,
        ));

        self::assertTrue($result->verified);
    }

    public function testSha512RoundTrip(): void
    {
        $sha = new Sha(ShaAlgorithm::SHA512);

        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $sha,
            cost: 0,
            keyLength: 64,
            counter: 3,
        ));

        self::assertEquals('SHA-512', $challenge->parameters->algorithm);

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $sha,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $sha,
        ));

        self::assertTrue($result->verified);
    }

    public function testSha1RoundTrip(): void
    {
        $sha = new Sha(ShaAlgorithm::SHA1);

        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $sha,
            cost: 0,
            keyLength: 20,
            counter: 7,
        ));

        self::assertEquals('SHA-1', $challenge->parameters->algorithm);

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $sha,
        ));

        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload,
            algorithm: $sha,
        ));

        self::assertTrue($result->verified);
    }

    public function testHmacAlgorithmEnum(): void
    {
        self::assertEquals('SHA-256', HmacAlgorithm::SHA256->value);
        self::assertEquals('SHA-384', HmacAlgorithm::SHA384->value);
        self::assertEquals('SHA-512', HmacAlgorithm::SHA512->value);

        self::assertEquals('sha256', HmacAlgorithm::SHA256->hashAlgo());
        self::assertEquals('sha384', HmacAlgorithm::SHA384->hashAlgo());
        self::assertEquals('sha512', HmacAlgorithm::SHA512->hashAlgo());
    }

    public function testChallengeToJson(): void
    {
        $params = new ChallengeParameters(
            algorithm: 'PBKDF2/SHA-256',
            nonce: 'abc',
            salt: 'def',
            cost: 100,
            keyLength: 32,
            keyPrefix: 'ff',
        );
        $challenge = new Challenge($params, 'signature');

        $json = $challenge->toJson();
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($json, true);

        self::assertArrayHasKey('parameters', $decoded);
        self::assertArrayHasKey('signature', $decoded);
        self::assertEquals('signature', $decoded['signature']);
    }

    public function testVerifySolutionAcceptsBase64String(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));
        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload->toBase64(),
            algorithm: $this->pbkdf2,
        ));

        self::assertTrue($result->verified);
    }

    public function testVerifySolutionAcceptsArray(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));
        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $result = $this->altcha->verifySolution(new VerifySolutionOptions(
            payload: $payload->toArray(),
            algorithm: $this->pbkdf2,
        ));

        self::assertTrue($result->verified);
    }

    public function testVerifySolutionRejectsInvalidBase64(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new VerifySolutionOptions(
            payload: '$not-valid-base64$',
            algorithm: $this->pbkdf2,
        );
    }

    public function testVerifySolutionRejectsInvalidJson(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new VerifySolutionOptions(
            payload: base64_encode('not json'),
            algorithm: $this->pbkdf2,
        );
    }

    public function testVerifySolutionRejectsMissingKeysInBase64String(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new VerifySolutionOptions(
            payload: base64_encode(json_encode(['foo' => 'bar']) ?: ''),
            algorithm: $this->pbkdf2,
        );
    }

    public function testVerifySolutionRejectsMissingKeysInArray(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new VerifySolutionOptions(
            payload: ['foo' => 'bar'],
            algorithm: $this->pbkdf2,
        );
    }

    public function testPayloadFromArrayRoundTrip(): void
    {
        $challenge = $this->altcha->createChallenge(new CreateChallengeOptions(
            algorithm: $this->pbkdf2,
            cost: 100,
            counter: 5,
        ));

        $solution = $this->altcha->solveChallenge(new SolveChallengeOptions(
            challenge: $challenge,
            algorithm: $this->pbkdf2,
        ));
        self::assertInstanceOf(Solution::class, $solution);

        $payload = new Payload($challenge, $solution);
        $rebuilt = Payload::fromBase64($payload->toBase64());

        self::assertEquals($payload->challenge->signature, $rebuilt->challenge->signature);
        self::assertEquals($payload->solution->counter, $rebuilt->solution->counter);
        self::assertEquals($payload->solution->derivedKey, $rebuilt->solution->derivedKey);
    }
}
