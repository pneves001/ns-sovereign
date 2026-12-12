<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Information-theoretically secure Shamir's Secret Sharing over GF(256)
 * with Proactive Secret Sharing (PSS) refresh/rebalancing and Argon2id
 * passphrase wrapping prior to share distribution.
 */
final class ShamirSecretSharing
{
    public function __construct(
        private readonly CryptoDriverInterface $crypto,
    ) {
    }

    /**
     * Split a secret into N shares with recovery threshold t (1 <= t <= N <= 255).
     *
     * @return list<array{x: int, y: string}>
     */
    public function split(string $secret, int $threshold, int $totalShares): array
    {
        if ($secret === '') {
            throw new SovereignException('Secret cannot be empty.');
        }
        if ($threshold < 1 || $totalShares < $threshold || $totalShares > 255) {
            throw new SovereignException("Invalid Shamir parameters (t={$threshold}, n={$totalShares}).");
        }

        $len = strlen($secret);
        $shares = [];
        for ($x = 1; $x <= $totalShares; $x++) {
            $shares[$x] = '';
        }

        for ($byteIdx = 0; $byteIdx < $len; $byteIdx++) {
            $coeffs = [ord($secret[$byteIdx])];
            for ($deg = 1; $deg < $threshold; $deg++) {
                $coeffs[] = random_int(0, 255);
            }

            for ($x = 1; $x <= $totalShares; $x++) {
                $shares[$x] .= chr(self::evalPoly($coeffs, $x));
            }
        }

        $result = [];
        foreach ($shares as $x => $y) {
            $result[] = ['x' => $x, 'y' => $y];
        }

        return $result;
    }

    /**
     * Reconstruct secret from at least t shares via Lagrange interpolation at x = 0.
     *
     * @param  list<array{x: int, y: string}>  $shares
     */
    public function combine(array $shares): string
    {
        if ($shares === []) {
            throw new SovereignException('At least one share is required.');
        }

        $len = strlen($shares[0]['y']);
        $seenX = [];
        foreach ($shares as $share) {
            if ($share['x'] < 1 || $share['x'] > 255) {
                throw new SovereignException('Invalid share x-coordinate.');
            }
            if (isset($seenX[$share['x']])) {
                throw new SovereignException('Duplicate share x-coordinate.');
            }
            if (strlen($share['y']) !== $len) {
                throw new SovereignException('Share length mismatch.');
            }
            $seenX[$share['x']] = true;
        }

        $secret = '';
        $k = count($shares);

        for ($byteIdx = 0; $byteIdx < $len; $byteIdx++) {
            $acc = 0;
            for ($i = 0; $i < $k; $i++) {
                $xi = $shares[$i]['x'];
                $yi = ord($shares[$i]['y'][$byteIdx]);
                $lagrange = 1;

                for ($j = 0; $j < $k; $j++) {
                    if ($i === $j) {
                        continue;
                    }
                    $xj = $shares[$j]['x'];
                    // l_i(0) = prod_{j != i} xj / (xj ^ xi)
                    $num = $xj;
                    $den = $xj ^ $xi;
                    $lagrange = self::gfMul($lagrange, self::gfMul($num, self::gfInv($den)));
                }

                $acc ^= self::gfMul($yi, $lagrange);
            }
            $secret .= chr($acc);
        }

        return $secret;
    }

    /**
     * Proactive Secret Sharing (PSS) refresh without changing threshold/N or secret:
     * adds evaluations of a random degree-(t-1) polynomial with f(0) = 0.
     *
     * @param  list<array{x: int, y: string}>  $shares
     * @return list<array{x: int, y: string}>
     */
    public function refreshShares(array $shares, int $threshold): array
    {
        if ($shares === [] || $threshold < 1) {
            throw new SovereignException('Invalid PSS refresh parameters.');
        }

        $len = strlen($shares[0]['y']);
        $refreshed = array_map(
            static fn (array $s): array => ['x' => $s['x'], 'y' => ''],
            $shares
        );

        for ($byteIdx = 0; $byteIdx < $len; $byteIdx++) {
            // f(0) = 0 guarantees secret invariance
            $deltaCoeffs = [0];
            for ($deg = 1; $deg < $threshold; $deg++) {
                $deltaCoeffs[] = random_int(0, 255);
            }

            foreach ($shares as $idx => $share) {
                $delta = self::evalPoly($deltaCoeffs, $share['x']);
                $refreshed[$idx]['y'] .= chr(ord($share['y'][$byteIdx]) ^ $delta);
            }
        }

        return $refreshed;
    }

    /**
     * Rebalance shares from (t_old, n_old) to (t_new, n_new) without changing the master secret.
     *
     * @param  list<array{x: int, y: string}>  $quorumShares
     * @return list<array{x: int, y: string}>
     */
    public function rebalanceShares(array $quorumShares, int $oldThreshold, int $newThreshold, int $newTotal): array
    {
        if (count($quorumShares) < $oldThreshold) {
            throw new SovereignException('Insufficient shares to rebalance PSS quorum.');
        }

        $secret = $this->combine(array_slice($quorumShares, 0, $oldThreshold));

        return $this->split($secret, $newThreshold, $newTotal);
    }

    /**
     * Collusion-hardened guardian split: wraps master secret with Argon2id(passphrase)
     * + XChaCha20-Poly1305 BEFORE Shamir splitting, so t colluding guardians without
     * the passphrase only recover an AEAD-encrypted blob.
     *
     * @return list<array{x: int, y: string}>
     */
    public function splitWithPassphrase(string $masterSecret, string $passphrase, int $threshold, int $totalShares): array
    {
        if ($passphrase === '') {
            throw new SovereignException('Recovery passphrase cannot be empty.');
        }

        $salt = random_bytes(16);
        $kek = $this->crypto->argon2id($passphrase, $salt, 32);
        $suite = AlgorithmSuite::HYBRID_STANDARD_V1;
        $nonce = random_bytes($suite->aeadNonceBytes());
        $ciphertext = $this->crypto->aeadEncrypt($suite, $kek, $nonce, $masterSecret, 'sovereign.v1.guardian_wrap');

        $wrappedPayload = $salt . $nonce . $ciphertext;

        return $this->split($wrappedPayload, $threshold, $totalShares);
    }

    /**
     * @param  list<array{x: int, y: string}>  $shares
     */
    public function combineWithPassphrase(array $shares, string $passphrase): string
    {
        $wrappedPayload = $this->combine($shares);
        if (strlen($wrappedPayload) < 16 + 24 + 16) {
            throw new SovereignException('Corrupted wrapped recovery payload.');
        }

        $salt = substr($wrappedPayload, 0, 16);
        $nonce = substr($wrappedPayload, 16, 24);
        $ciphertext = substr($wrappedPayload, 40);

        $kek = $this->crypto->argon2id($passphrase, $salt, 32);

        return $this->crypto->aeadDecrypt(
            AlgorithmSuite::HYBRID_STANDARD_V1,
            $kek,
            $nonce,
            $ciphertext,
            'sovereign.v1.guardian_wrap'
        );
    }

    /**
     * @param  list<int>  $coeffs
     */
    private static function evalPoly(array $coeffs, int $x): int
    {
        $y = 0;
        for ($i = count($coeffs) - 1; $i >= 0; $i--) {
            $y = self::gfMul($y, $x) ^ $coeffs[$i];
        }

        return $y;
    }

    private static function gfMul(int $a, int $b): int
    {
        $res = 0;
        $a &= 0xFF;
        $b &= 0xFF;

        for ($i = 0; $i < 8; $i++) {
            if (($b & 1) !== 0) {
                $res ^= $a;
            }
            $hi = $a & 0x80;
            $a = ($a << 1) & 0xFF;
            if ($hi !== 0) {
                $a ^= 0x1B; // x^8 + x^4 + x^3 + x + 1
            }
            $b >>= 1;
        }

        return $res;
    }

    private static function gfInv(int $a): int
    {
        if ($a === 0) {
            throw new SovereignException('Division by zero in GF(256).');
        }

        // a^254 in GF(256)
        $res = 1;
        $base = $a;
        $exp = 254;
        while ($exp > 0) {
            if (($exp & 1) !== 0) {
                $res = self::gfMul($res, $base);
            }
            $base = self::gfMul($base, $base);
            $exp >>= 1;
        }

        return $res;
    }
}
