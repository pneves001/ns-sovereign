<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class SignedEnvelope
{
    public function __construct(
        public string $domainSeparator,
        public string $canonicalPayload,
        public HybridSignature $signature,
    ) {
    }

    public function contentHash(): string
    {
        return Blake3::hash($this->domainSeparator . "\x00" . $this->canonicalPayload);
    }

    /**
     * @return array<mixed>
     */
    public function decodePayload(): array
    {
        $decoded = DeterministicCbor::decode($this->canonicalPayload);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @return array<string, mixed>
     */
    public function toWireArray(): array
    {
        return [
            'domain_separator' => $this->domainSeparator,
            'canonical_payload' => array_values(unpack('C*', $this->canonicalPayload) ?: []),
            'signature' => $this->signature->toWireArray(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function toCborArray(): array
    {
        return [
            'domain_separator' => $this->domainSeparator,
            'canonical_payload' => new CborBytes($this->canonicalPayload),
            'signature' => $this->signature->toCborArray(),
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromWireArray(array $data): self
    {
        $raw = $data['canonical_payload'] ?? '';
        if ($raw instanceof CborBytes) {
            $raw = $raw->raw;
        } elseif (is_array($raw)) {
            $raw = $raw === [] ? '' : pack('C*', ...$raw);
        }

        return new self(
            domainSeparator: (string) ($data['domain_separator'] ?? ''),
            canonicalPayload: (string) $raw,
            signature: HybridSignature::fromWireArray((array) ($data['signature'] ?? [])),
        );
    }
}
