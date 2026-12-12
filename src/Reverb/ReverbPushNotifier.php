<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Reverb;

use NevesSoftware\Orb\Events\EventChannel;

/**
 * Real-time human safeguard notifications over ns-orb's Reverb EventChannel:
 * - Out-of-band mobile approval prompts
 * - 48-72 hour time-locked recovery alerts to active devices
 * - Guardian liveness heartbeat pings
 * - Silent duress decoy vault alerts
 */
final class ReverbPushNotifier
{
    public function __construct(
        private readonly EventChannel $eventChannel,
        private readonly string $channelPrefix = 'sovereign.push',
    ) {
    }

    /**
     * @param  array<string, mixed>  $details
     */
    public function sendApprovalPrompt(string $deviceKeyRefHex, string $humanIntentSummary, array $details = []): void
    {
        $this->eventChannel->publish("{$this->channelPrefix}.{$deviceKeyRefHex}.approval", [
            'type' => 'OOB_APPROVAL_PROMPT',
            'human_intent_summary' => $humanIntentSummary,
            'details' => $details,
            'sent_at_unix' => time(),
        ]);
    }

    public function sendRecoveryTimelockAlert(string $identityRootHex, string $recoveryId, int $activatesAtUnix): void
    {
        $this->eventChannel->publish("{$this->channelPrefix}.{$identityRootHex}.recovery_alert", [
            'type' => 'TIMELOCK_RECOVERY_INITIATED',
            'recovery_id' => $recoveryId,
            'activates_at_unix' => $activatesAtUnix,
            'sent_at_unix' => time(),
        ]);
    }

    public function sendGuardianLivenessPing(string $guardianId, string $challengeToken): void
    {
        $this->eventChannel->publish("{$this->channelPrefix}.guardian.{$guardianId}.heartbeat", [
            'type' => 'GUARDIAN_LIVENESS_PING',
            'challenge_token' => $challengeToken,
            'sent_at_unix' => time(),
        ]);
    }

    public function sendSilentDuressAlert(string $identityRootHex, string $originHint): void
    {
        $this->eventChannel->publish("{$this->channelPrefix}.{$identityRootHex}.duress", [
            'type' => 'SILENT_DURESS_ALERT',
            'origin_hint' => $originHint,
            'sent_at_unix' => time(),
        ]);
    }
}
