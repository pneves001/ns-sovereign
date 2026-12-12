<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Console;

use Illuminate\Console\Command;
use NevesSoftware\Orb\InterOrb\InterOrbBridge;
use NevesSoftware\Orb\Naming\NamingService;

final class SovereignBridgeConnectCommand extends Command
{
    protected $signature = 'sovereign:bridge:connect
        {alias : Peer alias}
        {host : Peer Reverb host}
        {--port=8080 : Peer Reverb port}
        {--orb-id= : Peer ORB ID (defaults to alias)}
        {--scheme=http : Scheme (http or https)}
        {--app-id=ns-orb : Peer Reverb app ID}
        {--app-key=ns-orb-key : Peer Reverb app key}
        {--app-secret=ns-orb-secret : Peer Reverb app secret}
        {--no-ping : Register peer without live network ping}';

    protected $description = 'Peer with a remote ns-orb node via Inter-ORB GIOP bridging and sync CosNaming hints';

    public function handle(InterOrbBridge $bridge, NamingService $naming): int
    {
        $alias = (string) $this->argument('alias');
        $orbId = (string) ($this->option('orb-id') ?: $alias);

        $bridge->peers()->register($alias, [
            'orb_id' => $orbId,
            'scheme' => (string) $this->option('scheme'),
            'host' => (string) $this->argument('host'),
            'port' => (int) $this->option('port'),
            'app_id' => (string) $this->option('app-id'),
            'app_key' => (string) $this->option('app-key'),
            'app_secret' => (string) $this->option('app-secret'),
            'naming_prefix' => $alias,
        ]);

        if ((bool) $this->option('no-ping')) {
            $this->info("Registered Inter-ORB peer [{$alias}] (orb_id={$orbId}).");

            return self::SUCCESS;
        }

        $pong = $bridge->pingPeer($alias);
        $synced = $bridge->syncNamingFromPeer($alias, $naming);

        $this->info("Connected to peer [{$alias}] (orb_id=" . ($pong['orb_id'] ?? $orbId) . "), synced {$synced} untrusted CosNaming hint(s).");

        return self::SUCCESS;
    }
}
