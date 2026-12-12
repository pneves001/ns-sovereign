<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_key_events', function (Blueprint $table): void {
            $table->id();
            $table->string('identity_root_hash', 128)->index();
            $table->unsignedBigInteger('seq');
            $table->string('event_hash', 128)->unique();
            $table->string('event_type', 32);
            $table->longText('envelope_json');
            $table->longText('quorum_receipts_json');
            $table->unsignedSmallInteger('computed_assurance_tier')->default(1);
            $table->timestamps();

            $table->index(['identity_root_hash', 'seq']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_key_events');
    }
};
