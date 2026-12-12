<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_duplicity_proofs', function (Blueprint $table): void {
            $table->id();
            $table->string('identity_root_hash', 128)->index();
            $table->unsignedBigInteger('seq');
            $table->string('event_a_hash', 128);
            $table->string('event_b_hash', 128);
            $table->string('witness_key_ref', 128);
            $table->longText('proof_json');
            $table->bigInteger('detected_at_unix');
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_duplicity_proofs');
    }
};
