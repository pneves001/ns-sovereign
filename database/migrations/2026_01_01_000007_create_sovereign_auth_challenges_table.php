<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_auth_challenges', function (Blueprint $table): void {
            $table->string('challenge_hash_hex', 128)->primary();
            $table->string('tls_origin', 255);
            $table->unsignedSmallInteger('min_assurance_tier')->default(1);
            $table->bigInteger('expires_at_unix')->index();
            $table->boolean('used')->default(false);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_auth_challenges');
    }
};
