<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_ucan_uses', function (Blueprint $table): void {
            $table->string('token_id_hex', 64)->primary();
            $table->unsignedInteger('uses_count')->default(0);
            $table->unsignedInteger('max_uses')->default(1);
            $table->bigInteger('expires_at_unix')->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_ucan_uses');
    }
};
