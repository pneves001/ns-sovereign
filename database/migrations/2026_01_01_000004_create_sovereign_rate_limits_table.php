<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_rate_limits', function (Blueprint $table): void {
            $table->id();
            $table->string('blinded_account_id', 128);
            $table->unsignedBigInteger('epoch');
            $table->unsignedInteger('attempt_count')->default(0);
            $table->longText('pss_share_blob_json')->nullable();
            $table->bigInteger('locked_until_unix')->default(0);
            $table->timestamps();

            $table->unique(['blinded_account_id', 'epoch']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_rate_limits');
    }
};
