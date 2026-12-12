<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_recoveries', function (Blueprint $table): void {
            $table->string('recovery_id', 128)->primary();
            $table->string('identity_root_hash', 128)->index();
            $table->unsignedInteger('failed_attempts')->default(0);
            $table->boolean('locked')->default(false);
            $table->bigInteger('initiated_at_unix')->default(0);
            $table->bigInteger('activates_at_unix')->default(0);
            $table->string('status', 32)->default('PENDING_TIMELOCK');
            $table->boolean('is_dead_mans_switch')->default(false);
            $table->string('scoped_sub_vault', 64)->nullable();
            $table->string('cancelled_by', 128)->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_recoveries');
    }
};
