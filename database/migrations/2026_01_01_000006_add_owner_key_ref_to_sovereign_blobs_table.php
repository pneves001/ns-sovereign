<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::table('sovereign_blobs', function (Blueprint $table): void {
            $table->string('owner_key_ref', 128)->default('')->after('sub_vault_blinded_prefix')->index();
        });
    }

    public function down(): void
    {
        Schema::table('sovereign_blobs', function (Blueprint $table): void {
            $table->dropColumn('owner_key_ref');
        });
    }
};
