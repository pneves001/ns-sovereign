<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('sovereign_blobs', function (Blueprint $table): void {
            $table->id();
            $table->string('blinded_blob_id', 128)->unique();
            $table->string('sub_vault_blinded_prefix', 128)->index();
            $table->unsignedBigInteger('version')->default(1);
            $table->string('suite', 64);
            $table->string('nonce_b64', 128);
            $table->string('storage_path', 255);
            $table->string('associated_data_hash_hex', 128);
            $table->unsignedBigInteger('padded_bucket_bytes');
            $table->boolean('deleted')->default(false);
            $table->bigInteger('updated_at_unix')->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sovereign_blobs');
    }
};
