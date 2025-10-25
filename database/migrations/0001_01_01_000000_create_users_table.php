<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
       Schema::create('users', function (Blueprint $table) {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->string('mail_username');
            $table->text('mail_password'); // encrypted
            $table->string('imap_server');
            $table->integer('imap_port')->default(993);
            $table->string('imap_encryption', 20)->default('ssl');
            $table->enum('role', ['user', 'admin', 'readonly'])->default('user');
            $table->boolean('active')->default(true);
            $table->integer('email_quota_mb')->default(1024);
            $table->timestamp('last_login_at')->nullable();
            $table->string('last_login_ip', 45)->nullable();
            $table->timestamps();

            $table->index('email');
            $table->index('active');
            $table->index('last_login_at');
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
       Schema::dropIfExists('users');
    }
};
