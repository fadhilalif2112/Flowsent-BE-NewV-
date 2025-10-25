<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;
use App\Models\User;

class UserSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        // Hapus data user lama (optional, hati-hati di production!)
        // User::truncate();

        // User Admin
        User::create([
            'name' => 'Admin User',
            'email' => 'admin@example.com',
            'password' => Hash::make('admin12345'),
            'mail_username' => 'magang@rekaprihatanto.web.id',
            'mail_password' => ('magangkirimemail123!@#'), // encrypted
            'imap_server' => 'mx.kirimemail.com',
            'imap_port' => 993,
            'imap_encryption' => 'ssl',
            'role' => 'admin',
            'active' => true,
            'email_quota_mb' => 5120, // 5GB
            'last_login_at' => now(),
            'last_login_ip' => null,
        ]);

        // User Fadli (untuk testing)
        User::create([
            'name' => 'Fadli',
            'email' => 'fadli@gmail.com',
            'password' => Hash::make('fadli12345'),
            'mail_username' => 'magang@rekaprihatanto.web.id',
            'mail_password' => ('magangkirimemail123!@#'),
            'imap_server' => 'mx.kirimemail.com',
            'imap_port' => 993,
            'imap_encryption' => 'ssl',
            'role' => 'user',
            'active' => true,
            'email_quota_mb' => 1024, // 1GB
            'last_login_at' => null,
            'last_login_ip' => null,
        ]);

        // User Regular
        User::create([
            'name' => 'John Doe',
            'email' => 'john@example.com',
            'password' => Hash::make('password123'),
            'mail_username' => 'john@example.com',
            'mail_password' => ('john_imap_password'),
            'imap_server' => 'imap.gmail.com',
            'imap_port' => 993,
            'imap_encryption' => 'ssl',
            'role' => 'user',
            'active' => true,
            'email_quota_mb' => 2048, // 2GB
            'last_login_at' => now()->subDays(3),
            'last_login_ip' => '192.168.1.100',
        ]);

        // User Readonly
        User::create([
            'name' => 'Jane Observer',
            'email' => 'jane@example.com',
            'password' => Hash::make('password123'),
            'mail_username' => 'jane@example.com',
            'mail_password' => ('jane_imap_password'),
            'imap_server' => 'imap.outlook.com',
            'imap_port' => 993,
            'imap_encryption' => 'ssl',
            'role' => 'readonly',
            'active' => true,
            'email_quota_mb' => 512, // 512MB
            'last_login_at' => now()->subHours(5),
            'last_login_ip' => '192.168.1.101',
        ]);

        // User Inactive
        User::create([
            'name' => 'Inactive User',
            'email' => 'inactive@example.com',
            'password' => Hash::make('password123'),
            'mail_username' => 'inactive@example.com',
            'mail_password' => ('inactive_imap_password'),
            'imap_server' => 'imap.gmail.com',
            'imap_port' => 993,
            'imap_encryption' => 'ssl',
            'role' => 'user',
            'active' => false, // Non-aktif
            'email_quota_mb' => 1024,
            'last_login_at' => now()->subMonths(6),
            'last_login_ip' => '192.168.1.102',
        ]);

        $this->command->info('✅ Users seeded successfully!');
        $this->command->info('📧 Login credentials:');
        $this->command->table(
            ['Name', 'Email', 'Password', 'Role'],
            [
                ['Admin User', 'admin@example.com', 'admin12345', 'admin'],
                ['Fadli', 'fadli@gmail.com', 'fadli12345', 'user'],
                ['John Doe', 'john@example.com', 'password123', 'user'],
                ['Jane Observer', 'jane@example.com', 'password123', 'readonly'],
                ['Inactive User', 'inactive@example.com', 'password123', 'user (inactive)'],
            ]
        );
    }
}