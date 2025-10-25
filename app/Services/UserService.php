<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;

class UserService
{
    public function createUser(array $userData): User
    {
        // Validate unique email and IMAP credentials
        $this->validateUniqueCredentials($userData);

        // Test IMAP connection
        $this->validateImapConnection($userData);

        // Create user with encrypted password
        $user = User::create([
            'name' => $userData['name'],
            'email' => $userData['email'],
            'password' => Hash::make($userData['password']),
            'imap_username' => $userData['imap_username'],
            'imap_password' => $this->encryptImapPassword($userData['imap_password']),
            'imap_server' => $userData['imap_server'],
            'imap_port' => $userData['imap_port'] ?? 993,
            'imap_encryption' => $userData['imap_encryption'] ?? 'ssl',
            'role' => $userData['role'] ?? 'user'
        ]);

        // Log creation
        Log::info('User created', [
            'user_id' => $user->id,
            'email' => $user->email,
            'created_by' => auth()->id()
        ]);

        return $user;
    }

    public function updateUserSettings(int $userId, array $settings): bool
    {
        $user = User::findOrFail($userId);

        foreach ($settings as $key => $value) {
            UserPreference::updateOrCreate(
                ['user_id' => $userId, 'setting_key' => $key],
                ['setting_value' => $value]
            );
        }

        // Clear user cache
        Cache::forget("user_preferences:{$userId}");

        return true;
    }

    private function encryptImapPassword(string $password): string
    {
        return encrypt($password);
    }

    private function decryptImapPassword(string $encryptedPassword): string
    {
        return decrypt($encryptedPassword);
    }
}
