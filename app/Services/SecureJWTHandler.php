<?php

namespace App\Services;

use App\Models\User;
use Exception;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Str;
use Tymon\JWTAuth\Facades\JWTFactory;
use Tymon\JWTAuth\Facades\JWTAuth;
use Tymon\JWTAuth\Exceptions\TokenInvalidException;

class SecureJWTHandler
{
    public function generateTokens(User $user): array
    {
        $accessTokenPayload = [
            'sub' => $user->id,
            'email' => $user->email,
            'iat' => time(),
            'exp' => time() + 3600, // 1 hour
            'iss' => config('app.url'),
            'aud' => config('app.url'),
            'jti' => Str::uuid(),
            'device' => $this->getDeviceFingerprint(),
        ];

        $refreshTokenPayload = [
            'sub' => $user->id,
            'type' => 'refresh',
            'iat' => time(),
            'exp' => time() + (7 * 24 * 3600), // 7 days
            'jti' => Str::uuid(),
        ];

        // Create Payload objects instead of passing arrays
        $accessPayload = JWTFactory::customClaims($accessTokenPayload)->make();
        $refreshPayload = JWTFactory::customClaims($refreshTokenPayload)->make();

        // Encode Payloads to JWT strings
        $accessToken = JWTAuth::encode($accessPayload)->get();
        $refreshToken = JWTAuth::encode($refreshPayload)->get();

        // Store token metadata for revocation
        $this->storeTokenMetadata($user->id, $accessTokenPayload['jti'], $refreshTokenPayload['jti']);

        return [
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'expires_in' => 3600,
        ];
    }

    public function validateToken(string $token): array
    {
        try {
            $payload = JWTAuth::setToken($token)->getPayload();
            Log::debug('TOKEN PAYLOAD', $payload->toArray());

            if (!isset($payload['sub'], $payload['exp'], $payload['jti'])) {
                throw new TokenInvalidException('Missing required claims');
            }

            if ($this->isTokenBlacklisted($payload['jti'])) {
                throw new TokenInvalidException('Token has been revoked');
            }

            return $payload->toArray();
        } catch (Exception $e) {
            Log::warning('Token validation failed', [
                'error' => $e->getMessage(),
                'ip' => request()->ip(),
                'user_agent' => request()->userAgent(),
            ]);
            throw new TokenInvalidException('Invalid token');
        }
    }

    public function revokeToken(string $token): bool
    {
        try {
            $payload = JWTAuth::setToken($token)->getPayload();
            $tokenId = $payload['jti'];

            $this->blacklistToken($tokenId, $payload['exp']);
            $this->revokeUserTokens($payload['sub']);

            return true;
        } catch (Exception $e) {
            Log::error('Token revocation failed', ['error' => $e->getMessage()]);
            return false;
        }
    }

    public function refreshToken(string $refreshToken): array
    {
        try {
            $payload = JWTAuth::setToken($refreshToken)->getPayload();

            if (($payload['type'] ?? null) !== 'refresh') {
                throw new TokenInvalidException('Invalid refresh token');
            }

            if ($this->isTokenBlacklisted($payload['jti'])) {
                throw new TokenInvalidException('Refresh token revoked');
            }

            $user = User::find($payload['sub']);
            if (!$user) {
                throw new TokenInvalidException('User not found');
            }

            $this->revokeToken($refreshToken);
            return $this->generateTokens($user);
        } catch (Exception $e) {
            throw new TokenInvalidException('Token refresh failed');
        }
    }

    private function blacklistToken(string $tokenId, int $expiresAt): void
    {
        Redis::setex('blacklist:token:' . $tokenId, max(1, $expiresAt - time()), '1');
    }

    private function isTokenBlacklisted(string $tokenId): bool
    {
        return Redis::exists('blacklist:token:' . $tokenId);
    }

    private function getDeviceFingerprint(): string
    {
        return hash('sha256', request()->ip() . '|' . request()->userAgent());
    }

    private function verifyDeviceFingerprint(string $fingerprint): bool
    {
        return $fingerprint === $this->getDeviceFingerprint();
    }

    private function storeTokenMetadata(int $userId, string $accessJti, string $refreshJti): void
    {
        Redis::hmset("user:tokens:{$userId}", [
            'access_jti' => $accessJti,
            'refresh_jti' => $refreshJti,
            'created_at' => now()->timestamp,
        ]);
    }

    private function revokeUserTokens(int $userId): void
    {
        Redis::del("user:tokens:{$userId}");
    }
}
