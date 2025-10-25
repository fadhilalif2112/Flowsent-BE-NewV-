<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Services\SecureJWTHandler;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Log;

class AuthController extends Controller
{
    protected $jwtHandler;

    public function __construct(SecureJWTHandler $jwtHandler)
    {
        $this->jwtHandler = $jwtHandler;
    }

    public function login(Request $request)
    {
        $request->validate([
            'email' => 'required|email|max:255',
            'password' => 'required|string|min:8|max:128',
        ]);

        $key = 'login-attempt:' . $request->ip();
        if (RateLimiter::tooManyAttempts($key, 5)) {
            return response()->json(['message' => 'Too many login attempts'], 429);
        }

        $user = User::where('email', $request->email)->first();

        if (!$user || !Hash::check($request->password, $user->password)) {
            RateLimiter::hit($key, 300);
            return response()->json(['message' => 'Invalid credentials'], 401);
        }

        RateLimiter::clear($key);

        $tokens = $this->jwtHandler->generateTokens($user);

        $user->update([
            'last_login_at' => now(),
            'last_login_ip' => $request->ip(),
        ]);

        return response()->json([
            'user' => $user->only(['id', 'email', 'name']),
            'tokens' => $tokens
        ]);
    }

    public function me(Request $request)
    {
        try {
            if (!$request->auth_user_id) {
                return response()->json(['message' => 'Unauthorized'], 401);
            }

            $user = User::find($request->auth_user_id);
            if (!$user) {
                return response()->json(['message' => 'User not found'], 404);
            }

            return response()->json($user->only(['id', 'email', 'name', 'role']));
        } catch (\Exception $e) {
            return response()->json(['message' => 'Server error'], 500);
        }
    }


    public function logout(Request $request)
    {
        try {
            $token = $request->bearerToken();
            if (!$token) {
                return response()->json(['message' => 'Token missing'], 401);
            }

            $this->jwtHandler->revokeToken($token);

            return response()->json([
                'status' => 'success',
                'message' => 'Logout berhasil, token sudah di-blacklist'
            ]);
        } catch (\Exception $e) {
            Log::warning('Logout failed: ' . $e->getMessage());
            return response()->json([
                'status' => 'error',
                'message' => 'Gagal logout atau token tidak valid'
            ], 500);
        }
    }


    public function refresh(Request $request)
    {
        try {
            $refreshToken = $request->bearerToken();
            $newTokens = $this->jwtHandler->refreshToken($refreshToken);

            return response()->json([
                'tokens' => $newTokens
            ]);
        } catch (\Exception $e) {
            return response()->json(['message' => 'Refresh token gagal'], 401);
        }
    }
}
