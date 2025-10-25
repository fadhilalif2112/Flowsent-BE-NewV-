<?php

namespace App\Http\Middleware;

use App\Services\SecureJWTHandler;
use Closure;
use Illuminate\Http\Request;
use Tymon\JWTAuth\Exceptions\TokenInvalidException;
use Tymon\JWTAuth\Exceptions\TokenExpiredException;

class SecureAuthTokenMiddleware
{
    protected $jwtHandler;

    public function __construct(SecureJWTHandler $jwtHandler)
    {
        $this->jwtHandler = $jwtHandler;
    }

    public function handle(Request $request, Closure $next)
    {
        $token = $request->bearerToken();

        if (!$token) {
            return response()->json(['error' => 'Token required'], 401);
        }

        try {
            // Validate token via SecureJWTHandler (device/session bound)
            $payload = $this->jwtHandler->validateToken($token);

            // Inject user context into request
            $request->merge([   
                'auth_user_id' => $payload['sub'],
                'auth_email' => $payload['email'] ?? null,
            ]);

            $response = $next($request);

            // Add security headers
            $response->headers->set('X-Content-Type-Options', 'nosniff');
            $response->headers->set('X-Frame-Options', 'DENY');
            $response->headers->set('X-XSS-Protection', '1; mode=block');
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');

            return $response;

        } catch (TokenExpiredException $e) {
            return response()->json(['error' => 'Token expired'], 401);
        } catch (TokenInvalidException $e) {
            return response()->json(['error' => 'Invalid token'], 401);
        } catch (\Exception $e) {
            return response()->json(['error' => 'Authentication error'], 500);
        }
    }
}
