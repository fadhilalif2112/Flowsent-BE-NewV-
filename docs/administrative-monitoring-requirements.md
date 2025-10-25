# Administrative and Monitoring Requirements for IMAP/JMAP Backend Service

## Executive Summary

This document outlines the essential administrative and monitoring infrastructure required for operating a production-ready IMAP/JMAP backend service. The current application lacks critical business features that prevent multi-tenant operation and proper service management.

## Business Impact Analysis

### Current Critical Gaps

The application currently operates as a single-user prototype with hardcoded authentication, which creates several business-blocking limitations:

1. **No Multi-Tenant Capability**: Cannot support multiple users or clients
2. **No Audit Trail**: Missing compliance requirements for email access logging
3. **No Operational Visibility**: Cannot monitor system health or usage patterns
4. **No Administrative Control**: Cannot manage users or configure service settings

### Business Risks

- **Security Blind Spots**: No visibility into unauthorized access attempts
- **Compliance Violations**: Missing audit trails for email access and data privacy regulations
- **Operational Blindness**: Cannot identify bottlenecks, plan capacity, or troubleshoot issues
- **Management Limitations**: Cannot onboard/offboard users or manage access controls

## Required Administrative Features

### 1. User Management System

#### Database Schema
```sql
-- Users table with IMAP configuration
CREATE TABLE users (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    imap_username VARCHAR(255) NOT NULL,
    imap_password TEXT NOT NULL, -- Encrypted storage
    imap_server VARCHAR(255) NOT NULL,
    imap_port INT NOT NULL DEFAULT 993,
    imap_encryption VARCHAR(20) DEFAULT 'ssl',
    role ENUM('user', 'admin', 'readonly') DEFAULT 'user',
    active BOOLEAN DEFAULT TRUE,
    email_quota_mb INT DEFAULT 1024,
    last_login_at TIMESTAMP NULL,
    last_login_ip VARCHAR(45) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_email (email),
    INDEX idx_active (active),
    INDEX idx_last_login (last_login_at)
);

-- User sessions for tracking active connections
CREATE TABLE user_sessions (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    session_id VARCHAR(255) UNIQUE NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent TEXT,
    device_fingerprint VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_id (user_id),
    INDEX idx_expires_at (expires_at),
    INDEX idx_session_id (session_id)
);

-- User preferences and settings
CREATE TABLE user_preferences (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    setting_key VARCHAR(100) NOT NULL,
    setting_value JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_setting (user_id, setting_key)
);
```

#### User Management Features
```php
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
```

### 2. Authentication and Activity Logging

#### Authentication Logging System
```php
class AuthActivityLogger
{
    public function logLoginAttempt(string $email, bool $success, string $ip, ?string $userAgent = null, ?string $failureReason = null): void
    {
        DB::table('auth_logs')->insert([
            'email' => $email,
            'success' => $success,
            'ip_address' => $ip,
            'user_agent' => $userAgent,
            'failure_reason' => $failureReason,
            'created_at' => now()
        ]);

        // Check for suspicious activity
        if (!$success && $this->isSuspiciousActivity($email, $ip)) {
            $this->createSecurityAlert('brute_force', [
                'email' => $email,
                'ip' => $ip,
                'attempts' => $this->getRecentFailureCount($email, $ip)
            ]);
        }

        // Log successful login
        if ($success) {
            $user = User::where('email', $email)->first();
            if ($user) {
                $user->update([
                    'last_login_at' => now(),
                    'last_login_ip' => $ip
                ]);
            }
        }
    }

    public function logEmailOperation(int $userId, string $operation, array $details): void
    {
        DB::table('email_activity_logs')->insert([
            'user_id' => $userId,
            'operation' => $operation, // 'fetch', 'send', 'delete', 'move', 'mark_read', 'mark_flagged'
            'details' => json_encode($details),
            'ip_address' => request()->ip(),
            'created_at' => now()
        ]);

        // Update real-time metrics
        $this->updateRealTimeMetrics($userId, $operation, $details);
    }

    private function isSuspiciousActivity(string $email, string $ip): bool
    {
        $recentFailures = DB::table('auth_logs')
            ->where('email', $email)
            ->where('success', false)
            ->where('created_at', '>', now()->subMinutes(15))
            ->count();

        $ipFailures = DB::table('auth_logs')
            ->where('ip_address', $ip)
            ->where('success', false)
            ->where('created_at', '>', now()->subMinutes(15))
            ->count();

        return $recentFailures >= 5 || $ipFailures >= 10;
    }

    private function createSecurityAlert(string $type, array $details): void
    {
        DB::table('security_alerts')->insert([
            'alert_type' => $type,
            'severity' => 'high',
            'description' => $this->getAlertDescription($type, $details),
            'details' => json_encode($details),
            'created_at' => now()
        ]);

        // Notify administrators
        $this->notifyAdministrators($type, $details);
    }
}
```

#### Database Schema for Activity Logging
```sql
-- Authentication attempt logs
CREATE TABLE auth_logs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    email VARCHAR(255) NOT NULL,
    success BOOLEAN NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent TEXT,
    failure_reason VARCHAR(255),
    device_fingerprint VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_email_created (email, created_at),
    INDEX idx_ip_created (ip_address, created_at),
    INDEX idx_success_created (success, created_at)
);

-- Email activity logs
CREATE TABLE email_activity_logs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    operation ENUM('fetch', 'send', 'delete', 'move', 'mark_read', 'mark_flagged', 'download_attachment') NOT NULL,
    details JSON,
    folder_name VARCHAR(255),
    message_count INT DEFAULT 1,
    processing_time_ms INT,
    ip_address VARCHAR(45) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_created (user_id, created_at),
    INDEX idx_operation_created (operation, created_at),
    INDEX idx_folder_created (folder_name, created_at)
);

-- Security alerts
CREATE TABLE security_alerts (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    alert_type ENUM('brute_force', 'suspicious_ip', 'unusual_access', 'failed_imap', 'data_exfiltration') NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    description TEXT NOT NULL,
    details JSON,
    user_id BIGINT NULL,
    ip_address VARCHAR(45),
    resolved BOOLEAN DEFAULT FALSE,
    resolved_by BIGINT NULL,
    resolved_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_alert_type_created (alert_type, created_at),
    INDEX idx_severity_resolved (severity, resolved),
    INDEX idx_resolved (resolved)
);
```

### 3. Usage Monitoring and Analytics

#### Usage Tracking System
```php
class UsageMonitor
{
    public function trackApiUsage(int $userId, string $endpoint, int $responseTime, int $statusCode): void
    {
        DB::table('api_usage_logs')->insert([
            'user_id' => $userId,
            'endpoint' => $endpoint,
            'method' => request()->method(),
            'response_time_ms' => $responseTime,
            'status_code' => $statusCode,
            'ip_address' => request()->ip(),
            'created_at' => now()
        ]);

        // Update real-time metrics
        $this->updateRealTimeMetrics($endpoint, $responseTime, $statusCode);

        // Alert on performance issues
        if ($responseTime > 5000) { // 5 seconds
            $this->createPerformanceAlert($endpoint, $responseTime, $userId);
        }
    }

    public function trackEmailStatistics(int $userId, string $operation, array $metadata): void
    {
        DB::table('email_statistics')->insert([
            'user_id' => $userId,
            'date' => now()->toDateString(),
            'operation' => $operation,
            'count' => 1,
            'metadata' => json_encode($metadata),
            'created_at' => now()
        ])
        ->onDuplicateKeyUpdate([
            'count' => DB::raw('count + 1'),
            'metadata' => json_encode($metadata)
        ]);
    }

    public function getSystemMetrics(): array
    {
        return [
            'active_users_24h' => $this->getActiveUsersCount(24),
            'total_requests_today' => $this->getTotalRequests('today'),
            'average_response_time' => $this->getAverageResponseTime(),
            'error_rate' => $this->getErrorRate(),
            'storage_usage' => $this->getStorageUsage(),
            'imap_connections' => $this->getActiveImapConnections(),
            'emails_processed_today' => $this->getEmailsProcessedCount('today'),
            'top_active_users' => $this->getTopActiveUsers(10),
            'resource_utilization' => $this->getResourceUtilization()
        ];
    }

    public function getUserDashboard(int $userId): array
    {
        return [
            'usage_summary' => [
                'emails_sent_today' => $this->getUserEmailCount($userId, 'sent', 'today'),
                'emails_received_today' => $this->getUserEmailCount($userId, 'received', 'today'),
                'storage_used_mb' => $this->getUserStorageUsage($userId),
                'api_requests_today' => $this->getUserApiRequests($userId, 'today')
            ],
            'recent_activity' => $this->getUserRecentActivity($userId, 20),
            'performance_metrics' => [
                'average_response_time' => $this->getUserAverageResponseTime($userId),
                'success_rate' => $this->getUserSuccessRate($userId)
            ]
        ];
    }

    private function createPerformanceAlert(string $endpoint, int $responseTime, int $userId): void
    {
        DB::table('performance_alerts')->insert([
            'endpoint' => $endpoint,
            'response_time_ms' => $responseTime,
            'user_id' => $userId,
            'severity' => $responseTime > 10000 ? 'high' : 'medium',
            'created_at' => now()
        ]);
    }
}
```

#### Database Schema for Usage Monitoring
```sql
-- API usage tracking
CREATE TABLE api_usage_logs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT,
    endpoint VARCHAR(255) NOT NULL,
    method VARCHAR(10) NOT NULL,
    response_time_ms INT NOT NULL,
    status_code INT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_endpoint_created (endpoint, created_at),
    INDEX idx_status_created (status_code, created_at),
    INDEX idx_user_created (user_id, created_at)
);

-- Email statistics aggregation
CREATE TABLE email_statistics (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    date DATE NOT NULL,
    operation ENUM('sent', 'received', 'deleted', 'moved') NOT NULL,
    count INT DEFAULT 1,
    metadata JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_date_operation (user_id, date, operation),
    INDEX idx_user_date (user_id, date),
    INDEX idx_operation_date (operation, date)
);

-- System metrics
CREATE TABLE system_metrics (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    metric_name VARCHAR(100) NOT NULL,
    metric_value DECIMAL(15,2) NOT NULL,
    unit VARCHAR(20),
    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_metric_recorded (metric_name, recorded_at)
);

-- Performance alerts
CREATE TABLE performance_alerts (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    endpoint VARCHAR(255) NOT NULL,
    response_time_ms INT NOT NULL,
    user_id BIGINT,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    resolved BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_endpoint_created (endpoint, created_at),
    INDEX idx_severity_resolved (severity, resolved)
);
```

### 4. Administrative Interface

#### Admin Dashboard Controller
```php
class AdminController extends Controller
{
    public function dashboard(): JsonResponse
    {
        $this->authorize('admin');

        return response()->json([
            'system_overview' => [
                'total_users' => User::count(),
                'active_users_today' => User::whereDate('last_login_at', today())->count(),
                'new_users_this_month' => User::whereMonth('created_at', now()->month)->count(),
                'total_emails_sent' => $this->getEmailsSentCount('today'),
                'total_api_requests' => $this->getApiRequestsCount('today'),
                'system_health' => $this->getSystemHealthStatus(),
                'storage_usage' => $this->getTotalStorageUsage()
            ],
            'recent_activity' => [
                'recent_logins' => $this->getRecentLogins(10),
                'recent_emails' => $this->getRecentEmailActivity(10),
                'security_alerts' => $this->getRecentSecurityAlerts(5)
            ],
            'usage_metrics' => [
                'api_usage_trend' => $this->getApiUsageTrend(7), // last 7 days
                'email_volume_trend' => $this->getEmailVolumeTrend(7),
                'top_users_by_usage' => $this->getTopUsersByUsage(10),
                'response_time_metrics' => $this->getResponseTimeMetrics()
            ],
            'security_overview' => [
                'failed_login_attempts_today' => $this->getFailedLoginCount('today'),
                'active_security_alerts' => SecurityAlert::where('resolved', false)->count(),
                'suspicious_ips' => $this->getSuspiciousIPs(),
                'unusual_access_patterns' => $this->getUnusualAccessPatterns()
            ]
        ]);
    }

    public function users(Request $request): JsonResponse
    {
        $this->authorize('admin');

        $query = User::with(['lastLoginActivities', 'preferences']);

        // Apply filters
        if ($request->filled('status')) {
            $query->where('active', $request->status === 'active');
        }

        if ($request->filled('role')) {
            $query->where('role', $request->role);
        }

        if ($request->filled('search')) {
            $search = $request->search;
            $query->where(function($q) use ($search) {
                $q->where('name', 'like', "%{$search}%")
                  ->orWhere('email', 'like', "%{$search}%");
            });
        }

        $users = $query->orderBy('last_login_at', 'desc')
                     ->paginate(50);

        return response()->json($users);
    }

    public function userDetail(int $userId): JsonResponse
    {
        $this->authorize('admin');

        $user = User::with(['preferences', 'emailStatistics' => function($query) {
            $query->orderBy('date', 'desc')->limit(30);
        }])->findOrFail($userId);

        $user->usage_summary = [
            'emails_sent_this_month' => $this->getUserEmailCount($userId, 'sent', 'month'),
            'emails_received_this_month' => $this->getUserEmailCount($userId, 'received', 'month'),
            'storage_used_mb' => $this->getUserStorageUsage($userId),
            'api_requests_this_month' => $this->getUserApiRequests($userId, 'month')
        ];

        return response()->json($user);
    }

    public function userActivity(int $userId, Request $request): JsonResponse
    {
        $this->authorize('admin');

        $activity = DB::table('email_activity_logs')
            ->where('user_id', $userId)
            ->orderBy('created_at', 'desc')
            ->paginate(100);

        return response()->json($activity);
    }

    public function securityAlerts(Request $request): JsonResponse
    {
        $this->authorize('admin');

        $query = SecurityAlert::with(['user', 'resolvedBy']);

        if ($request->filled('severity')) {
            $query->where('severity', $request->severity);
        }

        if ($request->filled('resolved')) {
            $query->where('resolved', $request->boolean('resolved'));
        }

        $alerts = $query->orderBy('created_at', 'desc')
                       ->paginate(50);

        return response()->json($alerts);
    }

    public function systemMetrics(Request $request): JsonResponse
    {
        $this->authorize('admin');

        $period = $request->get('period', '24h'); // 24h, 7d, 30d

        return response()->json([
            'api_metrics' => $this->getApiMetrics($period),
            'email_metrics' => $this->getEmailMetrics($period),
            'performance_metrics' => $this->getPerformanceMetrics($period),
            'security_metrics' => $this->getSecurityMetrics($period),
            'resource_metrics' => $this->getResourceMetrics($period)
        ]);
    }
}
```

### 5. Configuration Management System

#### Dynamic Configuration
```php
class ConfigurationService
{
    public function getSystemConfig(): array
    {
        $config = DB::table('system_configurations')
                   ->get()
                   ->keyBy('category')
                   ->map(function($items) {
                       return collect($items)->keyBy('key')->pluck('value');
                   });

        return [
            'imap_settings' => [
                'default_server' => $config->get('imap', [])->get('default_server', 'localhost'),
                'default_port' => $config->get('imap', [])->get('default_port', 993),
                'default_encryption' => $config->get('imap', [])->get('default_encryption', 'ssl'),
                'connection_timeout' => $config->get('imap', [])->get('connection_timeout', 30),
                'max_connections_per_user' => $config->get('imap', [])->get('max_connections_per_user', 5),
                'connection_pool_size' => $config->get('imap', [])->get('connection_pool_size', 10)
            ],
            'security_settings' => [
                'session_timeout' => $config->get('security', [])->get('session_timeout', 120),
                'max_login_attempts' => $config->get('security', [])->get('max_login_attempts', 5),
                'lockout_duration' => $config->get('security', [])->get('lockout_duration', 300),
                'password_min_length' => $config->get('security', [])->get('password_min_length', 8),
                'require_2fa' => $config->get('security', [])->get('require_2fa', false)
            ],
            'performance_settings' => [
                'cache_ttl' => $config->get('performance', [])->get('cache_ttl', 3600),
                'max_email_batch_size' => $config->get('performance', [])->get('max_email_batch_size', 50),
                'attachment_size_limit_mb' => $config->get('performance', [])->get('attachment_size_limit_mb', 10),
                'api_rate_limit_per_minute' => $config->get('performance', [])->get('api_rate_limit_per_minute', 60)
            ],
            'email_settings' => [
                'default_quota_mb' => $config->get('email', [])->get('default_quota_mb', 1024),
                'max_attachment_size_mb' => $config->get('email', [])->get('max_attachment_size_mb', 25),
                'allowed_file_types' => $config->get('email', [])->get('allowed_file_types', []),
                'auto_cleanup_days' => $config->get('email', [])->get('auto_cleanup_days', 365)
            ]
        ];
    }

    public function updateSystemConfig(Request $request): JsonResponse
    {
        $this->authorize('admin');

        $validated = $request->validate([
            'imap_settings.max_connections_per_user' => 'integer|min:1|max:20',
            'imap_settings.connection_pool_size' => 'integer|min:5|max:50',
            'security_settings.session_timeout' => 'integer|min:5|max:1440',
            'security_settings.max_login_attempts' => 'integer|min:3|max:10',
            'performance_settings.cache_ttl' => 'integer|min:60|max:86400',
            'performance_settings.max_email_batch_size' => 'integer|min:10|max:200',
            'email_settings.default_quota_mb' => 'integer|min:100|max:10240',
            'email_settings.max_attachment_size_mb' => 'integer|min:1|max:100'
        ]);

        foreach ($validated as $category => $settings) {
            foreach ($settings as $key => $value) {
                DB::table('system_configurations')
                    ->updateOrInsert(
                        ['category' => $category, 'key' => $key],
                        ['value' => $value, 'updated_by' => auth()->id()]
                    );
            }
        }

        // Clear relevant caches
        Cache::tags(['system_config'])->flush();

        // Log configuration changes
        Log::info('System configuration updated', [
            'updated_by' => auth()->id(),
            'changes' => $validated
        ]);

        return response()->json([
            'message' => 'Configuration updated successfully',
            'config' => $this->getSystemConfig()
        ]);
    }
}
```

#### Configuration Database Schema
```sql
CREATE TABLE system_configurations (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    category VARCHAR(50) NOT NULL,
    setting_key VARCHAR(100) NOT NULL,
    value JSON NOT NULL,
    description TEXT,
    updated_by BIGINT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE KEY unique_category_key (category, setting_key),
    INDEX idx_category (category)
);
```

### 6. Real-time Monitoring

#### Real-time Monitoring System
```php
class RealTimeMonitor
{
    public function getLiveMetrics(): array
    {
        return [
            'current_active_users' => Redis::scard('active_users'),
            'requests_per_minute' => $this->getRequestsPerMinute(),
            'average_response_time' => $this->getAverageResponseTime(60), // last 60 seconds
            'active_imap_connections' => $this->getActiveImapConnections(),
            'error_rate_5min' => $this->getErrorRate(300), // last 5 minutes
            'memory_usage' => memory_get_usage(true),
            'cpu_usage' => sys_getloadavg()[0] ?? 0,
            'disk_usage' => $this->getDiskUsage(),
            'cache_hit_rate' => $this->getCacheHitRate()
        ];
    }

    public function getActiveUsers(): array
    {
        $activeUsers = Redis::smembers('active_users');

        return User::whereIn('id', $activeUsers)
            ->select(['id', 'name', 'email', 'last_login_at'])
            ->get()
            ->toArray();
    }

    public function getSystemHealth(): array
    {
        return [
            'database_connection' => $this->checkDatabaseHealth(),
            'redis_connection' => $this->checkRedisHealth(),
            'imap_server_health' => $this->checkImapServerHealth(),
            'disk_space' => $this->checkDiskSpace(),
            'memory_usage' => $this->checkMemoryUsage(),
            'overall_status' => $this->calculateOverallHealth()
        ];
    }

    private function getRequestsPerMinute(): int
    {
        $currentMinute = date('Y-m-d-H:i');
        return Redis::llen("requests:{$currentMinute}");
    }

    private function updateRealTimeMetrics(string $endpoint, int $responseTime, int $statusCode): void
    {
        $currentMinute = date('Y-m-d-H:i');
        Redis::lpush("requests:{$currentMinute}", json_encode([
            'endpoint' => $endpoint,
            'response_time' => $responseTime,
            'status_code' => $statusCode,
            'timestamp' => time()
        ]));
        Redis::expire("requests:{$currentMinute}", 300); // Keep for 5 minutes

        // Update error count if needed
        if ($statusCode >= 400) {
            Redis::incr("errors:{$currentMinute}");
            Redis::expire("errors:{$currentMinute}", 300);
        }
    }
}
```

## Implementation Roadmap

### Phase 1: Foundation (Week 1-2)
1. **User Management System**
   - Create user database schema
   - Implement user registration and management
   - Add role-based access control
   - Create basic authentication with proper password hashing

2. **Basic Activity Logging**
   - Set up authentication logging
   - Implement basic email operation tracking
   - Create security alert system for suspicious activities

### Phase 2: Monitoring Infrastructure (Week 3-4)
1. **Usage Tracking**
   - Implement API usage logging
   - Create email statistics aggregation
   - Set up basic performance monitoring

2. **Administrative Interface**
   - Create admin dashboard with basic overview
   - Implement user management interface
   - Add basic reporting capabilities

### Phase 3: Advanced Features (Week 5-6)
1. **Configuration Management**
   - Implement dynamic configuration system
   - Create configuration management interface
   - Add configuration change logging

2. **Enhanced Monitoring**
   - Add real-time monitoring capabilities
   - Implement advanced security alerting
   - Create comprehensive reporting system

### Phase 4: Optimization (Week 7-8)
1. **Performance Optimization**
   - Optimize database queries and indexing
   - Implement caching strategies
   - Add performance monitoring and alerting

2. **Security Enhancements**
   - Add multi-factor authentication
   - Implement advanced security monitoring
   - Create security audit trails

## Security Considerations

### Administrative Security
- **Role-Based Access Control**: Strict permissions for admin features
- **Audit Logging**: All administrative actions must be logged
- **Multi-Factor Authentication**: Required for admin accounts
- **Session Security**: Secure session management for administrators
- **IP Whitelisting**: Optional IP restrictions for admin access

### Data Protection
- **Encryption**: Sensitive data (IMAP passwords) must be encrypted
- **Access Controls**: Proper authorization for all user data access
- **Data Retention**: Configurable retention policies for logs
- **Privacy Compliance**: GDPR/CCPA compliance features

### Monitoring Security
- **Secure Logging**: Prevent log injection and tampering
- **Access Controls**: Restrict access to monitoring data
- **Rate Limiting**: Prevent monitoring system abuse
- **Input Validation**: Validate all monitoring inputs

## Conclusion

This comprehensive administrative and monitoring infrastructure is essential for operating a production-ready IMAP/JMAP backend service. The implementation provides:

- **Multi-tenant Capability**: Support for multiple users and clients
- **Compliance Ready**: Complete audit trails and security monitoring
- **Operational Excellence**: Full visibility into system performance and usage
- **Administrative Control**: Complete user and system management capabilities

The phased implementation approach ensures minimal disruption while building toward a fully-featured, production-ready email backend service.