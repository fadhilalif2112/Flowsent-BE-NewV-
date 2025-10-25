<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Tymon\JWTAuth\Contracts\JWTSubject;

class User extends Authenticatable implements JWTSubject
{
    use HasFactory, Notifiable;

    protected $table = 'users';

    protected $fillable = [
        'name',
        'email',
        'password',
        'mail_username',
        'mail_password',
        'imap_server',
        'imap_port',
        'imap_encryption',
        'role',
        'active',
        'email_quota_mb',
        'last_login_at',
        'last_login_ip',
    ];

    protected $hidden = [
        'password',
        'mail_password',
        'remember_token',
    ];

    protected $casts = [
        'active' => 'boolean',
        'last_login_at' => 'datetime',
    ];

    // //  Helper untuk enkripsi password IMAP
    public function setMailPasswordAttribute($value)
    {
        $this->attributes['mail_password'] = encrypt($value);
    }

    public function getMailPasswordAttribute($value)
    {
        return decrypt($value);
    }

    // JWT Methods
    public function getJWTIdentifier()
    {
        return $this->getKey();
    }

    public function getJWTCustomClaims()
    {
        return [];
    }
}
