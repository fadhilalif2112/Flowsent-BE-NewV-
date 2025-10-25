<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Storage;
use Webklex\PHPIMAP\ClientManager;
use Symfony\Component\Mime\Email as SymfonyEmail;
use Symfony\Component\Mime\Address;

class MailerService
{
    protected $cachePrefix = 'emails:';
    protected $cacheTTL = 3600; // 1 jam
    protected $user;
    protected $client;

    public function __construct(User $user)
    {
        $this->user = $user;
    }

    /**
     * Inisialisasi koneksi IMAP berdasarkan kredensial user.
     */
    private function initializeClient()
    {
        if ($this->client) {
            return;
        }

        if (!$this->user->mail_username || !$this->user->mail_password) {
            throw new \Exception("IMAP credentials not configured for user");
        }

        try {
            $cm = new ClientManager();

            $this->client = $cm->make([
                'host'          => $this->user->imap_server ?? 'mx.kirimemail.com',
                'port'          => $this->user->imap_port ?? 993,
                'encryption'    => $this->user->imap_encryption ?? 'ssl',
                'validate_cert' => true,
                'username'      => $this->user->mail_username,
                'password'      => $this->user->mail_password, // sudah otomatis decrypt via accessor
                'protocol'      => 'imap',
                'timeout'       => 30,
            ]);

            $this->client->connect();

            Log::info('MailerService IMAP connection established', [
                'user_id' => $this->user->id,
                'email'   => $this->user->email,
            ]);
        } catch (\Exception $e) {
            Log::error('Failed to initialize IMAP client in MailerService', [
                'error'   => $e->getMessage(),
                'user_id' => $this->user->id,
                'email'   => $this->user->email,
            ]);
            throw new \Exception("Failed to connect to IMAP server: " . $e->getMessage());
        }
    }

    /**
     * Kirim email via SMTP dengan kredensial user.
     */
    public function sendEmail($to, $subject, $body, $attachments = [], $draftId = null, $storedAttachments = [])
    {
        try {
            Log::info('Starting sendEmail', [
                'user_id' => $this->user->id,
                'to'      => $to,
                'subject' => $subject,
            ]);

            // Kumpulkan attachment
            $allAttachments = $this->collectAttachments($attachments, $draftId, $storedAttachments);

            // Siapkan konfigurasi SMTP dinamis
            config([
                'mail.mailers.smtp' => [
                    'transport'  => 'smtp',
                    'host'       => 'mx.kirimemail.com', 
                    'port'       => 587,
                    'encryption' => 'tls',
                    'username'   => $this->user->mail_username,
                    'password'   => $this->user->mail_password,
                ],
            ]);

            // Kirim email
            Mail::mailer('smtp')->send([], [], function ($message) use ($to, $subject, $body, $allAttachments) {
                $message->to($to)
                    ->from($this->user->mail_username, $this->user->name ?? 'Me')
                    ->subject($subject)
                    ->html($body);

                foreach ($allAttachments as $att) {
                    if (file_exists($att['path'])) {
                        $message->attach($att['path'], [
                            'as'   => $att['name'],
                            'mime' => $att['mime'],
                        ]);
                    }
                }
            });

            // Simpan ke folder Sent di IMAP
            $emailData = $this->saveToSent($to, $subject, $body, $allAttachments);
            if ($emailData) {
                $this->updateSentCache($emailData);
            }

            // Hapus draft attachments kalau ada
            if ($draftId) {
                Storage::deleteDirectory("attachments/drafts/{$draftId}");
            }

            Log::info('Email sent successfully', [
                'user_id' => $this->user->id,
                'to'      => $to,
                'subject' => $subject,
            ]);

            return true;
        } catch (\Exception $e) {
            Log::error('Email sending failed', [
                'error'   => $e->getMessage(),
                'trace'   => $e->getTraceAsString(),
                'user_id' => $this->user->id,
            ]);
            throw new \Exception("Error sending email: " . $e->getMessage());
        }
    }

    /**
     * Gabungkan attachment baru + draft lama
     */
    private function collectAttachments($attachments, $draftId, $storedAttachments)
    {
        $allAttachments = [];

        // Attachment baru
        foreach ($attachments as $file) {
            if ($file && $file->isValid()) {
                $allAttachments[] = [
                    'path' => $file->getRealPath(),
                    'name' => $file->getClientOriginalName(),
                    'mime' => $file->getMimeType() ?? 'application/octet-stream',
                    'size' => $file->getSize(),
                ];
            }
        }

        // Attachment dari draft
        if ($draftId && !empty($storedAttachments)) {
            foreach ($storedAttachments as $att) {
                $storedName = preg_replace('/\s+/', '_', $att['name'] ?? $att['original_name']);
                $path = "attachments/drafts/{$draftId}/{$storedName}";
                if (Storage::exists($path)) {
                    $allAttachments[] = [
                        'path' => Storage::path($path),
                        'name' => $att['name'] ?? $att['original_name'],
                        'mime' => $att['mime'] ?? $att['mime_type'] ?? 'application/octet-stream',
                        'size' => Storage::size($path),
                    ];
                }
            }
        }

        return $allAttachments;
    }

    /**
     * Simpan email ke folder Sent di IMAP.
     */
    private function saveToSent($to, $subject, $body, $allAttachments = [])
    {
        try {
            $this->initializeClient();

            $sentFolder = $this->client->getFolder('Sent Items') ?? $this->client->getFolder('Sent');
            if (!$sentFolder) {
                Log::warning('Folder Sent tidak ditemukan', ['user_id' => $this->user->id]);
                return null;
            }

            $fromEmail = $this->user->mail_username;
            $fromName  = $this->user->name ?? 'Me';

            $email = (new SymfonyEmail())
                ->from(new Address($fromEmail, $fromName))
                ->to($to)
                ->subject($subject ?? '(no subject)')
                ->html($body ?? '')
                ->text(strip_tags($body ?? ''));

            foreach ($allAttachments as $att) {
                if (file_exists($att['path'])) {
                    $email->attachFromPath($att['path'], $att['name'], $att['mime']);
                }
            }

            $sentFolder->appendMessage($email->toString(), ['\\Seen']);

            Log::info('Email berhasil disimpan ke Sent Items.', [
                'user_id' => $this->user->id,
                'subject' => $subject,
            ]);

            return [
                'folder' => 'Sent Items',
                'subject' => $subject,
                'sender' => $fromName,
                'senderEmail' => $fromEmail,
                'recipients' => [['email' => $to]],
                'timestamp' => now()->format('d F Y, H:i T'),
                'body' => [
                    'text' => strip_tags($body ?? ''),
                    'html' => $body ?? '',
                ],
                'rawAttachments' => $allAttachments,
            ];
        } catch (\Exception $e) {
            Log::error('Gagal menyimpan ke Sent Items', [
                'error' => $e->getMessage(),
                'user_id' => $this->user->id,
            ]);
            return null;
        }
    }

    /**
     * Update cache Redis setelah email dikirim
     */
    private function updateSentCache(array $emailData)
    {
        $sentKey = "{$this->cachePrefix}{$this->user->id}:folder:sent";
        $allKey  = "{$this->cachePrefix}{$this->user->id}:all_folders";

        $cachedSent = Redis::get($sentKey);
        $emails = $cachedSent ? json_decode($cachedSent, true) : [];
        array_unshift($emails, $emailData);
        Redis::setex($sentKey, $this->cacheTTL, json_encode($emails));

        $cachedAll = Redis::get($allKey);
        $allFolders = $cachedAll ? json_decode($cachedAll, true) : [];
        $allFolders['sent'] = $emails;
        Redis::setex($allKey, $this->cacheTTL, json_encode($allFolders));

        Log::info('Sent cache updated after sending email.', [
            'user_id' => $this->user->id,
            'attachments_count' => count($emailData['rawAttachments']),
        ]);
    }
}
