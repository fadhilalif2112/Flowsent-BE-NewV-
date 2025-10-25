<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Crypt;
use Webklex\PHPIMAP\ClientManager;
use Webklex\PHPIMAP\Client;
use Symfony\Component\Mime\Email as SymfonyEmail;
use Symfony\Component\Mime\Address;
use Illuminate\Support\Facades\Storage;
use Carbon\Carbon;

class EmailService
{
    protected $client;
    protected $cachePrefix = 'emails:';
    protected $cacheTTL = 3600; // 1 hour
    protected $user;

    /**
     * Constructor menerima User model
     * @param User $user
     */
    public function __construct(User $user)
    {
        $this->user = $user;
        $this->initializeClient();
    }

    /**
     * Initialize IMAP client dengan credentials dari database
     */
    private function initializeClient()
    {
        try {
            if (!$this->user->mail_username || !$this->user->mail_password) {
                throw new \Exception("IMAP credentials not configured for user");
            }

            $cm = new ClientManager();

            // Decrypt password jika di-encrypt di database
            $imapPassword = $this->user->mail_password;

            Log::info('DEBUG IMAP PASSWORD', [
                'decrypted' => $imapPassword,
            ]);

            // Jika password di-encrypt, decrypt dulu
            try {
                $imapPassword = Crypt::decryptString($imapPassword);
            } catch (\Exception $e) {
                // Jika gagal decrypt, asumsikan plaintext (untuk backward compatibility)
                Log::warning('IMAP password not encrypted or decryption failed, using as-is');
            }

            // Buat client baru dengan config dynamic
            $this->client = $cm->make([
                'host' => 'mx.kirimemail.com',
                'port' => 993,
                'encryption' => 'ssl',
                'validate_cert' => true,
                'username' => $this->user->mail_username,
                'password' => $imapPassword,
                'protocol' => 'imap',
                'timeout' => 30,
            ]);

            $this->client->connect();

            Log::info('IMAP connection established', [
                'user_id' => $this->user->id,
                'email' => $this->user->email
            ]);
        } catch (\Exception $e) {
            Log::error('Failed to initialize IMAP client', [
                'error' => $e->getMessage(),
                'user_id' => $this->user->id,
                'email' => $this->user->email
            ]);
            throw new \Exception("Failed to connect to IMAP server: " . $e->getMessage());
        }
    }

    /**
     * Reconnect jika connection lost
     */
    private function ensureConnected()
    {
        if (!$this->client) {
            $this->initializeClient();
            return;
        }

        // Check jika connection masih hidup, jika tidak reconnect
        try {
            $this->client->checkConnection();
        } catch (\Exception $e) {
            Log::warning('IMAP connection lost, reconnecting...', [
                'error' => $e->getMessage(),
                'user_id' => $this->user->id
            ]);
            $this->initializeClient();
        }
    }

    /**
     * Fetch semua email dengan cache support
     */
    public function fetchAllEmails($forceRefresh = false): array
    {
        $this->ensureConnected();

        // Cache key per user
        $cacheKey = $this->cachePrefix . $this->user->id . ':all_folders';

        // Jika tidak force refresh, cek cache dulu
        if (!$forceRefresh) {
            $cached = Redis::get($cacheKey);
            if ($cached) {
                Log::info('Email data retrieved from cache', [
                    'user_id' => $this->user->id
                ]);
                return json_decode($cached, true);
            }
        }

        Log::info('Fetching emails from IMAP server', [
            'user_id' => $this->user->id
        ]);

        $result = [];

        foreach ($this->folderMap as $key => $imapFolderName) {
            try {
                $folder = $this->client->getFolder($imapFolderName);
                $messages = $folder->messages()->all()->limit(50)->get();

                $emails = $messages->map(fn($msg) => $this->parseEmail($msg))->toArray();

                // Urutkan manual by timestamp desc
                usort($emails, function ($a, $b) {
                    $timeA = $a['timestamp'] ? strtotime($a['timestamp']) : 0;
                    $timeB = $b['timestamp'] ? strtotime($b['timestamp']) : 0;
                    return $timeB <=> $timeA;
                });

                $result[$key] = $emails;

                // Cache per folder juga
                $folderCacheKey = $this->cachePrefix . $this->user->id . ':folder:' . $key;
                Redis::setex($folderCacheKey, $this->cacheTTL, json_encode($emails));
            } catch (\Exception $e) {
                Log::error("Failed to fetch folder {$key}: " . $e->getMessage(), [
                    'user_id' => $this->user->id
                ]);
                $result[$key] = [];
            }
        }

        // Cache semua data
        Redis::setex($cacheKey, $this->cacheTTL, json_encode($result));
        Log::info('Email data cached successfully', [
            'user_id' => $this->user->id
        ]);

        return $result;
    }

    public function moveEmailByMessageId($folder, $messageIds, $targetFolder)
    {
        $this->ensureConnected();

        $imapSource = $this->resolveFolder($folder);
        $imapTarget = $this->resolveFolder($targetFolder);

        $mailbox = $this->client->getFolder($imapSource);
        $messageIds = is_array($messageIds) ? $messageIds : [$messageIds];

        $moved = [];
        foreach ($messageIds as $messageId) {
            $message = $this->findMessageByMessageId($messageId, $imapSource);
            if ($message) {
                // Ambil data email sebelum dipindah untuk update cache
                $emailData = $this->parseEmail($message);

                $message->move($imapTarget);
                $moved[] = $messageId;

                // Update cache pakai messageId
                $this->updateCacheAfterMoveByMessageId($emailData, $folder, $targetFolder, $messageId);
            }
        }

        return $moved;
    }

    public function deletePermanentAll()
    {
        $this->ensureConnected();

        try {
            $imapFolder = $this->resolveFolder('deleted');
            $folder = $this->client->getFolder($imapFolder);

            if (!$folder) {
                throw new \Exception("Folder {$imapFolder} tidak ditemukan");
            }

            $messages = $folder->messages()->all()->get();

            foreach ($messages as $message) {
                $message->delete(true);
            }

            // Clear cache untuk folder deleted
            $this->clearFolderCache('deleted');

            return [
                'success' => true,
                'message' => 'All emails in Deleted Items permanently deleted'
            ];
        } catch (\Exception $e) {
            return [
                'success' => false,
                'message' => 'Failed to permanently delete emails: ' . $e->getMessage()
            ];
        }
    }

    public function deletePermanent($messageIds)
    {
        $this->ensureConnected();

        $imapFolder = $this->resolveFolder('deleted');
        $folder = $this->client->getFolder($imapFolder);

        if (!$folder) {
            throw new \Exception("Folder Deleted Items tidak ditemukan");
        }

        $messageIds = is_array($messageIds) ? $messageIds : [$messageIds];
        $deleted = [];

        foreach ($messageIds as $messageId) {
            $message = $this->findMessageByMessageId($messageId, $imapFolder);

            if ($message) {
                // Hapus permanen (expunge = true)
                $message->delete(true);
                $deleted[] = $messageId;

                // Update cache (hapus dari deleted folder cache)
                $this->removeEmailFromCache('deleted', $messageId);
            }
        }

        return $deleted;
    }

    public function markAsRead($folder, $messageId)
    {
        $this->ensureConnected();

        $imapFolder = $this->resolveFolder($folder);
        $message = $this->findMessageByMessageId($messageId, $imapFolder);

        if (!$message) {
            throw new \Exception("Email dengan Message-ID {$messageId} tidak ditemukan di {$imapFolder}");
        }

        try {
            $message->setFlag('Seen');

            // Update cache pakai messageId
            $this->updateEmailFlagInCacheByMessageId($folder, $messageId, 'seen', true);

            return true;
        } catch (\Exception $e) {
            throw new \Exception("Gagal mark as read: " . $e->getMessage());
        }
    }

    public function markAsUnread($folder, $messageId)
    {
        $this->ensureConnected();

        $imapFolder = $this->resolveFolder($folder);
        $message = $this->findMessageByMessageId($messageId, $imapFolder);

        if (!$message) {
            throw new \Exception("Email dengan Message-ID {$messageId} tidak ditemukan di {$imapFolder}");
        }

        try {
            $message->unsetFlag('Seen');

            // Update cache pakai messageId
            $this->updateEmailFlagInCacheByMessageId($folder, $messageId, 'seen', false);

            return true;
        } catch (\Exception $e) {
            throw new \Exception("Gagal mark as unread: " . $e->getMessage());
        }
    }

    public function markAsFlagged($folder, $messageId)
    {
        $this->ensureConnected();

        $imapFolder = $this->resolveFolder($folder);
        $message = $this->findMessageByMessageId($messageId, $imapFolder);

        if (!$message) {
            throw new \Exception("Email dengan Message-ID {$messageId} tidak ditemukan di {$imapFolder}");
        }

        try {
            $message->setFlag('Flagged');
            $this->updateEmailFlagInCacheByMessageId($folder, $messageId, 'flagged', true);
            return true;
        } catch (\Exception $e) {
            throw new \Exception("Gagal mark as flagged: " . $e->getMessage());
        }
    }

    public function markAsUnflagged($folder, $messageId)
    {
        $this->ensureConnected();

        $imapFolder = $this->resolveFolder($folder);
        $message = $this->findMessageByMessageId($messageId, $imapFolder);

        if (!$message) {
            throw new \Exception("Email dengan Message-ID {$messageId} tidak ditemukan di {$imapFolder}");
        }

        try {
            $message->unsetFlag('Flagged');
            $this->updateEmailFlagInCacheByMessageId($folder, $messageId, 'flagged', false);
            return true;
        } catch (\Exception $e) {
            throw new \Exception("Gagal mark as unflagged: " . $e->getMessage());
        }
    }

    public function downloadAttachment($uid, $filename)
    {
        $this->ensureConnected();

        try {
            $message = $this->findMessageByUid($uid);

            if (!$message) {
                throw new \Exception("Email with UID {$uid} not found");
            }

            $attachments = $message->getAttachments();

            foreach ($attachments as $attachment) {
                if ($attachment->name === $filename) {
                    return [
                        'content' => $attachment->getContent(),
                        'filename' => $attachment->name,
                        'mime_type' => $attachment->mime,
                        'size' => $attachment->size
                    ];
                }
            }

            throw new \Exception("Attachment '{$filename}' not found in email");
        } catch (\Exception $e) {
            Log::error("Download attachment failed: " . $e->getMessage());
            throw $e;
        }
    }

    public function saveDraft($to, $subject, $body, $attachments = [])
    {
        $this->ensureConnected();

        $imapFolder = $this->resolveFolder('draft');
        $folder = $this->client->getFolder($imapFolder);

        if (!$folder) {
            throw new \Exception("Drafts folder not found in IMAP");
        }

        $email = new SymfonyEmail();
        $email->subject($subject ?? "(no subject)");

        if ($to) {
            $email->to(new Address($to));
        }

        $fromEmail = $this->user->mail_username;
        $fromName = $this->user->name ?? "Draft";
        $email->from(new Address($fromEmail, $fromName));

        $plainText = strip_tags($body ?? "");
        $email->text($plainText);
        $email->html($body ?? "");

        // generate draftId deterministik
        $now = now()->format('Y-m-d H:i'); // truncated ke menit
        $bodySnippet = substr($plainText, 0, 30);
        $sender = $fromEmail;

        $draftId = substr(
            md5(($subject ?? '') . $bodySnippet . $sender . $now),
            0,
            30
        );

        // simpan attachments ke storage
        $storedAttachments = [];
        foreach ($attachments as $file) {
            $filename = preg_replace('/\s+/', '_', $file->getClientOriginalName());
            $path = $file->storeAs("attachments/drafts/{$draftId}", $filename);

            $storedAttachments[] = [
                'draft_id'      => $draftId,
                'original_name' => $file->getClientOriginalName(),
                'stored_name'   => $filename,
                'stored_path'   => $path,
                'mime_type'     => $file->getMimeType(),
                'url'           => Storage::url($path),
            ];

            $email->attachFromPath(
                Storage::path($path),
                $file->getClientOriginalName(),
                $file->getMimeType()
            );
        }

        // simpan draft ke folder Drafts
        $raw = $email->toString();
        $folder->appendMessage($raw, ["\\Draft", "\\Seen"]);

        $this->clearFolderCache('draft');

        return [
            "status"  => "success",
            "message" => "Draft saved successfully",
            "draft"   => [
                "folder"      => $imapFolder,
                "draftId"     => $draftId,
                "sender"      => $fromName,
                "subject"     => $subject,
                "body"        => [
                    "text" => $plainText,
                    "html" => $body,
                ],
                "rawAttachments" => $storedAttachments,
                "timestamp" => now()->format('d F Y, H:i T'),
            ],
        ];
    }

    /**
     * Cache Helper Methods
     */
    private function updateCacheAfterMoveByMessageId($emailData, $sourceFolder, $targetFolder, $messageId)
    {
        // Remove from source folder cache
        $sourceCacheKey = $this->cachePrefix . $this->user->id . ':folder:' . $sourceFolder;
        $sourceCached = Redis::get($sourceCacheKey);

        if ($sourceCached) {
            $sourceEmails = json_decode($sourceCached, true);
            $sourceEmails = array_filter($sourceEmails, function ($email) use ($messageId) {
                return $email['messageId'] != $messageId;
            });
            Redis::setex($sourceCacheKey, $this->cacheTTL, json_encode(array_values($sourceEmails)));
        }

        // Add to target folder cache
        $targetCacheKey = $this->cachePrefix . $this->user->id . ':folder:' . $targetFolder;
        $targetCached = Redis::get($targetCacheKey);

        if ($targetCached) {
            $targetEmails = json_decode($targetCached, true);

            // Update folder path in email data
            $emailData['folder'] = $this->resolveFolder($targetFolder);

            array_unshift($targetEmails, $emailData);

            Redis::setex($targetCacheKey, $this->cacheTTL, json_encode($targetEmails));
        }

        // Clear all_folders cache
        Redis::del($this->cachePrefix . $this->user->id . ':all_folders');
    }

    private function updateEmailFlagInCacheByMessageId($folder, $messageId, $flagName, $flagValue)
    {
        $cacheKey = $this->cachePrefix . $this->user->id . ':folder:' . $folder;
        $cached = Redis::get($cacheKey);

        if ($cached) {
            $emails = json_decode($cached, true);

            foreach ($emails as &$email) {
                if (isset($email['messageId']) && $email['messageId'] == $messageId) {
                    $email[$flagName] = $flagValue;
                    break;
                }
            }

            Redis::setex($cacheKey, $this->cacheTTL, json_encode($emails));
        }

        Redis::del($this->cachePrefix . $this->user->id . ':all_folders');
    }

    private function clearFolderCache($folder)
    {
        $cacheKey = $this->cachePrefix . $this->user->id . ':folder:' . $folder;
        Redis::del($cacheKey);
        Redis::del($this->cachePrefix . $this->user->id . ':all_folders');
    }

    private function removeEmailFromCache($folder, $messageId)
    {
        $cacheKey = $this->cachePrefix . $this->user->id . ':folder:' . $folder;
        $cached = Redis::get($cacheKey);

        if ($cached) {
            $emails = json_decode($cached, true);
            $emails = array_filter($emails, function ($email) use ($messageId) {
                return $email['messageId'] !== $messageId;
            });

            Redis::setex($cacheKey, $this->cacheTTL, json_encode(array_values($emails)));
        }

        // Clear all_folders cache juga
        Redis::del($this->cachePrefix . $this->user->id . ':all_folders');
    }

    /**
     * Helper methods
     */
    private function findMessageByUid($uid)
    {
        $folders = ['INBOX', 'Sent Items', 'Drafts', 'Deleted Items', 'Junk Mail', 'Archive'];

        foreach ($folders as $folderName) {
            try {
                $folder = $this->client->getFolder($folderName);
                $message = $folder->query()->getMessageByUid($uid);

                if ($message) {
                    return $message;
                }
            } catch (\Exception $e) {
                continue;
            }
        }

        try {
            $allFolders = $this->client->getFolders();
            foreach ($allFolders as $folder) {
                try {
                    $message = $folder->query()->getMessageByUid($uid);
                    if ($message) {
                        return $message;
                    }
                } catch (\Exception $e) {
                    continue;
                }
            }
        } catch (\Exception $e) {
            // Ignore error
        }

        return null;
    }

    private function findMessageByMessageId($messageId, $folder)
    {
        try {
            $mailbox = $this->client->getFolder($folder);
            $messages = $mailbox->query()->since(now()->subYears(5))->get();

            foreach ($messages as $msg) {
                $msgId = $msg->getMessageId() ? (string) $msg->getMessageId()->first() : null;
                if ($msgId && $msgId === $messageId) {
                    return $msg;
                }
            }
        } catch (\Exception $e) {
            return null;
        }

        return null;
    }

    private function parseEmail($message)
    {
        $dateAttr = $message->getDate()->first() ?? $message->getInternalDate()->first();
        $formattedDate = $dateAttr ? $dateAttr->format('Y-m-d H:i') : '';

        $plainText = strip_tags($message->getTextBody() ?? $message->getHTMLBody() ?? '');
        $subject   = (string) $message->getSubject();
        $sender    = $message->getFrom()[0]->mail ?? '';
        $bodySnippet = substr($plainText, 0, 30);

        // rebuild draftId dengan formula yang sama
        $draftId = substr(
            md5($subject . $bodySnippet . $sender . $formattedDate),
            0,
            30
        );

        $flagsRaw = $message->getFlags()->toArray();
        $flags = [
            'seen'     => in_array('Seen', $flagsRaw),
            'answered' => in_array('Answered', $flagsRaw),
            'flagged'  => in_array('Flagged', $flagsRaw),
        ];

        $mapRecipients = function ($recipients) {
            $list = [];
            foreach ($recipients->all() as $r) {
                $list[] = [
                    'email' => $r->mail ?? null
                ];
            }
            return $list;
        };
        $toList = $mapRecipients($message->getTo());

        $attachmentsList = [];
        foreach ($message->getAttachments() as $attachment) {
            $attachmentsList[] = [
                'filename'      => $attachment->name,
                'size'          => $attachment->size,
                'download_url'  => url("emails/attachments/{$message->getUid()}/download/" . urlencode($attachment->name)),
                'mime_type'     => $attachment->mime ?? 'application/octet-stream',
            ];
        }

        return [
            'uid'           => $message->getUid(),
            'folder'        => $message->getFolderPath(),
            'messageId'     => $message->getMessageId() ? (string) $message->getMessageId()->first() : null,
            'draftId'       => $draftId,
            'sender'        => $message->getFrom()[0]->personal ?? $sender,
            'senderEmail'   => $sender,
            'subject'       => $subject,
            'preview'       => \Illuminate\Support\Str::limit($plainText, 120),
            'timestamp'     => $dateAttr ? $dateAttr->format('d F Y, H:i T') : null,
            'seen'          => $flags['seen'],
            'flagged'       => $flags['flagged'],
            'answered'      => $flags['answered'],
            'recipients'    => $toList,
            'body'          => [
                'text' => $plainText,
                'html' => $message->getHTMLBody(),
            ],
            'rawAttachments' => $attachmentsList,
        ];
    }

    private $folderMap = [
        'inbox'   => 'INBOX',
        'sent'    => 'Sent Items',
        'draft'   => 'Drafts',
        'deleted' => 'Deleted Items',
        'junk'    => 'Junk Mail',
        'archive' => 'Archive',
    ];

    public function resolveFolder($key)
    {
        return $this->folderMap[strtolower($key)] ?? 'INBOX';
    }
}
