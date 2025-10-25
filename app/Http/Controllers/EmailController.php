<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use App\Services\EmailService;
use App\Services\MailerService;

class EmailController extends Controller
{
    /**
     * Get User dari request (injected by middleware)
     */
    private function getAuthenticatedUser(Request $request): User
    {
        $userId = $request->auth_user_id;

        if (!$userId) {
            throw new \Exception('User not authenticated');
        }

        $user = User::find($userId);

        if (!$user) {
            throw new \Exception('User not found');
        }

        return $user;
    }

    /**
     * Ambil semua folder sekaligus (cache-first).
     * Bisa pakai ?refresh=1 untuk force refresh dari IMAP.
     */
    public function all(Request $request)
    {
        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $forceRefresh = $request->boolean('refresh', false);
            $emails = $emailService->fetchAllEmails($forceRefresh);

            return response()->json([
                'status' => 'success',
                'data' => $emails
            ]);
        } catch (\Exception $e) {
            $errorMessage = $e->getMessage();

            // Deteksi jenis error yang umum
            if (str_contains($errorMessage, 'AUTHENTICATIONFAILED')) {
                $userMessage = 'Email atau password IMAP salah. Periksa kembali kredensial akun.';
            } elseif (str_contains($errorMessage, 'Connection refused')) {
                $userMessage = 'Tidak dapat terhubung ke server IMAP. Cek host dan port.';
            } elseif (str_contains($errorMessage, 'stream_socket_enable_crypto')) {
                $userMessage = 'Gagal membuat koneksi aman SSL/TLS ke server IMAP.';
            } else {
                $userMessage = 'Terjadi kesalahan saat mengambil data email.';
            }

            Log::error('Error fetching all emails', [
                'error' => $errorMessage,
                'user_id' => $request->auth_user_id ?? null,
            ]);

            return response()->json([
                'status'  => 'fail',
                'message' => 'Gagal mengambil semua email',
                'error'   => $userMessage
            ], 500);
        }
    }


    public function deletePermanentAll(Request $request)
    {
        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $result = $emailService->deletePermanentAll();

            return response()->json($result, $result['success'] ? 200 : 500);
        } catch (\Exception $e) {
            Log::error('Error in deletePermanentAll: ' . $e->getMessage());

            return response()->json([
                'success' => false,
                'message' => 'Failed: ' . $e->getMessage()
            ], 500);
        }
    }

    public function deletePermanent(Request $request)
    {
        $request->validate([
            'messageIds' => 'required|array',
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $deleted = $emailService->deletePermanent(
                $request->input('messageIds')
            );

            return response()->json([
                'success' => true,
                'deleted' => $deleted,
            ]);
        } catch (\Exception $e) {
            return response()->json([
                'success' => false,
                'message' => 'Failed to permanently delete emails: ' . $e->getMessage(),
            ], 500);
        }
    }

    public function move(Request $request)
    {
        $request->validate([
            'folder'        => 'required|string',
            'message_ids'   => 'required|array',
            'target_folder' => 'required|string'
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $moved = $emailService->moveEmailByMessageId(
                $request->folder,
                $request->message_ids,
                $request->target_folder
            );

            return response()->json([
                'status'  => 'success',
                'message' => count($moved) . ' email berhasil dipindahkan',
                'moved'   => $moved,
            ]);
        } catch (\Exception $e) {
            Log::error("Error moving email: " . $e->getMessage());

            return response()->json([
                'status'  => 'fail',
                'message' => 'Gagal memindahkan email',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    public function markAsRead(Request $request)
    {
        $request->validate([
            'folder'      => 'required|string',
            'message_id'  => 'required|string'
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $emailService->markAsRead($request->folder, $request->message_id);

            return response()->json([
                'status'  => 'success',
                'message' => 'Email berhasil ditandai sebagai sudah dibaca',
            ]);
        } catch (\Exception $e) {
            Log::error("Error markAsRead: " . $e->getMessage());

            return response()->json([
                'status'  => 'fail',
                'message' => 'Gagal menandai email sebagai sudah dibaca',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    public function markAsUnread(Request $request)
    {
        $request->validate([
            'folder'      => 'required|string',
            'message_id'  => 'required|string'
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $emailService->markAsUnread($request->folder, $request->message_id);

            return response()->json([
                'status'  => 'success',
                'message' => 'Email berhasil ditandai sebagai belum dibaca',
            ]);
        } catch (\Exception $e) {
            Log::error("Error markAsUnread: " . $e->getMessage());

            return response()->json([
                'status'  => 'fail',
                'message' => 'Gagal menandai email sebagai belum dibaca',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    public function markAsFlagged(Request $request)
    {
        $request->validate([
            'folder'      => 'required|string',
            'message_id'  => 'required|string'
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $emailService->markAsFlagged($request->folder, $request->message_id);

            return response()->json([
                'status'  => 'success',
                'message' => 'Email berhasil ditandai sebagai flagged',
            ]);
        } catch (\Exception $e) {
            Log::error("Error markAsFlagged: " . $e->getMessage());

            return response()->json([
                'status'  => 'fail',
                'message' => 'Gagal menandai email sebagai flagged',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    public function markAsUnflagged(Request $request)
    {
        $request->validate([
            'folder'      => 'required|string',
            'message_id'  => 'required|string'
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $emailService->markAsUnflagged($request->folder, $request->message_id);

            return response()->json([
                'status'  => 'success',
                'message' => 'Flag berhasil dihapus dari email',
            ]);
        } catch (\Exception $e) {
            Log::error("Error markAsUnflagged: " . $e->getMessage());

            return response()->json([
                'status'  => 'fail',
                'message' => 'Gagal menghapus flag dari email',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    public function saveDraft(Request $request)
    {
        $request->validate([
            'to'           => 'nullable|email',
            'subject'      => 'nullable|string|max:255',
            'body'         => 'nullable|string',
            'attachments'  => 'nullable|array',
            'attachments.*' => 'file|max:10240'
        ]);

        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $attachments = $request->hasFile('attachments')
                ? $request->file('attachments')
                : [];

            $draft = $emailService->saveDraft(
                $request->to,
                $request->subject,
                $request->body,
                $attachments
            );

            return response()->json([
                'status'  => 'success',
                'message' => 'Draft saved successfully',
                'draft'   => $draft
            ]);
        } catch (\Exception $e) {
            Log::error("Error saveDraft: " . $e->getMessage());

            return response()->json([
                'status'  => 'fail',
                'message' => 'Failed to save draft',
                'error'   => $e->getMessage()
            ], 500);
        }
    }

    public function downloadAttachment(Request $request, $uid, $filename)
    {
        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $filename = urldecode($filename);
            $attachmentData = $emailService->downloadAttachment($uid, $filename);

            return response()->streamDownload(
                fn() => print($attachmentData['content']),
                $attachmentData['filename'],
                ['Content-Type' => $attachmentData['mime_type']]
            );
        } catch (\Exception $e) {
            Log::error("Error downloadAttachment: " . $e->getMessage());

            return response()->json([
                'status'  => 'error',
                'message' => $e->getMessage()
            ], 500);
        }
    }

    public function previewAttachment(Request $request, $uid, $filename)
    {
        try {
            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);

            $attachment = $emailService->downloadAttachment($uid, $filename);

            $fileName = $attachment['filename'] ?? 'attachment';
            $mimeType = $attachment['mime_type'] ?? 'application/octet-stream';

            // override mime kalau IMAP balikin octet-stream
            if ($mimeType === 'application/octet-stream') {
                if (preg_match('/\.(jpg|jpeg|png|gif|webp)$/i', $fileName)) {
                    $mimeType = 'image/jpeg';
                } elseif (preg_match('/\.pdf$/i', $fileName)) {
                    $mimeType = 'application/pdf';
                } elseif (preg_match('/\.(txt|log)$/i', $fileName)) {
                    $mimeType = 'text/plain';
                }
            }

            // Preview inline hanya untuk file yang didukung
            if (preg_match('/(image|pdf|text)/i', $mimeType)) {
                return response($attachment['content'])
                    ->header('Content-Type', $mimeType)
                    ->header('Content-Disposition', 'inline; filename="' . $fileName . '"');
            }

            // fallback: force download dengan nama asli
            return response($attachment['content'])
                ->header('Content-Type', $mimeType)
                ->header('Content-Disposition', 'attachment; filename="' . $fileName . '"');
        } catch (\Exception $e) {
            return response()->json([
                'error' => 'Failed to preview attachment',
                'message' => $e->getMessage()
            ], 500);
        }
    }

    public function send(Request $request)
    {
        try {
            // Validasi request
            $request->validate([
                'to'           => 'required|email',
                'subject'      => 'required|string|max:64',
                'body'         => 'required|string',
                'attachments'  => 'nullable|array',
                'attachments.*' => 'file|max:10240', // max 10MB per file
                'draft_id'     => 'nullable|string',
                'stored_attachments' => 'nullable|json',
                'message_id'   => 'nullable|string',
            ]);

            $user = $this->getAuthenticatedUser($request);
            $emailService = new EmailService($user);
            $mailerService = new MailerService($user);

            $attachments = $request->file('attachments') ?? [];
            $draftId = $request->input('draft_id');
            $storedAttachments = $request->input('stored_attachments') ? json_decode($request->input('stored_attachments'), true) : [];
            $messageId = $request->input('message_id');

            Log::info('Processing send email request', [
                'user_id' => $user->id,
                'to' => $request->to,
                'subject' => $request->subject,
                'draft_id' => $draftId,
                'message_id' => $messageId,
                'new_attachments_count' => count($attachments),
                'stored_attachments_count' => count($storedAttachments),
            ]);

            if ($attachments) {
                foreach ($attachments as $index => $file) {
                    Log::info("New attachment {$index}", [
                        'name' => $file->getClientOriginalName(),
                        'size' => $file->getSize(),
                        'mime' => $file->getMimeType(),
                    ]);
                }
            }

            if ($storedAttachments) {
                foreach ($storedAttachments as $index => $att) {
                    Log::info("Stored attachment {$index}", [
                        'name' => $att['name'] ?? $att['original_name'],
                        'mime' => $att['mime'] ?? $att['mime_type'],
                    ]);
                }
            }

            // Kirim email via service
            $mailerService->sendEmail(
                $request->to,
                $request->subject,
                $request->body,
                $attachments,
                $draftId,
                $storedAttachments
            );

            // Jika dari draft, pindahkan draft ke deleted
            if ($draftId && $messageId) {
                $emailService->moveEmailByMessageId('draft', $messageId, 'deleted');
                Log::info("Draft moved to deleted", ['messageId' => $messageId]);
            }

            return response()->json([
                'status' => 'success',
                'message' => 'Email sent successfully',
                'to' => $request->to,
                'subject' => $request->subject,
                'attachments_count' => count($attachments) + count($storedAttachments),
            ]);
        } catch (\Exception $e) {
            Log::error('Email sending error in controller', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString(),
                'to' => $request->to ?? 'unknown',
                'subject' => $request->subject ?? 'unknown',
                'draft_id' => $request->input('draft_id'),
            ]);

            return response()->json([
                'status' => 'error',
                'message' => 'Error sending email',
                'error' => $e->getMessage(),
            ], 500);
        }
    }
}
