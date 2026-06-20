<?php
/**
 * Multi-Factor Authentication (MFA) — Email OTP
 * 
 * Generates, stores, sends (or logs), and verifies one-time passwords.
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/app.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . '/PHPMailer/Exception.php';
require_once __DIR__ . '/PHPMailer/PHPMailer.php';
require_once __DIR__ . '/PHPMailer/SMTP.php';

/**
 * Generate and store a new OTP for a user.
 *
 * @param int $userId
 * @return string The generated OTP code
 */
function generate_otp(int $userId): string
{
    $db = getDBConnection();

    // Invalidate any existing unused OTPs for this user
    $stmt = $db->prepare('UPDATE otp_codes SET used = 1 WHERE user_id = :user_id AND used = 0');
    $stmt->execute([':user_id' => $userId]);

    // Generate a random numeric OTP
    $otp = str_pad((string) random_int(0, (int) pow(10, OTP_LENGTH) - 1), OTP_LENGTH, '0', STR_PAD_LEFT);

    // Calculate expiry
    $expiresAt = date('Y-m-d H:i:s', strtotime('+' . OTP_EXPIRY_MINUTES . ' minutes'));

    // Store in database
    $stmt = $db->prepare(
        'INSERT INTO otp_codes (user_id, otp_code, expires_at) VALUES (:user_id, :otp_code, :expires_at)'
    );
    $stmt->execute([
        ':user_id'    => $userId,
        ':otp_code'   => $otp,
        ':expires_at' => $expiresAt,
    ]);

    return $otp;
}

/**
 * Verify an OTP code for a user.
 *
 * @param int    $userId
 * @param string $otpCode
 * @return array ['success' => bool, 'message' => string]
 */
function verify_otp(int $userId, string $otpCode): array
{
    $db = getDBConnection();

    $stmt = $db->prepare(
        'SELECT * FROM otp_codes 
         WHERE user_id = :user_id 
           AND otp_code = :otp_code 
           AND used = 0 
           AND expires_at > NOW() 
         ORDER BY created_at DESC 
         LIMIT 1'
    );
    $stmt->execute([
        ':user_id'  => $userId,
        ':otp_code' => $otpCode,
    ]);

    $record = $stmt->fetch();

    if (!$record) {
        return ['success' => false, 'message' => 'Invalid or expired OTP code.'];
    }

    // Mark as used
    $stmt = $db->prepare('UPDATE otp_codes SET used = 1 WHERE id = :id');
    $stmt->execute([':id' => $record['id']]);

    return ['success' => true, 'message' => 'OTP verified successfully.'];
}

/**
 * Send OTP to user's email (or log it for local development).
 *
 * @param string $email User's email address
 * @param string $otp   The OTP code
 * @return bool True if sent/logged successfully
 */
function send_otp_email(string $email, string $otp): bool
{
    $subject = APP_NAME . ' — Your Login Verification Code';
    $body    = "Your one-time verification code is: {$otp}\n\n"
             . "This code expires in " . OTP_EXPIRY_MINUTES . " minutes.\n"
             . "If you did not request this, please ignore this email.\n\n"
             . "— " . APP_NAME;

    if (MAIL_ENABLED) {
        $mail = new PHPMailer(true);
        try {
            // Server settings
            $mail->isSMTP();
            $mail->Host       = SMTP_HOST;
            $mail->SMTPAuth   = true;
            $mail->Username   = SMTP_USER;
            $mail->Password   = SMTP_PASS;
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
            $mail->Port       = SMTP_PORT;

            // Recipients
            $mail->setFrom(SMTP_FROM_EMAIL, SMTP_FROM_NAME);
            $mail->addAddress($email);

            // Content
            $mail->isHTML(false);
            $mail->Subject = $subject;
            $mail->Body    = $body;

            $mail->send();
            return true;
        } catch (Exception $e) {
            error_log("Message could not be sent. Mailer Error: {$mail->ErrorInfo}");
            return false;
        }
    }

    // Log to file for local development
    $logDir = dirname(MAIL_LOG_FILE);
    if (!is_dir($logDir)) {
        mkdir($logDir, 0755, true);
    }

    $logEntry = sprintf(
        "[%s] TO: %s | SUBJECT: %s | OTP: %s\n",
        date('Y-m-d H:i:s'),
        $email,
        $subject,
        $otp
    );

    return file_put_contents(MAIL_LOG_FILE, $logEntry, FILE_APPEND | LOCK_EX) !== false;
}

/**
 * Generate, store, and send a new OTP for a user.
 *
 * @param int    $userId
 * @param string $email
 * @return bool True if OTP was sent/logged successfully
 */
function send_mfa_otp(int $userId, string $email): bool
{
    $otp = generate_otp($userId);
    return send_otp_email($email, $otp);
}
