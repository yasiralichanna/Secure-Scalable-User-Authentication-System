<?php
/**
 * Forgot Password Page
 * 
 * User submits their email to receive a password reset link/token.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../config/database.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . '/../includes/PHPMailer/Exception.php';
require_once __DIR__ . '/../includes/PHPMailer/PHPMailer.php';
require_once __DIR__ . '/../includes/PHPMailer/SMTP.php';

secure_session_start();

// Redirect if already logged in
if (is_authenticated()) {
    redirect(APP_URL . '/index.php');
}

$errors = [];
$old = ['email' => ''];

// ─── Handle POST ─────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();

    $email = trim($_POST['email'] ?? '');
    $old['email'] = $email;

    if (empty($email)) {
        $errors[] = 'Email address is required.';
    } elseif (!is_valid_email($email)) {
        $errors[] = 'Please enter a valid email address.';
    } else {
        $user = get_user_by_email($email);

        // Always show success message to prevent email enumeration
        if ($user) {
            $db = getDBConnection();

            // Invalidate any existing reset tokens
            $stmt = $db->prepare('UPDATE password_resets SET used = 1 WHERE user_id = :user_id AND used = 0');
            $stmt->execute([':user_id' => $user['id']]);

            // Generate secure token
            $token = bin2hex(random_bytes(32));
            $expiresAt = date('Y-m-d H:i:s', strtotime('+' . RESET_TOKEN_EXPIRY_HOURS . ' hours'));

            // Store token
            $stmt = $db->prepare(
                'INSERT INTO password_resets (user_id, token, expires_at) VALUES (:user_id, :token, :expires_at)'
            );
            $stmt->execute([
                ':user_id'    => $user['id'],
                ':token'      => $token,
                ':expires_at' => $expiresAt,
            ]);

            // Build reset link
            $resetLink = APP_URL . '/reset_password.php?token=' . $token;

            // Send email or log
            $subject = APP_NAME . ' — Password Reset Request';
            $body    = "Hello {$user['username']},\n\n"
                     . "You requested a password reset. Click the link below to reset your password:\n\n"
                     . $resetLink . "\n\n"
                     . "This link expires in " . RESET_TOKEN_EXPIRY_HOURS . " hour(s).\n"
                     . "If you did not request this, please ignore this email.\n\n"
                     . "— " . APP_NAME;

            // Log to file for dev
            $logDir = dirname(MAIL_LOG_FILE);
            if (!is_dir($logDir)) {
                mkdir($logDir, 0755, true);
            }

            $logEntry = sprintf(
                "[%s] TO: %s | SUBJECT: %s | RESET LINK: %s\n",
                date('Y-m-d H:i:s'),
                $email,
                $subject,
                $resetLink
            );
            file_put_contents(MAIL_LOG_FILE, $logEntry, FILE_APPEND | LOCK_EX);

            if (MAIL_ENABLED) {
                $mail = new PHPMailer(true);
                try {
                    $mail->isSMTP();
                    $mail->Host       = SMTP_HOST;
                    $mail->SMTPAuth   = true;
                    $mail->Username   = SMTP_USER;
                    $mail->Password   = SMTP_PASS;
                    $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
                    $mail->Port       = SMTP_PORT;

                    $mail->setFrom(SMTP_FROM_EMAIL, SMTP_FROM_NAME);
                    $mail->addAddress($email);

                    $mail->isHTML(false);
                    $mail->Subject = $subject;
                    $mail->Body    = $body;

                    $mail->send();
                } catch (Exception $e) {
                    error_log("Reset email could not be sent. Mailer Error: {$mail->ErrorInfo}");
                }
            }
        }

        // Always show success (prevents email enumeration)
        set_flash('success', 'If that email is registered, a password reset link has been sent. Check your email (or logs/mail.log for dev).');
        redirect(APP_URL . '/forgot_password.php');
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Reset your SecureAuth password. Enter your email to receive a reset link.">
    <title>Forgot Password — <?= APP_NAME ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <div class="auth-container">
        <div class="auth-card">
            <div class="logo">
                <h1>Secure<span>Auth</span></h1>
                <p>Password Recovery</p>
            </div>

            <h2>Forgot Password?</h2>
            <p class="subtitle">Enter your email and we'll send you a reset link</p>

            <?php render_flash(); ?>

            <?php if (!empty($errors)): ?>
                <div class="flash flash-error">
                    ❌ <?= sanitize(implode('<br>❌ ', $errors)) ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="" id="forgot-password-form">
                <?php csrf_field(); ?>

                <div class="form-group">
                    <label for="email">Email Address</label>
                    <input type="email" id="email" name="email" 
                           placeholder="you@example.com" 
                           value="<?= sanitize($old['email']) ?>" 
                           required autocomplete="email" autofocus>
                </div>

                <button type="submit" class="btn btn-primary" id="reset-request-btn">Send Reset Link</button>
            </form>

            <div class="auth-footer">
                Remember your password? <a href="login.php">Sign In</a>
            </div>
        </div>
    </div>
</body>
</html>
