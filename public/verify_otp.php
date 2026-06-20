<?php
/**
 * OTP Verification Page (MFA Step 2)
 * 
 * After login, the user must enter the 6-digit OTP sent to their email.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/mfa.php';

secure_session_start();

// Must have pending MFA session
if (empty($_SESSION['mfa_user_id'])) {
    redirect(APP_URL . '/login.php');
}

$userId   = $_SESSION['mfa_user_id'];
$email    = $_SESSION['mfa_user_email'];
$role     = $_SESSION['mfa_user_role'];
$username = $_SESSION['mfa_username'];
$errors   = [];

// ─── Handle Resend OTP ───────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['resend'])) {
    csrf_require();
    send_mfa_otp($userId, $email);
    set_flash('info', 'A new verification code has been sent to your email.');
    redirect(APP_URL . '/verify_otp.php');
}

// ─── Handle OTP Verification ─────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['resend'])) {
    csrf_require();

    $otpCode = trim($_POST['otp_code'] ?? '');

    if (empty($otpCode)) {
        $errors[] = 'Please enter the verification code.';
    } elseif (strlen($otpCode) !== OTP_LENGTH) {
        $errors[] = 'Verification code must be ' . OTP_LENGTH . ' digits.';
    } else {
        $result = verify_otp($userId, $otpCode);

        if ($result['success']) {
            // Clear MFA session data
            unset($_SESSION['mfa_user_id'], $_SESSION['mfa_user_email'], $_SESSION['mfa_user_role'], $_SESSION['mfa_username']);

            // Set fully authenticated session
            $_SESSION['user_id']       = $userId;
            $_SESSION['user_email']    = $email;
            $_SESSION['user_role']     = $role;
            $_SESSION['username']      = $username;
            $_SESSION['authenticated'] = true;
            session_regenerate();

            set_flash('success', 'Welcome back, ' . sanitize($username) . '!');
            redirect(APP_URL . '/index.php');
        } else {
            $errors[] = $result['message'];
        }
    }
}

// Mask email for display
$maskedEmail = preg_replace('/(?<=.{2}).(?=.*@)/', '*', $email);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Enter your one-time verification code to complete login.">
    <title>Verify OTP — <?= APP_NAME ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <div class="auth-container">
        <div class="auth-card">
            <div class="logo">
                <h1>Secure<span>Auth</span></h1>
                <p>Two-Factor Verification</p>
            </div>

            <h2>Enter Verification Code</h2>
            <p class="subtitle">We've sent a <?= OTP_LENGTH ?>-digit code to <strong><?= sanitize($maskedEmail) ?></strong></p>

            <?php render_flash(); ?>

            <?php if (!empty($errors)): ?>
                <div class="flash flash-error">
                    ❌ <?= sanitize(implode('<br>❌ ', $errors)) ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="" id="otp-form">
                <?php csrf_field(); ?>

                <div class="form-group">
                    <label for="otp_code">Verification Code</label>
                    <input type="text" id="otp_code" name="otp_code" 
                           class="otp-input"
                           placeholder="000000"
                           maxlength="<?= OTP_LENGTH ?>" 
                           pattern="[0-9]{<?= OTP_LENGTH ?>}"
                           inputmode="numeric"
                           autocomplete="one-time-code"
                           required autofocus>
                    <div class="input-hint">Code expires in <?= OTP_EXPIRY_MINUTES ?> minutes</div>
                </div>

                <button type="submit" class="btn btn-primary" id="verify-otp-btn">Verify & Sign In</button>
            </form>

            <div class="resend-section">
                <p>Didn't receive the code?</p>
                <form method="POST" action="" style="display:inline;">
                    <?php csrf_field(); ?>
                    <input type="hidden" name="resend" value="1">
                    <button type="submit" class="btn btn-secondary btn-sm" id="resend-otp-btn" style="margin-top:0.5rem;">
                        Resend Code
                    </button>
                </form>
            </div>

            <div class="auth-footer">
                <a href="login.php">← Back to Login</a>
            </div>
        </div>
    </div>
</body>
</html>
