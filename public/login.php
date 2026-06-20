<?php
/**
 * User Login Page
 * 
 * Validates credentials, enforces rate limiting, then sends OTP for MFA.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/mfa.php';

secure_session_start();

// Redirect if already logged in
if (is_authenticated()) {
    redirect(APP_URL . '/index.php');
}

// Show timeout message
if (isset($_GET['timeout'])) {
    set_flash('warning', 'Your session has expired. Please log in again.');
}

$errors = [];
$old = ['email' => ''];

// ─── Handle POST ─────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();

    $email    = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    $old['email'] = $email;

    // Check rate limiting
    if (is_rate_limited()) {
        $errors[] = 'Too many login attempts. Please wait ' . LOGIN_LOCKOUT_MINUTES . ' minutes before trying again.';
    } else {
        // Validate inputs
        if (empty($email) || empty($password)) {
            $errors[] = 'Email and password are required.';
        } else {
            $result = verify_login($email, $password);

            if ($result['success']) {
                $user = $result['user'];
                reset_login_attempts();

                // Store user info in session (not fully authenticated yet — pending MFA)
                $_SESSION['mfa_user_id']    = $user['id'];
                $_SESSION['mfa_user_email'] = $user['email'];
                $_SESSION['mfa_user_role']  = $user['role'];
                $_SESSION['mfa_username']   = $user['username'];

                // Generate and send OTP
                if ($user['mfa_enabled']) {
                    send_mfa_otp($user['id'], $user['email']);
                    set_flash('info', 'A verification code has been sent to your email.');
                    redirect(APP_URL . '/verify_otp.php');
                } else {
                    // MFA disabled — authenticate directly
                    $_SESSION['user_id']       = $user['id'];
                    $_SESSION['user_email']    = $user['email'];
                    $_SESSION['user_role']     = $user['role'];
                    $_SESSION['username']      = $user['username'];
                    $_SESSION['authenticated'] = true;
                    session_regenerate();
                    set_flash('success', 'Welcome back, ' . sanitize($user['username']) . '!');
                    redirect(APP_URL . '/index.php');
                }
            } else {
                record_login_attempt();
                $remaining = MAX_LOGIN_ATTEMPTS - ($_SESSION['login_attempts'] ?? 0);
                $errors[] = $result['message'];
                if ($remaining > 0 && $remaining <= 3) {
                    $errors[] = "Warning: {$remaining} attempt(s) remaining before lockout.";
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Sign in to your SecureAuth account with email and password plus multi-factor authentication.">
    <title>Login — <?= APP_NAME ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <div class="auth-container">
        <div class="auth-card">
            <div class="logo">
                <h1>Secure<span>Auth</span></h1>
                <p>Secure & Scalable Authentication</p>
            </div>

            <h2>Welcome Back</h2>
            <p class="subtitle">Sign in to your account</p>

            <?php render_flash(); ?>

            <?php if (!empty($errors)): ?>
                <div class="flash flash-error">
                    ❌ <?= sanitize(implode('<br>❌ ', $errors)) ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="" id="login-form">
                <?php csrf_field(); ?>

                <div class="form-group">
                    <label for="email">Email Address</label>
                    <input type="email" id="email" name="email" 
                           placeholder="you@example.com" 
                           value="<?= sanitize($old['email']) ?>" 
                           required autocomplete="email">
                </div>

                <div class="form-group">
                    <label for="password">Password</label>
                    <input type="password" id="password" name="password" 
                           placeholder="Enter your password" 
                           required autocomplete="current-password">
                </div>

                <div class="form-row">
                    <span></span>
                    <a href="forgot_password.php">Forgot Password?</a>
                </div>

                <button type="submit" class="btn btn-primary" id="login-btn">Sign In</button>
            </form>

            <div class="auth-footer">
                Don't have an account? <a href="register.php">Create Account</a>
            </div>
        </div>
    </div>
</body>
</html>
