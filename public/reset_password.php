<?php
/**
 * Reset Password Page
 * 
 * Validates the reset token from the URL, lets user set a new password.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../config/database.php';

secure_session_start();

$errors    = [];
$tokenValid = false;
$token      = $_GET['token'] ?? '';

// ─── Validate Token ──────────────────────────────────────
if (!empty($token)) {
    $db = getDBConnection();
    $stmt = $db->prepare(
        'SELECT pr.*, u.username, u.email 
         FROM password_resets pr 
         JOIN users u ON pr.user_id = u.id 
         WHERE pr.token = :token AND pr.used = 0 AND pr.expires_at > NOW() 
         LIMIT 1'
    );
    $stmt->execute([':token' => $token]);
    $resetRecord = $stmt->fetch();

    if ($resetRecord) {
        $tokenValid = true;
    } else {
        set_flash('error', 'Invalid or expired reset link. Please request a new one.');
    }
}

// ─── Handle POST (new password) ──────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $tokenValid) {
    csrf_require();

    $newPassword     = $_POST['password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';

    // Validate password
    if (empty($newPassword)) {
        $errors[] = 'Password is required.';
    } else {
        $pwError = validate_password($newPassword);
        if ($pwError) {
            $errors[] = $pwError;
        }
    }

    if ($newPassword !== $confirmPassword) {
        $errors[] = 'Passwords do not match.';
    }

    if (empty($errors)) {
        // Update password
        update_password($resetRecord['user_id'], $newPassword);

        // Mark token as used
        $stmt = $db->prepare('UPDATE password_resets SET used = 1 WHERE id = :id');
        $stmt->execute([':id' => $resetRecord['id']]);

        set_flash('success', 'Your password has been reset successfully! Please log in with your new password.');
        redirect(APP_URL . '/login.php');
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Set a new password for your SecureAuth account.">
    <title>Reset Password — <?= APP_NAME ?></title>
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

            <?php render_flash(); ?>

            <?php if ($tokenValid): ?>
                <h2>Set New Password</h2>
                <p class="subtitle">Choose a strong new password for <strong><?= sanitize($resetRecord['username']) ?></strong></p>

                <?php if (!empty($errors)): ?>
                    <div class="flash flash-error">
                        ❌ <?= sanitize(implode('<br>❌ ', $errors)) ?>
                    </div>
                <?php endif; ?>

                <form method="POST" action="?token=<?= sanitize($token) ?>" id="reset-password-form">
                    <?php csrf_field(); ?>

                    <div class="form-group">
                        <label for="password">New Password</label>
                        <input type="password" id="password" name="password" 
                               placeholder="Min 8 chars, mixed case, digit, symbol" 
                               required autocomplete="new-password" autofocus>
                        <div class="input-hint">Must include uppercase, lowercase, digit, and special character</div>
                    </div>

                    <div class="form-group">
                        <label for="confirm_password">Confirm New Password</label>
                        <input type="password" id="confirm_password" name="confirm_password" 
                               placeholder="Re-enter your new password" 
                               required autocomplete="new-password">
                    </div>

                    <button type="submit" class="btn btn-primary" id="reset-password-btn">Reset Password</button>
                </form>
            <?php else: ?>
                <h2>Invalid Reset Link</h2>
                <p class="subtitle">This reset link is invalid or has expired.</p>
                <a href="forgot_password.php" class="btn btn-primary" style="margin-top:1rem;">Request New Reset Link</a>
            <?php endif; ?>

            <div class="auth-footer">
                <a href="login.php">← Back to Login</a>
            </div>
        </div>
    </div>
</body>
</html>
