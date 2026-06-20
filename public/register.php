<?php
/**
 * User Registration Page
 * 
 * Form + handler for creating new accounts.
 * Validates input, hashes password with bcrypt, stores in DB.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/auth.php';

secure_session_start();

// Redirect if already logged in
if (is_authenticated()) {
    redirect(APP_URL . '/index.php');
}

$errors = [];
$old = ['username' => '', 'email' => ''];

// ─── Handle POST ─────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();

    $username        = trim($_POST['username'] ?? '');
    $email           = trim($_POST['email'] ?? '');
    $password        = $_POST['password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';

    $old['username'] = $username;
    $old['email']    = $email;

    // Validate username
    if (empty($username)) {
        $errors[] = 'Username is required.';
    } elseif (strlen($username) < 3 || strlen($username) > 50) {
        $errors[] = 'Username must be 3–50 characters.';
    } elseif (!preg_match('/^[a-zA-Z0-9_]+$/', $username)) {
        $errors[] = 'Username can only contain letters, numbers, and underscores.';
    }

    // Validate email
    if (empty($email)) {
        $errors[] = 'Email is required.';
    } elseif (!is_valid_email($email)) {
        $errors[] = 'Please enter a valid email address.';
    }

    // Validate password
    if (empty($password)) {
        $errors[] = 'Password is required.';
    } else {
        $pwError = validate_password($password);
        if ($pwError) {
            $errors[] = $pwError;
        }
    }

    // Confirm password
    if ($password !== $confirmPassword) {
        $errors[] = 'Passwords do not match.';
    }

    // Register if no errors
    if (empty($errors)) {
        $result = register_user($username, $email, $password);
        if ($result['success']) {
            set_flash('success', $result['message']);
            redirect(APP_URL . '/login.php');
        } else {
            $errors[] = $result['message'];
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Create your SecureAuth account. Sign up with a strong password and enjoy multi-factor authentication.">
    <title>Register — <?= APP_NAME ?></title>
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

            <h2>Create Account</h2>
            <p class="subtitle">Fill in your details to get started</p>

            <?php render_flash(); ?>

            <?php if (!empty($errors)): ?>
                <div class="flash flash-error">
                    ❌ <?= sanitize(implode('<br>❌ ', $errors)) ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="" id="register-form">
                <?php csrf_field(); ?>

                <div class="form-group">
                    <label for="username">Username</label>
                    <input type="text" id="username" name="username" 
                           placeholder="e.g. john_doe" 
                           value="<?= sanitize($old['username']) ?>" 
                           required autocomplete="username">
                    <div class="input-hint">3–50 characters, letters, numbers, underscores</div>
                </div>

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
                           placeholder="Min 8 chars, mixed case, digit, symbol" 
                           required autocomplete="new-password">
                    <div class="input-hint">Must include uppercase, lowercase, digit, and special character</div>
                </div>

                <div class="form-group">
                    <label for="confirm_password">Confirm Password</label>
                    <input type="password" id="confirm_password" name="confirm_password" 
                           placeholder="Re-enter your password" 
                           required autocomplete="new-password">
                </div>

                <button type="submit" class="btn btn-primary" id="register-btn">Create Account</button>
            </form>

            <div class="auth-footer">
                Already have an account? <a href="login.php">Sign In</a>
            </div>
        </div>
    </div>
</body>
</html>
