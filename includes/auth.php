<?php
/**
 * Core Authentication Functions
 * 
 * Handles user registration, login verification, and profile retrieval.
 * Passwords are hashed with bcrypt via password_hash().
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/app.php';

/**
 * Register a new user.
 *
 * @param string $username
 * @param string $email
 * @param string $password  Plain-text password (will be hashed)
 * @param string $role      Default: 'user'
 * @return array ['success' => bool, 'message' => string, 'user_id' => int|null]
 */
function register_user(string $username, string $email, string $password, string $role = ROLE_USER): array
{
    $db = getDBConnection();

    // Check if username already exists
    $stmt = $db->prepare('SELECT id FROM users WHERE username = :username');
    $stmt->execute([':username' => $username]);
    if ($stmt->fetch()) {
        return ['success' => false, 'message' => 'Username already taken.', 'user_id' => null];
    }

    // Check if email already exists
    $stmt = $db->prepare('SELECT id FROM users WHERE email = :email');
    $stmt->execute([':email' => $email]);
    if ($stmt->fetch()) {
        return ['success' => false, 'message' => 'Email already registered.', 'user_id' => null];
    }

    // Hash password with bcrypt
    $passwordHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);

    // Insert user
    $stmt = $db->prepare(
        'INSERT INTO users (username, email, password, role) VALUES (:username, :email, :password, :role)'
    );
    $stmt->execute([
        ':username' => $username,
        ':email'    => $email,
        ':password' => $passwordHash,
        ':role'     => $role,
    ]);

    return [
        'success' => true,
        'message' => 'Registration successful! Please log in.',
        'user_id' => (int) $db->lastInsertId(),
    ];
}

/**
 * Verify user credentials (email + password).
 *
 * @param string $email
 * @param string $password Plain-text password
 * @return array ['success' => bool, 'message' => string, 'user' => array|null]
 */
function verify_login(string $email, string $password): array
{
    $db = getDBConnection();

    $stmt = $db->prepare('SELECT * FROM users WHERE email = :email');
    $stmt->execute([':email' => $email]);
    $user = $stmt->fetch();

    if (!$user) {
        return ['success' => false, 'message' => 'Invalid email or password.', 'user' => null];
    }

    if (!password_verify($password, $user['password'])) {
        return ['success' => false, 'message' => 'Invalid email or password.', 'user' => null];
    }

    // Check if bcrypt cost needs rehashing (e.g., cost was upgraded)
    if (password_needs_rehash($user['password'], PASSWORD_BCRYPT, ['cost' => 12])) {
        $newHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        $stmt = $db->prepare('UPDATE users SET password = :password WHERE id = :id');
        $stmt->execute([':password' => $newHash, ':id' => $user['id']]);
    }

    return ['success' => true, 'message' => 'Credentials verified.', 'user' => $user];
}

/**
 * Get user by ID.
 *
 * @param int $userId
 * @return array|null
 */
function get_user_by_id(int $userId): ?array
{
    $db = getDBConnection();
    $stmt = $db->prepare('SELECT id, username, email, role, is_verified, mfa_enabled, created_at FROM users WHERE id = :id');
    $stmt->execute([':id' => $userId]);
    $user = $stmt->fetch();
    return $user ?: null;
}

/**
 * Get user by email.
 *
 * @param string $email
 * @return array|null
 */
function get_user_by_email(string $email): ?array
{
    $db = getDBConnection();
    $stmt = $db->prepare('SELECT * FROM users WHERE email = :email');
    $stmt->execute([':email' => $email]);
    $user = $stmt->fetch();
    return $user ?: null;
}

/**
 * Update user password.
 *
 * @param int    $userId
 * @param string $newPassword Plain-text new password
 * @return bool
 */
function update_password(int $userId, string $newPassword): bool
{
    $db = getDBConnection();
    $hash = password_hash($newPassword, PASSWORD_BCRYPT, ['cost' => 12]);
    $stmt = $db->prepare('UPDATE users SET password = :password WHERE id = :id');
    return $stmt->execute([':password' => $hash, ':id' => $userId]);
}

/**
 * Check login rate limiting.
 *
 * @return bool True if user is rate-limited (too many attempts)
 */
function is_rate_limited(): bool
{
    if (!isset($_SESSION['login_attempts'])) {
        $_SESSION['login_attempts'] = 0;
        $_SESSION['login_first_attempt'] = time();
    }

    // Reset counter if lockout window has passed
    $elapsed = time() - $_SESSION['login_first_attempt'];
    if ($elapsed > LOGIN_LOCKOUT_MINUTES * 60) {
        $_SESSION['login_attempts'] = 0;
        $_SESSION['login_first_attempt'] = time();
    }

    return $_SESSION['login_attempts'] >= MAX_LOGIN_ATTEMPTS;
}

/**
 * Record a failed login attempt.
 */
function record_login_attempt(): void
{
    if (!isset($_SESSION['login_attempts'])) {
        $_SESSION['login_attempts'] = 0;
        $_SESSION['login_first_attempt'] = time();
    }
    $_SESSION['login_attempts']++;
}

/**
 * Reset login attempts (on successful login).
 */
function reset_login_attempts(): void
{
    unset($_SESSION['login_attempts'], $_SESSION['login_first_attempt']);
}
