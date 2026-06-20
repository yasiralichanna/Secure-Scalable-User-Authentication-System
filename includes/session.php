<?php
/**
 * Secure Session Management
 * 
 * Handles session start, timeout, regeneration, and destruction
 * with security best practices.
 */

require_once __DIR__ . '/../config/app.php';

/**
 * Start a secure session with hardened cookie settings.
 */
function secure_session_start(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    // Configure session before starting
    ini_set('session.use_only_cookies', 1);
    ini_set('session.use_strict_mode', 1);
    ini_set('session.cookie_httponly', 1);
    ini_set('session.cookie_samesite', 'Strict');
    ini_set('session.gc_maxlifetime', SESSION_LIFETIME);

    // Use secure cookies if on HTTPS
    if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') {
        ini_set('session.cookie_secure', 1);
    }

    session_name(SESSION_NAME);
    session_start();

    // ── Inactivity timeout ──────────────────────────────────
    if (isset($_SESSION['last_activity'])) {
        $elapsed = time() - $_SESSION['last_activity'];
        if ($elapsed > SESSION_LIFETIME) {
            session_destroy_secure();
            header('Location: ' . APP_URL . '/login.php?timeout=1');
            exit;
        }
    }
    $_SESSION['last_activity'] = time();
}

/**
 * Regenerate session ID (call after login, privilege change).
 */
function session_regenerate(): void
{
    session_regenerate_id(true);
}

/**
 * Destroy session securely and redirect.
 */
function session_destroy_secure(): void
{
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    session_destroy();
}

/**
 * Check if user is fully authenticated (logged in + OTP verified).
 */
function is_authenticated(): bool
{
    return isset($_SESSION['user_id']) && isset($_SESSION['authenticated']) && $_SESSION['authenticated'] === true;
}

/**
 * Require authentication — redirect to login if not authenticated.
 */
function require_auth(): void
{
    if (!is_authenticated()) {
        set_flash('error', 'Please log in to access this page.');
        header('Location: ' . APP_URL . '/login.php');
        exit;
    }
}

/**
 * Get current logged-in user ID.
 */
function get_current_user_id(): ?int
{
    return $_SESSION['user_id'] ?? null;
}
