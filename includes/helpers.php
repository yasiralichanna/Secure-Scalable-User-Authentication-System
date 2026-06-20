<?php
/**
 * Helper Functions
 * 
 * Common utilities: sanitization, flash messages, redirects.
 */

/**
 * Sanitize user input for display (prevent XSS).
 *
 * @param string $data Raw input
 * @return string Sanitized output
 */
function sanitize(string $data): string
{
    return htmlspecialchars(trim($data), ENT_QUOTES, 'UTF-8');
}

/**
 * Redirect to a URL and exit.
 *
 * @param string $url Target URL
 */
function redirect(string $url): void
{
    header('Location: ' . $url);
    exit;
}

/**
 * Set a flash message (persists for one page load).
 *
 * @param string $type    Message type: 'success', 'error', 'info', 'warning'
 * @param string $message The message text
 */
function set_flash(string $type, string $message): void
{
    $_SESSION['flash'][$type] = $message;
}

/**
 * Get and clear flash messages.
 *
 * @return array Associative array of flash messages
 */
function get_flash(): array
{
    $messages = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    return $messages;
}

/**
 * Render flash messages as styled HTML.
 */
function render_flash(): void
{
    $messages = get_flash();
    foreach ($messages as $type => $message) {
        $icon = match ($type) {
            'success' => '✅',
            'error'   => '❌',
            'warning' => '⚠️',
            'info'    => 'ℹ️',
            default   => '',
        };
        echo sprintf(
            '<div class="flash flash-%s">%s %s</div>',
            sanitize($type),
            $icon,
            sanitize($message)
        );
    }
}

/**
 * Validate an email address format.
 *
 * @param string $email
 * @return bool
 */
function is_valid_email(string $email): bool
{
    return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}

/**
 * Validate password strength.
 * Requires: 8+ chars, 1 uppercase, 1 lowercase, 1 digit, 1 special char.
 *
 * @param string $password
 * @return string|null Error message or null if valid
 */
function validate_password(string $password): ?string
{
    if (strlen($password) < 8) {
        return 'Password must be at least 8 characters long.';
    }
    if (!preg_match('/[A-Z]/', $password)) {
        return 'Password must contain at least one uppercase letter.';
    }
    if (!preg_match('/[a-z]/', $password)) {
        return 'Password must contain at least one lowercase letter.';
    }
    if (!preg_match('/[0-9]/', $password)) {
        return 'Password must contain at least one digit.';
    }
    if (!preg_match('/[^A-Za-z0-9]/', $password)) {
        return 'Password must contain at least one special character.';
    }
    return null;
}

/**
 * Get the base path for includes.
 */
function base_path(): string
{
    return dirname(__DIR__);
}
