<?php
/**
 * CSRF Protection
 * 
 * Generates and validates per-session CSRF tokens to prevent
 * Cross-Site Request Forgery attacks on all POST forms.
 */

/**
 * Generate a CSRF token and store it in the session.
 *
 * @return string The generated token
 */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Output a hidden HTML input field with the CSRF token.
 *
 * Usage in forms: <?php csrf_field(); ?>
 */
function csrf_field(): void
{
    echo '<input type="hidden" name="csrf_token" value="' . htmlspecialchars(csrf_token()) . '">';
}

/**
 * Validate the submitted CSRF token against the session token.
 *
 * @return bool True if valid, false otherwise
 */
function csrf_validate(): bool
{
    if (empty($_POST['csrf_token']) || empty($_SESSION['csrf_token'])) {
        return false;
    }

    $valid = hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);

    // Regenerate token after validation to prevent reuse
    unset($_SESSION['csrf_token']);

    return $valid;
}

/**
 * Validate CSRF token and die with 403 if invalid.
 */
function csrf_require(): void
{
    if (!csrf_validate()) {
        http_response_code(403);
        die('<h1>403 Forbidden</h1><p>Invalid or missing CSRF token. Please go back and try again.</p>');
    }
}
