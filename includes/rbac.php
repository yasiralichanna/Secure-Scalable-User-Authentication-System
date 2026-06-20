<?php
/**
 * Role-Based Access Control (RBAC)
 * 
 * Provides helper functions to check and enforce user roles.
 */

require_once __DIR__ . '/../config/app.php';
require_once __DIR__ . '/auth.php';

/**
 * Get the role of the currently logged-in user.
 *
 * @return string|null The role ('user' or 'admin'), or null if not logged in
 */
function get_user_role(): ?string
{
    return $_SESSION['user_role'] ?? null;
}

/**
 * Check if the current user has a specific role.
 *
 * @param string $role
 * @return bool
 */
function has_role(string $role): bool
{
    return get_user_role() === $role;
}

/**
 * Check if the current user is an admin.
 *
 * @return bool
 */
function is_admin(): bool
{
    return has_role(ROLE_ADMIN);
}

/**
 * Require a specific role to access the current page.
 * Redirects to dashboard with a 403-style flash message if unauthorized.
 *
 * @param string $role Required role
 */
function require_role(string $role): void
{
    // Must be authenticated first
    if (!is_authenticated()) {
        set_flash('error', 'Please log in to access this page.');
        redirect(APP_URL . '/login.php');
    }

    if (!has_role($role)) {
        http_response_code(403);
        set_flash('error', 'Access denied. You do not have permission to view this page.');
        redirect(APP_URL . '/index.php');
    }
}

/**
 * Require admin role to access the current page.
 */
function require_admin(): void
{
    require_role(ROLE_ADMIN);
}

/**
 * Get a display-friendly label for a role.
 *
 * @param string $role
 * @return string
 */
function role_label(string $role): string
{
    return match ($role) {
        ROLE_ADMIN => '🛡️ Administrator',
        ROLE_USER  => '👤 User',
        default    => ucfirst($role),
    };
}
