<?php
/**
 * Logout Handler
 * 
 * Destroys session securely and redirects to login.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/helpers.php';

secure_session_start();

// Destroy session
session_destroy_secure();

// Start a new session for flash message
secure_session_start();
set_flash('success', 'You have been logged out successfully.');

redirect(APP_URL . '/login.php');
