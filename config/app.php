<?php
/**
 * Application Configuration
 * 
 * Global constants for the authentication system.
 */

// ─── Site ────────────────────────────────────────────────────────
define('APP_NAME', 'SecureAuth');
define('APP_URL', 'http://localhost/task1/public');

// ─── Session ─────────────────────────────────────────────────────
define('SESSION_LIFETIME', 1800);   // 30 minutes inactivity timeout
define('SESSION_NAME', 'SECUREAUTH_SESSID');

// ─── OTP / MFA ───────────────────────────────────────────────────
define('OTP_LENGTH', 6);
define('OTP_EXPIRY_MINUTES', 5);

// ─── Password Reset ──────────────────────────────────────────────
define('RESET_TOKEN_EXPIRY_HOURS', 1);

// ─── Rate Limiting ───────────────────────────────────────────────
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOGIN_LOCKOUT_MINUTES', 15);

// ─── Mail (Real Email via SMTP) ──────────────────────────────────
define('MAIL_ENABLED', true);
define('MAIL_LOG_FILE', __DIR__ . '/../logs/mail.log');

// SMTP Settings
define('SMTP_HOST', 'smtp.gmail.com');
define('SMTP_PORT', 587); // 587 for TLS, 465 for SSL
define('SMTP_USER', 'your_gmail@gmail.com'); 
define('SMTP_PASS', 'your_16_digit_app_password_here'); 
define('SMTP_FROM_EMAIL', 'your_gmail@gmail.com');
define('SMTP_FROM_NAME', APP_NAME);

// ─── Roles ───────────────────────────────────────────────────────
define('ROLE_USER', 'user');
define('ROLE_ADMIN', 'admin');
