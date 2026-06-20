<?php
/**
 * Dashboard / Home Page
 * 
 * Authenticated users see their profile info and system stats.
 * Requires authentication.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/rbac.php';

secure_session_start();
require_auth();

// Get current user data
$user = get_user_by_id(get_current_user_id());
if (!$user) {
    session_destroy_secure();
    redirect(APP_URL . '/login.php');
}

// Get stats for admin
$stats = [];
if (is_admin()) {
    $db = getDBConnection();
    $stats['total_users']  = $db->query('SELECT COUNT(*) FROM users')->fetchColumn();
    $stats['admin_users']  = $db->query("SELECT COUNT(*) FROM users WHERE role = 'admin'")->fetchColumn();
    $stats['recent_otps']  = $db->query("SELECT COUNT(*) FROM otp_codes WHERE created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR)")->fetchColumn();
    $stats['reset_tokens'] = $db->query("SELECT COUNT(*) FROM password_resets WHERE used = 0 AND expires_at > NOW()")->fetchColumn();
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="SecureAuth Dashboard — View your account information and manage your security settings.">
    <title>Dashboard — <?= APP_NAME ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/style.css">
</head>
<body class="dashboard">
    <!-- Navigation -->
    <nav class="dashboard-nav">
        <div class="nav-brand">Secure<span>Auth</span></div>
        <div class="nav-links">
            <a href="index.php" class="active">Dashboard</a>
            <?php if (is_admin()): ?>
                <a href="admin.php">Admin Panel</a>
            <?php endif; ?>
            <a href="logout.php" class="btn btn-secondary btn-sm">Logout</a>
        </div>
    </nav>

    <!-- Main Content -->
    <div class="dashboard-content">
        <?php render_flash(); ?>

        <!-- Welcome Card -->
        <div class="card">
            <div class="user-info">
                <div class="user-avatar"><?= strtoupper(substr($user['username'], 0, 1)) ?></div>
                <div class="user-details">
                    <div class="user-name"><?= sanitize($user['username']) ?></div>
                    <div class="user-role">
                        <span class="badge badge-<?= $user['role'] ?>"><?= strtoupper($user['role']) ?></span>
                    </div>
                </div>
            </div>
        </div>

        <?php if (is_admin()): ?>
        <!-- Admin Stats -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-icon">👥</div>
                <div class="stat-value"><?= $stats['total_users'] ?></div>
                <div class="stat-label">Total Users</div>
            </div>
            <div class="stat-card">
                <div class="stat-icon">🛡️</div>
                <div class="stat-value"><?= $stats['admin_users'] ?></div>
                <div class="stat-label">Administrators</div>
            </div>
            <div class="stat-card">
                <div class="stat-icon">🔑</div>
                <div class="stat-value"><?= $stats['recent_otps'] ?></div>
                <div class="stat-label">OTPs (24h)</div>
            </div>
            <div class="stat-card">
                <div class="stat-icon">🔄</div>
                <div class="stat-value"><?= $stats['reset_tokens'] ?></div>
                <div class="stat-label">Active Resets</div>
            </div>
        </div>
        <?php endif; ?>

        <!-- Profile Card -->
        <div class="card">
            <h2>👤 Account Information</h2>
            <table>
                <tr>
                    <th style="width:35%;">Field</th>
                    <th>Value</th>
                </tr>
                <tr>
                    <td><strong>Username</strong></td>
                    <td><?= sanitize($user['username']) ?></td>
                </tr>
                <tr>
                    <td><strong>Email</strong></td>
                    <td><?= sanitize($user['email']) ?></td>
                </tr>
                <tr>
                    <td><strong>Role</strong></td>
                    <td><?= role_label($user['role']) ?></td>
                </tr>
                <tr>
                    <td><strong>MFA Status</strong></td>
                    <td>
                        <?php if ($user['mfa_enabled']): ?>
                            <span class="badge badge-success">✅ Enabled</span>
                        <?php else: ?>
                            <span class="badge badge-user">❌ Disabled</span>
                        <?php endif; ?>
                    </td>
                </tr>
                <tr>
                    <td><strong>Member Since</strong></td>
                    <td><?= date('F j, Y', strtotime($user['created_at'])) ?></td>
                </tr>
            </table>
        </div>

        <!-- Security Info Card -->
        <div class="card">
            <h2>🔒 Security Features Active</h2>
            <p style="margin-bottom:0.75rem;">Your account is protected by the following security measures:</p>
            <ul style="list-style:none; padding:0;">
                <li style="padding:0.4rem 0; color:var(--gray-700);">✅ <strong>bcrypt</strong> password hashing (cost factor 12)</li>
                <li style="padding:0.4rem 0; color:var(--gray-700);">✅ <strong>Multi-Factor Authentication</strong> via email OTP</li>
                <li style="padding:0.4rem 0; color:var(--gray-700);">✅ <strong>CSRF Protection</strong> on all forms</li>
                <li style="padding:0.4rem 0; color:var(--gray-700);">✅ <strong>Session Security</strong> with httponly cookies & timeout</li>
                <li style="padding:0.4rem 0; color:var(--gray-700);">✅ <strong>Rate Limiting</strong> on login attempts</li>
                <li style="padding:0.4rem 0; color:var(--gray-700);">✅ <strong>Role-Based Access Control</strong> (RBAC)</li>
            </ul>
        </div>
    </div>
</body>
</html>
