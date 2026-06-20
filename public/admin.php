<?php
/**
 * Admin Panel
 * 
 * Admin-only page demonstrating Role-Based Access Control.
 * Lists all registered users and their roles.
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/csrf.php';
require_once __DIR__ . '/../includes/helpers.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/rbac.php';
require_once __DIR__ . '/../config/database.php';

secure_session_start();

// ─── RBAC: Only admins can access this page ──────────────
require_admin();

$db = getDBConnection();

// Fetch all users
$stmt = $db->query('SELECT id, username, email, role, is_verified, mfa_enabled, created_at FROM users ORDER BY created_at DESC');
$users = $stmt->fetchAll();

// Count stats
$totalUsers = count($users);
$adminCount = count(array_filter($users, fn($u) => $u['role'] === 'admin'));
$userCount  = $totalUsers - $adminCount;

// Get current user
$currentUser = get_user_by_id(get_current_user_id());
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="SecureAuth Admin Panel — Manage users and roles.">
    <title>Admin Panel — <?= APP_NAME ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/style.css">
</head>
<body class="dashboard">
    <!-- Navigation -->
    <nav class="dashboard-nav">
        <div class="nav-brand">Secure<span>Auth</span></div>
        <div class="nav-links">
            <a href="index.php">Dashboard</a>
            <a href="admin.php" class="active">Admin Panel</a>
            <a href="logout.php" class="btn btn-secondary btn-sm">Logout</a>
        </div>
    </nav>

    <!-- Main Content -->
    <div class="dashboard-content">
        <?php render_flash(); ?>

        <!-- Admin Header -->
        <div class="card">
            <h2>🛡️ Admin Panel</h2>
            <p>Manage users, roles, and system settings. Logged in as <strong><?= sanitize($currentUser['username']) ?></strong>.</p>
        </div>

        <!-- Stats -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-icon">👥</div>
                <div class="stat-value"><?= $totalUsers ?></div>
                <div class="stat-label">Total Users</div>
            </div>
            <div class="stat-card">
                <div class="stat-icon">🛡️</div>
                <div class="stat-value"><?= $adminCount ?></div>
                <div class="stat-label">Admins</div>
            </div>
            <div class="stat-card">
                <div class="stat-icon">👤</div>
                <div class="stat-value"><?= $userCount ?></div>
                <div class="stat-label">Regular Users</div>
            </div>
        </div>

        <!-- Users Table -->
        <div class="card">
            <h2>📋 Registered Users</h2>
            <div class="table-responsive">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Username</th>
                            <th>Email</th>
                            <th>Role</th>
                            <th>MFA</th>
                            <th>Registered</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($users as $u): ?>
                        <tr>
                            <td><?= $u['id'] ?></td>
                            <td><strong><?= sanitize($u['username']) ?></strong></td>
                            <td><?= sanitize($u['email']) ?></td>
                            <td>
                                <span class="badge badge-<?= $u['role'] ?>">
                                    <?= strtoupper($u['role']) ?>
                                </span>
                            </td>
                            <td>
                                <?= $u['mfa_enabled'] ? '✅' : '❌' ?>
                            </td>
                            <td><?= date('M j, Y', strtotime($u['created_at'])) ?></td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- RBAC Info -->
        <div class="card">
            <h2>🔐 Access Control Info</h2>
            <p>This page is protected by <strong>Role-Based Access Control (RBAC)</strong>.</p>
            <ul style="list-style:none; padding:0; margin-top:0.75rem;">
                <li style="padding:0.3rem 0; color:var(--gray-700);">🔒 Only users with the <span class="badge badge-admin">ADMIN</span> role can access this page.</li>
                <li style="padding:0.3rem 0; color:var(--gray-700);">🚫 Regular users are redirected with a <strong>403 Forbidden</strong> response.</li>
                <li style="padding:0.3rem 0; color:var(--gray-700);">🔑 Roles are checked server-side via <code>require_admin()</code> function.</li>
                <li style="padding:0.3rem 0; color:var(--gray-700);">📋 Available roles: <span class="badge badge-user">USER</span> <span class="badge badge-admin">ADMIN</span></li>
            </ul>
        </div>
    </div>
</body>
</html>
