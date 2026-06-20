# SecureAuth — Secure & Scalable User Authentication System

A PHP-based authentication system with robust security measures including bcrypt hashing, MFA (email OTP), RBAC, CSRF protection, and secure session management.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| **User Registration** | Sign up with username, email, and strong password validation |
| **User Login** | Email + password authentication with rate limiting |
| **Multi-Factor Authentication** | 6-digit OTP sent via email (logged to file in dev mode) |
| **Password Reset** | Secure token-based reset with 1-hour expiry |
| **Logout** | Secure session destruction |
| **Role-Based Access Control** | `user` and `admin` roles with server-side enforcement |
| **CSRF Protection** | Token-based protection on all POST forms |
| **Session Security** | Httponly cookies, session regeneration, 30-min timeout |
| **Rate Limiting** | Max 5 login attempts per 15 minutes |
| **bcrypt Hashing** | Passwords hashed with cost factor 12 |

---

## 🛠️ Setup Instructions

### Prerequisites
- **PHP 8.0+**
- **MySQL 5.7+** (e.g., via XAMPP or WAMP)
- **Apache** with `mod_rewrite` (included in XAMPP/WAMP)

### Step 1: Clone/Copy Files
Place the `task1` folder inside your web server's document root:
- **XAMPP**: `C:\xampp\htdocs\task1\`
- **WAMP**: `C:\wamp64\www\task1\`

### Step 2: Create the Database
Open **phpMyAdmin** or a MySQL terminal and run the schema file:

```sql
-- Option A: Import via phpMyAdmin (import database/schema.sql)
-- Option B: Run from terminal:
mysql -u root -p < database/schema.sql
```

This creates:
- Database: `auth_system`
- Tables: `users`, `otp_codes`, `password_resets`
- Seeded admin account

### Step 3: Configure Database Connection
Edit `config/database.php` if your MySQL credentials differ from defaults:

```php
define('DB_HOST', 'localhost');
define('DB_NAME', 'auth_system');
define('DB_USER', 'root');
define('DB_PASS', '');   // Change if you have a password
```

### Step 4: Update Base URL
Edit `config/app.php` and set `APP_URL` to match your setup:

```php
define('APP_URL', 'http://localhost/task1/public');
```

### Step 5: Access the Application
Open your browser and navigate to:
```
http://localhost/task1/public/login.php
```

---

## 🔑 Default Admin Account

| Field | Value |
|-------|-------|
| Email | `admin@secureauth.local` |
| Password | `Admin@123` |
| Role | `admin` |

> **Note:** Change the admin password after first login in a production environment.

---

## 📧 Email & OTP (Development Mode)

In development, emails are **not actually sent**. Instead, OTPs and reset links are logged to:

```
task1/logs/mail.log
```

Check this file to get your OTP codes and password reset links.

To enable real email sending, set `MAIL_ENABLED` to `true` in `config/app.php`.

---

## 📁 Project Structure

```
task1/
├── config/
│   ├── database.php          # MySQL connection (PDO)
│   └── app.php               # App constants
├── database/
│   └── schema.sql            # Full DB schema + seed data
├── includes/
│   ├── auth.php              # Register, login, password functions
│   ├── csrf.php              # CSRF token helpers
│   ├── helpers.php           # Sanitization, flash messages, validation
│   ├── mfa.php               # OTP generation, verification, email/log
│   ├── rbac.php              # Role checks (require_admin, is_admin)
│   └── session.php           # Secure session management
├── logs/
│   └── mail.log              # Dev email log (auto-created)
├── public/
│   ├── index.php             # Dashboard (authenticated)
│   ├── register.php          # Registration form
│   ├── login.php             # Login form
│   ├── verify_otp.php        # MFA OTP verification
│   ├── logout.php            # Logout handler
│   ├── forgot_password.php   # Request password reset
│   ├── reset_password.php    # Reset with token
│   ├── admin.php             # Admin panel (RBAC protected)
│   └── assets/
│       └── style.css         # Stylesheet
└── README.md                 # This file
```

---

## 🔒 Security Measures Implemented

1. **bcrypt Hashing** — `password_hash(PASSWORD_BCRYPT, cost: 12)` for all passwords
2. **CSRF Tokens** — Per-session tokens with `hash_equals()` validation, rotated after each use
3. **Session Security** — `httponly`, `samesite=strict` cookies, session regeneration on login, 30-min inactivity timeout
4. **Rate Limiting** — 5 login attempts per 15-minute window
5. **Input Validation** — Server-side validation for all user inputs with `htmlspecialchars()` output encoding
6. **Prepared Statements** — All SQL queries use PDO prepared statements (no SQL injection)
7. **Email Enumeration Prevention** — Password reset always shows success message
8. **MFA** — Required OTP verification before granting full session access
9. **RBAC** — Server-side role enforcement with `require_role()` / `require_admin()`
10. **Password Rehashing** — Automatic rehash if bcrypt cost is upgraded
