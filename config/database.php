<?php
/**
 * Database Configuration
 * 
 * PDO-based MySQL connection with secure defaults.
 * Update credentials to match your local setup (XAMPP/WAMP).
 */

define('DB_HOST', 'localhost');
define('DB_NAME', 'auth_system');
define('DB_USER', 'root');
define('DB_PASS', '');       // Default XAMPP/WAMP password is empty
define('DB_CHARSET', 'utf8mb4');

/**
 * Get a PDO database connection.
 *
 * @return PDO
 * @throws PDOException
 */
function getDBConnection(): PDO
{
    static $pdo = null;

    if ($pdo === null) {
        $dsn = sprintf(
            'mysql:host=%s;dbname=%s;charset=%s',
            DB_HOST,
            DB_NAME,
            DB_CHARSET
        );

        $options = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ];

        try {
            $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
        } catch (PDOException $e) {
            // In production, log this instead of displaying
            die('Database connection failed: ' . $e->getMessage());
        }
    }

    return $pdo;
}
