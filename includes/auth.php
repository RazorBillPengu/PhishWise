<?php
// Requires db.php to be loaded first.

/* ---------- Security headers ---------- */
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");

/* ---------- Error handling: log it, show a friendly page ---------- */
function is_local(): bool
{
    return in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true);
}
$showDetails = APP_DEBUG && (is_local() || (defined('APP_DEBUG_REMOTE') && APP_DEBUG_REMOTE));
ini_set('display_errors', $showDetails ? '1' : '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

set_exception_handler(function (Throwable $e) use ($showDetails): void {
    error_log('[PhishWise] ' . get_class($e) . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    http_response_code(500);
    echo '<!doctype html><meta charset="utf-8"><title>Error | PhishWise</title>';
    echo '<h1>Something went wrong</h1><p>Please try again later.</p>';
    if ($showDetails) {
        echo '<h3>Details (visible only on your own computer)</h3><pre>'
           . htmlspecialchars(get_class($e) . ': ' . $e->getMessage(), ENT_QUOTES, 'UTF-8') . '</pre>';
    }
    exit;
});

/* ---------- Sessions ---------- */
$https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => $https,
    'httponly' => true,      // JavaScript can't read the session cookie
    'samesite' => 'Lax',
]);
session_start();

// Log out after 30 minutes of inactivity
if (isset($_SESSION['user_id'])) {
    if (time() - (int)($_SESSION['last_activity'] ?? 0) > 1800) {
        logout_user();
        flash('You were logged out due to inactivity.', 'info');
    } else {
        $_SESSION['last_activity'] = time();
    }
}

/* ---------- Small helpers ---------- */
function e($value): string   // escape output -> stops XSS
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
function navActive($current, $target): string { return $current === $target ? ' active' : ''; }

function redirect(string $page): void
{
    header('Location: index.php?page=' . rawurlencode($page));
    exit;
}
function post_str(string $key): string      // trimmed text input; non-text becomes ''
{
    $v = $_POST[$key] ?? '';
    return is_string($v) ? trim($v) : '';
}
function post_raw(string $key): string      // untouched (for passwords)
{
    $v = $_POST[$key] ?? '';
    return is_string($v) ? $v : '';
}
function flash(string $text, string $type = 'info'): void { $_SESSION['flash'][] = ['text' => $text, 'type' => $type]; }
function pull_flash(): array
{
    $m = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    return $m;
}

/* ---------- CSRF protection for every form ---------- */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}
function csrf_check(): void
{
    $sent = $_POST['csrf_token'] ?? '';
    if (!is_string($sent) || !hash_equals(csrf_token(), $sent)) {
        http_response_code(400);
        exit('Invalid or expired form. Please go back, refresh the page and try again.');
    }
}

/* ---------- Accounts ---------- */
function is_logged_in(): bool { return isset($_SESSION['user_id']); }

function require_login(string $page): void   // access control
{
    if (!is_logged_in()) {
        if ($_SERVER['REQUEST_METHOD'] === 'GET') $_SESSION['after_login'] = $page;
        flash('Please log in to continue.', 'info');
        redirect('login');
    }
    header('Cache-Control: no-store'); // protected pages shouldn't be cached
}

function register_user(string $username, string $email, string $password, string $confirm): array
{
    $errors = [];
    if (!preg_match('/^[A-Za-z0-9_]{3,30}$/', $username)) {
        $errors[] = 'Username must be 3–30 characters: letters, numbers or underscores only.';
    }
    if (strlen($email) > 190 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        $errors[] = 'Please enter a valid email address.';
    }
    if (strlen($password) < 8) {
        $errors[] = 'Password must be at least 8 characters.';
    } elseif (strlen($password) > 72) {
        $errors[] = 'Password must be 72 characters or fewer.';
    }
    if ($password !== $confirm) {
        $errors[] = 'Passwords do not match.';
    }
    if ($errors) return $errors;

    $hash = password_hash($password, PASSWORD_DEFAULT);   // never store the real password
    try {
        db_run('INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
               'sss', [$username, strtolower($email), $hash]);
    } catch (mysqli_sql_exception $ex) {
        if ((int)$ex->getCode() === 1062) {                // duplicate username/email
            return ['That username or email is already registered.'];
        }
        throw $ex;
    }
    return [];
}

/** Returns 'ok' (signed in), 'mfa' (password correct, second step needed) or 'fail'. */
function login_user(string $identifier, string $password): string
{
    if ($identifier === '' || $password === '' || strlen($identifier) > 190 || strlen($password) > 1024) {
        return 'fail';
    }
    $rows = db_all('SELECT id, username, password_hash, role, mfa_enabled FROM users WHERE username = ? OR email = ? LIMIT 1',
                   'ss', [$identifier, strtolower($identifier)]);
    $user = $rows[0] ?? null;

    if ($user === null) {
        password_hash($password, PASSWORD_DEFAULT);        // similar delay, so attackers can't tell which names exist
        return 'fail';
    }
    if (!password_verify($password, $user['password_hash'])) {
        return 'fail';
    }
    if (password_needs_rehash($user['password_hash'], PASSWORD_DEFAULT)) {
        db_run('UPDATE users SET password_hash = ? WHERE id = ?', 'si',
               [password_hash($password, PASSWORD_DEFAULT), (int)$user['id']]);
    }

    if ((int)$user['mfa_enabled'] === 1) {                 // password is right, but the second step is still needed
        session_regenerate_id(true);
        $_SESSION['mfa_pending'] = ['user_id' => (int)$user['id'], 'time' => time(), 'attempts' => 0];
        return 'mfa';
    }
    complete_login($user);
    return 'ok';
}

/** Turns a verified user into a signed-in session. */
function complete_login(array $user): void
{
    session_regenerate_id(true);                           // new session ID on login (stops session fixation)
    unset($_SESSION['csrf_token'], $_SESSION['mfa_pending'], $_SESSION['sim_run']);
    $_SESSION['user_id']       = (int)$user['id'];
    $_SESSION['username']      = $user['username'];
    $_SESSION['role']          = $user['role'];
    $_SESSION['last_activity'] = time();
    db_run('UPDATE users SET last_login_at = NOW() WHERE id = ?', 'i', [(int)$user['id']]);
}

function redirect_after_login(): void
{
    $next = $_SESSION['after_login'] ?? 'home';
    unset($_SESSION['after_login']);
    redirect(in_array($next, ['simulator', 'quiz', 'admin', 'account'], true) ? $next : 'home');
}

function logout_user(): void
{
    $_SESSION = [];
    session_destroy();
    session_start();               // fresh empty session (so we can show a message)
    session_regenerate_id(true);
}


/* ======================================================================
   Roles, saved scores, and the admin area
   ====================================================================== */

function is_admin_session(): bool { return ($_SESSION['role'] ?? '') === 'admin'; }

function http_error(int $code, string $message): void
{
    http_response_code($code);
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
       . '<meta name="viewport" content="width=device-width, initial-scale=1">'
       . '<title>' . (int)$code . ' | PhishWise</title><link rel="stylesheet" href="assets/style.css"></head>'
       . '<body><main class="container"><section class="page-heading"><div class="eyebrow">ERROR ' . (int)$code . '</div>'
       . '<h1>' . e($message) . '</h1>'
       . '<p><a class="btn btn-primary" href="index.php?page=home">Back to dashboard</a></p></section></main></body></html>';
    exit;
}

/** Admin gate. The role is re-read from the DATABASE on every request, never trusted from the session alone. */
function require_admin(string $page): void
{
    require_login($page);
    $rows = db_all('SELECT role FROM users WHERE id = ? LIMIT 1', 'i', [(int)$_SESSION['user_id']]);
    if (!$rows) {
        logout_user();
        flash('Your account no longer exists.', 'error');
        redirect('login');
    }
    $_SESSION['role'] = $rows[0]['role'];
    if ($rows[0]['role'] !== 'admin') {
        http_error(403, 'You do not have permission to view this page.');
    }
}

/** Store one quiz attempt or finished simulation for a user. */
function save_result(int $userId, string $type, int $score, int $total): void
{
    if (!in_array($type, ['quiz', 'simulation'], true) || $total < 1 || $total > 100 || $score < 0 || $score > $total) {
        return;
    }
    db_run('INSERT INTO test_results (user_id, test_type, score, total) VALUES (?, ?, ?, ?)',
           'isii', [$userId, $type, $score, $total]);
}

function like_term(string $q): string   // escape LIKE wildcards typed by the admin
{
    return '%' . addcslashes($q, '%_\\') . '%';
}

function admin_stats(): array
{
    $r = db_all("SELECT
        (SELECT COUNT(*) FROM users)                                                        AS users,
        (SELECT COUNT(*) FROM certificates) AS certs,
        (SELECT COUNT(*) FROM test_results WHERE test_type = 'quiz')                        AS quiz_attempts,
        (SELECT COUNT(DISTINCT user_id) FROM test_results WHERE test_type = 'quiz')         AS quiz_takers,
        (SELECT ROUND(AVG(score * 100 / total)) FROM test_results WHERE test_type = 'quiz') AS quiz_avg,
        (SELECT COUNT(*) FROM test_results WHERE test_type = 'simulation')                  AS sim_attempts,
        (SELECT ROUND(AVG(score * 100 / total)) FROM test_results WHERE test_type = 'simulation') AS sim_avg");
    return $r[0];
}

function admin_user_count(string $q): int
{
    $like = like_term($q);
    $r = db_all('SELECT COUNT(*) AS n FROM users WHERE username LIKE ? OR email LIKE ?', 'ss', [$like, $like]);
    return (int)$r[0]['n'];
}

function admin_users(string $q, int $limit, int $offset): array
{
    $like = like_term($q);
    return db_all("SELECT u.id, u.username, u.email, u.role, u.created_at, u.last_login_at,
            COUNT(CASE WHEN t.test_type = 'quiz' THEN 1 END)                              AS quiz_attempts,
            MAX(CASE WHEN t.test_type = 'quiz' THEN ROUND(t.score * 100 / t.total) END)   AS quiz_best,
            (SELECT CONCAT(x.score, ' / ', x.total) FROM test_results x
              WHERE x.user_id = u.id AND x.test_type = 'quiz'
              ORDER BY x.created_at DESC, x.id DESC LIMIT 1)                              AS quiz_latest,
            COUNT(CASE WHEN t.test_type = 'simulation' THEN 1 END)                        AS sim_attempts,
            MAX(CASE WHEN t.test_type = 'simulation' THEN ROUND(t.score * 100 / t.total) END) AS sim_best
        FROM users u
        LEFT JOIN test_results t ON t.user_id = u.id
        WHERE u.username LIKE ? OR u.email LIKE ?
        GROUP BY u.id
        ORDER BY u.created_at DESC, u.id DESC
        LIMIT ? OFFSET ?", 'ssii', [$like, $like, $limit, $offset]);
}

function admin_get_user(int $id): ?array
{
    $r = db_all('SELECT id, username, email, role, created_at, last_login_at, mfa_enabled FROM users WHERE id = ? LIMIT 1', 'i', [$id]);
    return $r[0] ?? null;
}

function admin_user_results(int $id): array
{
    return db_all('SELECT test_type, score, total, created_at FROM test_results
                   WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 200', 'i', [$id]);
}

/* ---------- small display helpers ---------- */
function pct($score, $total): int { return (int)round(((int)$score / max(1, (int)$total)) * 100); }

/** Coloured percentage badge; returns safe HTML. */
function score_badge($percent): string
{
    if ($percent === null || $percent === '') return '—';
    $p = (int)$percent;
    $class = $p >= 80 ? 'score-good' : ($p >= 60 ? 'score-mid' : 'score-low');
    return '<span class="score ' . $class . '">' . $p . '%</span>';
}

function admin_url(array $params): string
{
    return '?' . http_build_query(array_filter($params, fn($v) => $v !== '' && $v !== null));
}


/* ======================================================================
   Password reset by email
   ====================================================================== */

function password_errors(string $password, string $confirm): array
{
    $errors = [];
    if (strlen($password) < 8)       $errors[] = 'Password must be at least 8 characters.';
    elseif (strlen($password) > 72)  $errors[] = 'Password must be 72 characters or fewer.';
    if ($password !== $confirm)      $errors[] = 'Passwords do not match.';
    return $errors;
}

/** Always behaves the same from the outside, whether or not the email is registered. */
function request_password_reset(string $email): void
{
    $email = strtolower($email);
    $rows = db_all('SELECT id FROM users WHERE email = ? LIMIT 1', 's', [$email]);
    if (!$rows) return;
    $uid = (int)$rows[0]['id'];

    $recent = db_all('SELECT COUNT(*) AS n FROM password_resets WHERE user_id = ? AND created_at > (NOW() - INTERVAL 1 HOUR)', 'i', [$uid]);
    if ((int)$recent[0]['n'] >= 3) return;                 // at most 3 emails per hour per account

    $token = bin2hex(random_bytes(32));                    // only its hash is stored, so a database leak can't be used to reset accounts
    db_run('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 60 MINUTE))',
           'is', [$uid, hash('sha256', $token)]);

    try {
        $link = app_url() . '/index.php?page=reset&token=' . $token;
        send_mail($email, 'Reset your PhishWise password',
            "Hello,\n\nSomeone asked to reset the password for your PhishWise account.\n"
          . "Open this link within 60 minutes to choose a new one:\n\n$link\n\n"
          . "If you did not ask for this, ignore this email. Your password will not change.\n\nPhishWise");
        if (MAIL_TRANSPORT === 'log' && APP_DEBUG && is_local()) {
            flash('DEV MODE (no email was sent). Reset link: ' . $link, 'info');
        }
    } catch (Throwable $e) {
        error_log('[PhishWise] password reset email failed: ' . $e->getMessage());
    }
}

function find_valid_reset(string $token): ?array
{
    if (!preg_match('/^[a-f0-9]{64}$/', $token)) return null;
    $r = db_all('SELECT id, user_id FROM password_resets WHERE token_hash = ? AND used_at IS NULL AND expires_at > NOW() LIMIT 1',
                's', [hash('sha256', $token)]);
    return $r[0] ?? null;
}

/** Returns a list of error messages (empty = password changed). */
function reset_password(string $token, string $password, string $confirm): array
{
    $invalid = ['This reset link is invalid or has expired. Please request a new one.'];
    $r = find_valid_reset($token);
    if (!$r) return $invalid;
    $errors = password_errors($password, $confirm);
    if ($errors) return $errors;

    // The link works once: this UPDATE succeeds for only one request
    if (db_exec('UPDATE password_resets SET used_at = NOW() WHERE id = ? AND used_at IS NULL', 'i', [(int)$r['id']]) !== 1) {
        return $invalid;
    }
    $uid = (int)$r['user_id'];
    db_run('UPDATE users SET password_hash = ? WHERE id = ?', 'si', [password_hash($password, PASSWORD_DEFAULT), $uid]);
    db_run('UPDATE password_resets SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL', 'i', [$uid]);   // cancel other links

    try {
        $u = db_all('SELECT email FROM users WHERE id = ? LIMIT 1', 'i', [$uid]);
        if ($u) send_mail($u[0]['email'], 'Your PhishWise password was changed',
            "Hello,\n\nThe password for your PhishWise account was just changed.\n"
          . "If this was not you, reset it again right away and review your account.\n\nPhishWise");
    } catch (Throwable $e) {
        error_log('[PhishWise] password-changed notice failed: ' . $e->getMessage());
    }
    return [];
}
