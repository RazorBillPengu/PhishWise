<?php
// Two-step sign-in with authenticator apps (TOTP, RFC 6238) plus one-time recovery codes.

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32_encode_bin(string $bin): string
{
    $bits = '';
    foreach (str_split($bin) as $ch) $bits .= str_pad(decbin(ord($ch)), 8, '0', STR_PAD_LEFT);
    $out = '';
    foreach (str_split($bits, 5) as $chunk) $out .= substr(B32, bindec(str_pad($chunk, 5, '0')), 1);
    return $out;
}

function base32_decode_bin(string $b32): string
{
    $b32 = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $b32));
    if ($b32 === '') return '';
    $bits = '';
    foreach (str_split($b32) as $ch) $bits .= str_pad(decbin(strpos(B32, $ch)), 5, '0', STR_PAD_LEFT);
    $bin = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) $bin .= chr(bindec($byte));
    }
    return $bin;
}

function totp_code(string $secretBin, int $step): string
{
    $hash   = hash_hmac('sha1', pack('J', $step), $secretBin, true);
    $offset = ord($hash[19]) & 0x0F;
    $bin = ((ord($hash[$offset]) & 0x7F) << 24)
         | ((ord($hash[$offset + 1]) & 0xFF) << 16)
         | ((ord($hash[$offset + 2]) & 0xFF) << 8)
         |  (ord($hash[$offset + 3]) & 0xFF);
    return str_pad((string)($bin % 1000000), 6, '0', STR_PAD_LEFT);
}

/** Returns the matching 30-second step (allowing +/-1 for clock drift), or null. $lastStep blocks replays. */
function totp_find_step(string $secretB32, string $code, ?int $lastStep = null): ?int
{
    $secretBin = base32_decode_bin($secretB32);
    if ($secretBin === '' || !preg_match('/^\d{6}$/', $code)) return null;
    $now = intdiv(time(), 30);
    for ($d = -1; $d <= 1; $d++) {
        $step = $now + $d;
        if (hash_equals(totp_code($secretBin, $step), $code) && ($lastStep === null || $step > $lastStep)) {
            return $step;
        }
    }
    return null;
}

function mfa_generate_secret(): string { return base32_encode_bin(random_bytes(20)); }

function mfa_uri(string $username, string $secret): string
{
    return 'otpauth://totp/' . rawurlencode('PhishWise:' . $username)
         . '?secret=' . $secret . '&issuer=PhishWise&algorithm=SHA1&digits=6&period=30';
}

/* ---- store the secret encrypted when APP_SECRET is set ---- */
function mfa_seal(string $plain): string
{
    if (APP_SECRET === '' || !function_exists('sodium_crypto_secretbox')) return 'plain:' . $plain;
    $key   = hash('sha256', APP_SECRET, true);
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return 'enc:' . base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, $key));
}

function mfa_unseal(string $stored): ?string
{
    if (strpos($stored, 'plain:') === 0) return substr($stored, 6);
    if (strpos($stored, 'enc:') === 0 && APP_SECRET !== '' && function_exists('sodium_crypto_secretbox_open')) {
        $raw = base64_decode(substr($stored, 4), true);
        $n   = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if ($raw === false || strlen($raw) <= $n) return null;
        $plain = sodium_crypto_secretbox_open(substr($raw, $n), substr($raw, 0, $n), hash('sha256', APP_SECRET, true));
        return $plain === false ? null : $plain;
    }
    return null;
}

/* ---- recovery codes ---- */
function mfa_make_recovery_codes(int $userId): array
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    db_run('DELETE FROM mfa_recovery_codes WHERE user_id = ?', 'i', [$userId]);
    $codes = [];
    for ($i = 0; $i < 8; $i++) {
        $raw = '';
        for ($j = 0; $j < 10; $j++) $raw .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        db_run('INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)', 'is', [$userId, hash('sha256', $raw)]);
        $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5);
    }
    return $codes;
}

/* ---- account settings ---- */
function mfa_status(int $userId): array
{
    $u = db_all('SELECT mfa_enabled FROM users WHERE id = ? LIMIT 1', 'i', [$userId]);
    $n = db_all('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL', 'i', [$userId]);
    return ['enabled' => !empty($u) && (int)$u[0]['mfa_enabled'] === 1, 'codes_left' => (int)$n[0]['n']];
}

function verify_user_password(int $userId, string $password): bool
{
    $r = db_all('SELECT password_hash FROM users WHERE id = ? LIMIT 1', 'i', [$userId]);
    return !empty($r) && $password !== '' && password_verify($password, $r[0]['password_hash']);
}

/** Confirms the first code from the app, switches two-step on and returns the recovery codes (or null if the code was wrong). */
function mfa_enable(int $userId, string $code): ?array
{
    $secret = $_SESSION['mfa_pending_secret'] ?? null;
    if (!is_string($secret)) return null;
    $step = totp_find_step($secret, preg_replace('/\s+/', '', $code));
    if ($step === null) return null;
    db_run('UPDATE users SET mfa_enabled = 1, mfa_secret = ?, mfa_last_step = ? WHERE id = ?', 'sii',
           [mfa_seal($secret), $step, $userId]);
    unset($_SESSION['mfa_pending_secret']);
    return mfa_make_recovery_codes($userId);
}

function mfa_disable(int $userId): void
{
    db_run('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_last_step = NULL WHERE id = ?', 'i', [$userId]);
    db_run('DELETE FROM mfa_recovery_codes WHERE user_id = ?', 'i', [$userId]);
}

/* ---- the extra step during sign-in ---- */
function mfa_pending(): bool
{
    $p = $_SESSION['mfa_pending'] ?? null;
    return is_array($p) && (time() - (int)$p['time']) <= 600;   // 10 minutes to finish signing in
}

/** Returns 'ok', 'fail' (try again) or 'locked' (start over). */
function mfa_verify_login(string $input): string
{
    $p = $_SESSION['mfa_pending'] ?? null;
    if (!mfa_pending()) { unset($_SESSION['mfa_pending']); return 'locked'; }

    $rows = db_all('SELECT id, username, role, mfa_secret, mfa_last_step FROM users WHERE id = ? AND mfa_enabled = 1 LIMIT 1',
                   'i', [(int)$p['user_id']]);
    if (!$rows) { unset($_SESSION['mfa_pending']); return 'locked'; }
    $u  = $rows[0];
    $id = (int)$u['id'];
    $ok = false;

    $digits = preg_replace('/\s+/', '', $input);
    if (preg_match('/^\d{6}$/', $digits)) {
        $secret = mfa_unseal((string)$u['mfa_secret']);
        if ($secret !== null) {
            $step = totp_find_step($secret, $digits, $u['mfa_last_step'] === null ? null : (int)$u['mfa_last_step']);
            if ($step !== null) {   // the WHERE clause makes a code usable only once, even with two simultaneous requests
                $ok = db_exec('UPDATE users SET mfa_last_step = ? WHERE id = ? AND (mfa_last_step IS NULL OR mfa_last_step < ?)',
                              'iii', [$step, $id, $step]) === 1;
            }
        }
    } else {
        $norm = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $input));
        if (strlen($norm) === 10) {
            $ok = db_exec('UPDATE mfa_recovery_codes SET used_at = NOW() WHERE user_id = ? AND code_hash = ? AND used_at IS NULL',
                          'is', [$id, hash('sha256', $norm)]) === 1;
        }
    }

    if ($ok) {
        unset($_SESSION['mfa_pending']);
        complete_login($u);
        return 'ok';
    }
    $p['attempts'] = (int)$p['attempts'] + 1;
    $_SESSION['mfa_pending'] = $p;
    if ($p['attempts'] >= 5) { unset($_SESSION['mfa_pending']); return 'locked'; }
    return 'fail';
}
