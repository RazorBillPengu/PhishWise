<?php
// Completion certificates: earned with a best quiz score AND a best simulation score of CERT_PASS_PERCENT or more.

function best_scores(int $userId): array
{
    $out = ['quiz' => null, 'simulation' => null];
    $rows = db_all('SELECT test_type, MAX(ROUND(score * 100 / total)) AS best FROM test_results WHERE user_id = ? GROUP BY test_type',
                   'i', [$userId]);
    foreach ($rows as $r) $out[$r['test_type']] = (int)$r['best'];
    return $out;
}

function certificate_eligible(array $best): bool
{
    return ($best['quiz'] ?? -1) >= CERT_PASS_PERCENT && ($best['simulation'] ?? -1) >= CERT_PASS_PERCENT;
}

function get_certificate(int $userId): ?array
{
    $r = db_all('SELECT code, full_name, quiz_pct, sim_pct, issued_at FROM certificates WHERE user_id = ? LIMIT 1', 'i', [$userId]);
    return $r[0] ?? null;
}

function find_certificate_by_code(string $code): ?array
{
    $r = db_all('SELECT code, full_name, quiz_pct, sim_pct, issued_at FROM certificates WHERE code = ? LIMIT 1', 's', [$code]);
    return $r[0] ?? null;
}

function new_certificate_code(): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $parts = [];
    for ($p = 0; $p < 3; $p++) {
        $s = '';
        for ($i = 0; $i < 4; $i++) $s .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        $parts[] = $s;
    }
    return 'PW-' . implode('-', $parts);
}

/** Returns an error message, or null when the user now holds a certificate. */
function claim_certificate(int $userId, string $name): ?string
{
    if (get_certificate($userId) !== null) return null;
    if (!preg_match('/^[\p{L}\p{M}][\p{L}\p{M}\' .\-]{1,59}$/u', $name)) {
        return 'Please enter your name (2–60 letters; spaces, apostrophes, dots and hyphens are fine).';
    }
    $best = best_scores($userId);
    if (!certificate_eligible($best)) {
        return 'You need at least ' . CERT_PASS_PERCENT . '% on both the quiz and the simulation.';
    }
    for ($try = 0; $try < 5; $try++) {
        try {
            db_run('INSERT INTO certificates (user_id, code, full_name, quiz_pct, sim_pct) VALUES (?, ?, ?, ?, ?)',
                   'issii', [$userId, new_certificate_code(), $name, (int)$best['quiz'], (int)$best['simulation']]);
            return null;
        } catch (mysqli_sql_exception $ex) {
            if ((int)$ex->getCode() !== 1062) throw $ex;
            if (get_certificate($userId) !== null) return null;   // issued by a parallel request
        }
    }
    return 'Could not create the certificate. Please try again.';
}

function account_overview(int $userId): array
{
    $best = best_scores($userId);
    return [
        'best'     => $best,
        'eligible' => certificate_eligible($best),
        'cert'     => get_certificate($userId),
        'mfa'      => mfa_status($userId),
    ];
}
