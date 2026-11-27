<?php
require __DIR__ . '/includes/db.php';
require __DIR__ . '/includes/auth.php';
require __DIR__ . '/includes/mail.php';
require __DIR__ . '/includes/mfa.php';
require __DIR__ . '/includes/simulations.php';
require __DIR__ . '/includes/certificates.php';

$questions = [
    [
        'question' => 'You receive an email claiming your account will be closed in 10 minutes unless you verify it through a link. What is the safest response?',
        'options' => [
            'Click quickly so the account is not closed',
            'Open the official app or type the known website address yourself',
            'Reply and ask the sender to confirm your password',
            'Forward it to friends to see if they received it too'
        ],
        'answer' => 1,
        'explanation' => 'Urgency is a common pressure tactic. Check through a trusted app or website you navigate to yourself, not through the message link.'
    ],
    [
        'question' => 'Which sender detail is the strongest warning sign?',
        'options' => [
            'A message you expected from a known contact',
            'A receipt for a purchase you just made',
            'A sender address with a misspelled version of a real company domain',
            'A newsletter you subscribed to'
        ],
        'answer' => 2,
        'explanation' => 'Look carefully at the full sender address. Attackers often use lookalike domains or small spelling changes.'
    ],
    [
        'question' => 'A delivery text asks for a small redelivery fee and links to an unfamiliar site. What should you do?',
        'options' => [
            'Pay the fee because it is a small amount',
            'Use the courier’s official app or website to check the delivery',
            'Enter your card details but not your name',
            'Open the link on a different device'
        ],
        'answer' => 1,
        'explanation' => 'Unexpected payment requests can be phishing. Verify delivery status through the courier’s official channel.'
    ],
    [
        'question' => 'A coworker messages you asking for a one-time login code “right now.” What is the safest action?',
        'options' => [
            'Send it if the profile photo looks familiar',
            'Share only the first half of the code',
            'Verify the request using a separate trusted channel and never share authentication codes',
            'Post the code in the team chat'
        ],
        'answer' => 2,
        'explanation' => 'One-time codes can let someone access your account. Do not share them; confirm unusual requests independently.'
    ],
    [
        'question' => 'Which practice best helps protect you from phishing?',
        'options' => [
            'Use the same password everywhere',
            'Trust messages that include your name',
            'Disable multi-factor authentication to avoid prompts',
            'Use unique passwords, enable multi-factor authentication, and verify unexpected requests'
        ],
        'answer' => 3,
        'explanation' => 'Unique passwords and multi-factor authentication reduce account risk. Independently verifying unusual requests adds another layer of protection.'
    ],
    [
        'question' => 'A website has a padlock icon in the browser. Does that prove the website is legitimate?',
        'options' => [
            'Yes, every secure connection belongs to a trusted company',
            'No. It indicates an encrypted connection, not that the site itself is trustworthy',
            'Yes, if the page has a company logo',
            'Only if the page asks you to sign in'
        ],
        'answer' => 1,
        'explanation' => 'HTTPS helps protect the connection, but phishing sites can also use HTTPS. Check the domain and reach the site through a trusted route.'
    ],
    [
        'question' => 'You clicked a suspicious link but did not enter any information. What should you do?',
        'options' => [
            'Close the page, avoid further interaction, and report the message according to your organization’s process',
            'Continue clicking to find out what it does',
            'Download any file offered so you can inspect it',
            'Reply to the sender to complain'
        ],
        'answer' => 0,
        'explanation' => 'Stop interacting with the page and report it. If a file downloaded or you notice unusual device behavior, contact your IT or security team.'
    ],
    [
        'question' => 'Which message is most suspicious?',
        'options' => [
            'A calendar invite you were expecting from a colleague',
            'A routine notification visible in the official app',
            'An unexpected attachment with a vague message such as “open this immediately”',
            'A receipt matching a purchase you made'
        ],
        'answer' => 2,
        'explanation' => 'Unexpected attachments and vague urgent instructions are warning signs. Confirm with the sender using a separate trusted channel.'
    ]
];

/* ---------- Routing and access control ---------- */
$allowedPages   = ['home', 'learn', 'simulator', 'quiz', 'results', 'login', 'register', 'forgot', 'reset', 'mfa',
                   'account', 'certificate', 'verify', 'admin', 'admin_user'];
$protectedPages = ['simulator', 'quiz', 'results', 'account', 'certificate'];      // need an account
$requested = $_GET['page'] ?? 'home';
$page = (is_string($requested) && in_array($requested, $allowedPages, true)) ? $requested : 'home';

if (in_array($page, $protectedPages, true)) require_login($page);
if (in_array($page, ['admin', 'admin_user'], true)) require_admin($page);   // admins only (403 for everyone else)
if (in_array($page, ['login', 'register', 'forgot', 'reset', 'mfa'], true) && is_logged_in()) redirect('home');
if ($page === 'mfa' && !mfa_pending()) redirect('login');                    // only reachable right after a correct password

$errors = [];
$old    = [];
$result = null;

/* ---------- Form handling ---------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $action = post_str('action');

    if ($action === 'logout') {
        logout_user();
        flash('You have been logged out.', 'success');
        redirect('login');
    }

    // Simulator: the server grades every answer and saves the final score itself
    if (($action === 'sim_answer' || $action === 'sim_reset') && $page === 'simulator') {
        header('Content-Type: application/json');
        if ($action === 'sim_reset') {
            sim_reset();
            echo json_encode(['ok' => true]);
            exit;
        }
        $res = sim_answer((int)$_SESSION['user_id'], post_str('id'), post_str('choice'));
        if ($res === null) {
            http_response_code(422);
            echo json_encode(['ok' => false]);
            exit;
        }
        echo json_encode($res);
        exit;
    }

    if ($action === 'register' && $page === 'register') {
        $old    = ['username' => post_str('username'), 'email' => post_str('email')];
        $errors = register_user($old['username'], $old['email'], post_raw('password'), post_raw('confirm'));
        if (!$errors) {
            flash('Account created! You can log in now.', 'success');
            redirect('login');
        }
    }

    if ($action === 'login' && $page === 'login') {
        $old = ['identifier' => post_str('identifier')];
        $status = login_user($old['identifier'], post_raw('password'));
        if ($status === 'ok')  redirect_after_login();
        if ($status === 'mfa') redirect('mfa');
        $errors = ['Invalid username/email or password.'];
    }

    if ($action === 'mfa_verify' && $page === 'mfa') {
        $res = mfa_verify_login(post_raw('code'));
        if ($res === 'ok') redirect_after_login();
        if ($res === 'locked') {
            flash('Too many incorrect codes, or the sign-in timed out. Please log in again.', 'error');
            redirect('login');
        }
        $errors = ['That code is not correct. Try again.'];
    }

    if ($action === 'forgot' && $page === 'forgot') {
        $old = ['email' => post_str('email')];
        if (strlen($old['email']) > 190 || filter_var($old['email'], FILTER_VALIDATE_EMAIL) === false) {
            $errors = ['Please enter a valid email address.'];
        } else {
            request_password_reset($old['email']);
            flash('If that email is registered, a reset link is on its way. It expires in 60 minutes.', 'success');
            redirect('login');
        }
    }

    if ($action === 'reset_password' && $page === 'reset') {
        $errors = reset_password(post_str('token'), post_raw('password'), post_raw('confirm'));
        if (!$errors) {
            flash('Password updated. You can log in now.', 'success');
            redirect('login');
        }
    }

    if ($page === 'account') {
        $uid = (int)$_SESSION['user_id'];
        switch ($action) {
            case 'mfa_begin':
                $_SESSION['mfa_pending_secret'] = mfa_generate_secret();
                redirect('account');
            case 'mfa_cancel':
                unset($_SESSION['mfa_pending_secret']);
                redirect('account');
            case 'mfa_enable':
                $codes = mfa_enable($uid, post_str('code'));
                if ($codes === null) {
                    flash('That code was not correct. Check your authenticator app and try again.', 'error');
                } else {
                    $_SESSION['new_codes'] = $codes;
                    flash('Two-step verification is now on.', 'success');
                }
                redirect('account');
            case 'mfa_disable':
                if (verify_user_password($uid, post_raw('password'))) {
                    mfa_disable($uid);
                    flash('Two-step verification is now off.', 'success');
                } else {
                    flash('Wrong password.', 'error');
                }
                redirect('account');
            case 'mfa_new_codes':
                if (verify_user_password($uid, post_raw('password')) && mfa_status($uid)['enabled']) {
                    $_SESSION['new_codes'] = mfa_make_recovery_codes($uid);
                    flash('New recovery codes created. The old ones no longer work.', 'success');
                } else {
                    flash('Wrong password.', 'error');
                }
                redirect('account');
            case 'claim_certificate':
                $err = claim_certificate($uid, post_str('full_name'));
                if ($err !== null) {
                    flash($err, 'error');
                    redirect('account');
                }
                redirect('certificate');
        }
    }

    if ($action === 'submit_quiz' && $page === 'quiz') {
        $answers = $_POST['answers'] ?? [];
        if (!is_array($answers)) $answers = [];
        $score = 0;
        $review = [];
        foreach ($questions as $i => $q) {
            $raw = $answers[(string)$i] ?? '';
            $selected = filter_var($raw, FILTER_VALIDATE_INT);
            $valid = $selected !== false && $selected >= 0 && $selected < count($q['options']);
            $correct = $valid && $selected === $q['answer'];
            if ($correct) $score++;
            $review[] = [
                'question' => $q['question'],
                'options' => $q['options'],
                'selected' => $valid ? $selected : null,
                'answer' => $q['answer'],
                'correct' => $correct,
                'explanation' => $q['explanation']
            ];
        }
        $_SESSION['last_result'] = ['score' => $score, 'total' => count($questions), 'review' => $review];
        try {
            save_result((int)$_SESSION['user_id'], 'quiz', $score, count($questions));
        } catch (Throwable $ex) {
            error_log('[PhishWise] could not save quiz result: ' . $ex->getMessage());
            flash('Your results are shown below, but this attempt could not be saved.', 'error');
        }
        redirect('results');
    }
}

if ($page === 'results') {
    $result = $_SESSION['last_result'] ?? null;
    if (!$result) redirect('quiz');
}

/* ---------- Admin data ---------- */
$adminStats = $adminUsers = $adminUser = $adminResults = null;
$adminTotal = 0; $adminQuery = ''; $adminPage = 1; $adminPages = 1; $perPage = 20;
if ($page === 'admin') {
    $adminQuery = (isset($_GET['q']) && is_string($_GET['q'])) ? mb_substr(trim($_GET['q']), 0, 100, 'UTF-8') : '';
    $adminPage  = max(1, (int)filter_var($_GET['p'] ?? 1, FILTER_VALIDATE_INT));
    $adminStats = admin_stats();
    $adminTotal = admin_user_count($adminQuery);
    $adminPages = max(1, (int)ceil($adminTotal / $perPage));
    $adminPage  = min($adminPage, $adminPages);
    $adminUsers = admin_users($adminQuery, $perPage, ($adminPage - 1) * $perPage);
}
if ($page === 'admin_user') {
    $uid = filter_var($_GET['id'] ?? '', FILTER_VALIDATE_INT);
    $adminUser = $uid ? admin_get_user($uid) : null;
    if (!$adminUser) {
        flash('User not found.', 'error');
        redirect('admin');
    }
    $adminResults = admin_user_results((int)$adminUser['id']);
    $adminCert    = get_certificate((int)$adminUser['id']);
}

/* ---------- Data for the account, certificate, verify and reset pages ---------- */
$account = $newCodes = $mfaSecret = $cert = $verifyResult = null;
$mfaUri = $verifyCode = $resetToken = $certVerifyUrl = '';
$verifyChecked = $resetValid = false;
if ($page === 'account') {
    $account   = account_overview((int)$_SESSION['user_id']);
    $newCodes  = $_SESSION['new_codes'] ?? null;               // shown once, then forgotten
    unset($_SESSION['new_codes']);
    $mfaSecret = $_SESSION['mfa_pending_secret'] ?? null;
    if (is_string($mfaSecret)) $mfaUri = mfa_uri($_SESSION['username'], $mfaSecret);
}
if ($page === 'certificate') {
    $cert = get_certificate((int)$_SESSION['user_id']);
    if (!$cert) {
        flash('You have not earned a certificate yet.', 'info');
        redirect('account');
    }
    $base = safe_app_url();
    $certVerifyUrl = $base !== '' ? $base . '/index.php?page=verify&code=' . $cert['code'] : '';
}
if ($page === 'verify') {
    $verifyCode = (isset($_GET['code']) && is_string($_GET['code'])) ? strtoupper(trim($_GET['code'])) : '';
    if ($verifyCode !== '') {
        $verifyChecked = true;
        $verifyResult  = preg_match('/^PW-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/', $verifyCode) ? find_certificate_by_code($verifyCode) : null;
    }
}
if ($page === 'reset') {
    $resetToken = (isset($_GET['token']) && is_string($_GET['token'])) ? $_GET['token'] : post_str('token');
    $resetValid = find_valid_reset($resetToken) !== null;
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="PhishWise is a safe, interactive phishing awareness training demo.">
    <title><?= $page === 'home' ? 'PhishWise | Security Awareness' : e(ucfirst($page)) . ' | PhishWise' ?></title>
    <link rel="stylesheet" href="assets/style.css">
    <script src="assets/app.js" defer></script>
</head>
<body>
<header class="topbar">
    <a class="brand" href="?page=home" aria-label="PhishWise home">
        <span class="brand-mark">P</span><span>PhishWise</span><span class="demo-pill">TRAINING DEMO</span>
    </a>
    <button class="menu-toggle" type="button" aria-expanded="false" aria-controls="main-nav">Menu</button>
    <nav id="main-nav" class="nav">
        <a class="<?= navActive($page, 'home') ?>" href="?page=home">Dashboard</a>
        <a class="<?= navActive($page, 'learn') ?>" href="?page=learn">Learn</a>
        <a class="<?= navActive($page, 'simulator') ?>" href="?page=simulator">Simulation</a>
        <a class="<?= navActive($page, 'quiz') ?>" href="?page=quiz">Quiz</a>
        <?php if (is_admin_session()): ?><a class="<?= navActive($page, 'admin') ?><?= $page === 'admin_user' ? ' active' : '' ?>" href="?page=admin">Admin</a><?php endif; ?>
        <?php if (is_logged_in()): ?>
            <a class="<?= navActive($page, 'account') ?>" href="?page=account">Account</a>
            <span class="nav-user"><?= e($_SESSION['username']) ?></span>
            <form class="nav-form" method="post" action="?page=home">
                <input type="hidden" name="action" value="logout">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <button class="nav-logout" type="submit">Log out</button>
            </form>
        <?php else: ?>
            <a class="<?= navActive($page, 'login') ?>" href="?page=login">Log in</a>
            <a class="nav-cta<?= navActive($page, 'register') ?>" href="?page=register">Sign up</a>
        <?php endif; ?>
    </nav>
</header>

<main class="container">
<?php foreach (pull_flash() as $f): ?>
    <div class="alert alert-<?= e(in_array($f['type'], ['success', 'error', 'info'], true) ? $f['type'] : 'info') ?>" role="status"><?= e($f['text']) ?></div>
<?php endforeach; ?>

<?php if ($page === 'home'): ?>
    <section class="hero">
        <div class="hero-copy">
            <div class="eyebrow"><span class="status-dot"></span> CYBERSECURITY AWARENESS</div>
            <h1>Pause. Check.<br><span>Stay protected.</span></h1>
            <p>Learn to spot phishing attempts before they reach your inbox. Explore safe examples, practice your instincts, and test your knowledge.</p>
            <div class="hero-actions">
                <a class="btn btn-primary" href="?page=simulator">Start simulation <span aria-hidden="true">→</span></a>
                <a class="btn btn-secondary" href="?page=learn">Explore learning</a>
            </div>
            <p class="safe-note"><span aria-hidden="true">✓</span> Safe demo — never reuse a real password from another site here.</p>
        </div>
        <div class="hero-visual">
            <div class="orbit orbit-one"></div><div class="orbit orbit-two"></div>
            <div class="shield"><span>✓</span></div>
            <div class="float-card card-alert"><span class="mini-icon warning">!</span><div><strong>Suspicious message</strong><small>Check before you click</small></div></div>
            <div class="float-card card-safe"><span class="mini-icon good">✓</span><div><strong>Think first</strong><small>Verify the source</small></div></div>
            <div class="visual-caption">Your first line of defense is awareness.</div>
        </div>
    </section>
    <section class="section">
        <div class="section-heading"><div><div class="eyebrow">YOUR TRAINING PATH</div><h2>Build safer online habits</h2></div><p>Short lessons. Practical examples. Instant feedback.</p></div>
        <div class="feature-grid">
            <a class="feature-card" href="?page=learn"><span class="feature-icon purple">⌕</span><span class="card-number">01 / LEARN</span><h3>Know the warning signs</h3><p>Understand suspicious links, spoofed senders, urgency, and unexpected attachments.</p><span class="card-link">Explore the basics ↗</span></a>
            <a class="feature-card" href="?page=simulator"><span class="feature-icon orange">✉</span><span class="card-number">02 / PRACTICE</span><h3>Inspect sample messages</h3><p>Review fictional messages and decide whether they are suspicious or legitimate.</p><span class="card-link">Open simulation ↗</span></a>
            <a class="feature-card" href="?page=quiz"><span class="feature-icon green">✓</span><span class="card-number">03 / TEST</span><h3>Check your knowledge</h3><p>Answer a short quiz and get explanations to strengthen your skills.</p><span class="card-link">Take the quiz ↗</span></a>
        </div>
    </section>
    <section class="bottom-banner"><div><div class="eyebrow">REMEMBER</div><h2>When in doubt, verify through another channel.</h2><p>Don't use contact details or links supplied in a suspicious message.</p></div><a class="btn btn-light" href="?page=learn">Review safety tips →</a></section>

<?php elseif ($page === 'admin'): ?>
    <section class="page-heading"><div class="eyebrow">ADMIN ONLY</div><h1>Admin dashboard</h1><p>Every registered user and their recorded test scores.</p></section>
    <div class="stat-grid">
        <div class="stat-card"><span>Registered users</span><strong><?= (int)$adminStats['users'] ?></strong></div>
        <div class="stat-card"><span>Quiz attempts</span><strong><?= (int)$adminStats['quiz_attempts'] ?></strong><small><?= (int)$adminStats['quiz_takers'] ?> people</small></div>
        <div class="stat-card"><span>Average quiz score</span><strong><?= $adminStats['quiz_avg'] === null ? '—' : e((int)$adminStats['quiz_avg']) . '%' ?></strong></div>
        <div class="stat-card"><span>Certificates issued</span><strong><?= (int)$adminStats['certs'] ?></strong></div>
        <div class="stat-card"><span>Simulations finished</span><strong><?= (int)$adminStats['sim_attempts'] ?></strong><small>Avg <?= $adminStats['sim_avg'] === null ? '—' : e((int)$adminStats['sim_avg']) . '%' ?></small></div>
    </div>
    <form class="admin-search" method="get" action="index.php">
        <input type="hidden" name="page" value="admin">
        <input type="search" name="q" maxlength="100" placeholder="Search by username or email" value="<?= e($adminQuery) ?>" aria-label="Search users">
        <button class="btn btn-primary btn-sm" type="submit">Search</button>
        <?php if ($adminQuery !== ''): ?><a class="btn btn-secondary btn-sm" href="?page=admin">Clear</a><?php endif; ?>
    </form>
    <?php if (!$adminUsers): ?>
        <div class="notice">No users match your search.</div>
    <?php else: ?>
    <div class="table-wrap"><table class="data-table">
        <thead><tr><th>User</th><th>Email</th><th>Role</th><th>Quiz attempts</th><th>Best quiz</th><th>Latest quiz</th><th>Simulations</th><th>Best sim</th><th>Last login</th><th>Joined</th></tr></thead>
        <tbody>
        <?php foreach ($adminUsers as $u): ?>
            <tr>
                <td><a class="table-link" href="?page=admin_user&amp;id=<?= (int)$u['id'] ?>"><?= e($u['username']) ?></a></td>
                <td><?= e($u['email']) ?></td>
                <td><span class="badge <?= $u['role'] === 'admin' ? 'badge-admin' : '' ?>"><?= e($u['role']) ?></span></td>
                <td><?= (int)$u['quiz_attempts'] ?></td>
                <td><?= score_badge($u['quiz_best']) ?></td>
                <td><?= $u['quiz_latest'] === null ? '—' : e($u['quiz_latest']) ?></td>
                <td><?= (int)$u['sim_attempts'] ?></td>
                <td><?= score_badge($u['sim_best']) ?></td>
                <td><?= e($u['last_login_at'] ?? 'Never') ?></td>
                <td><?= e($u['created_at']) ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <div class="pager">
        <span>Page <?= (int)$adminPage ?> of <?= (int)$adminPages ?> · <?= (int)$adminTotal ?> user<?= $adminTotal === 1 ? '' : 's' ?></span>
        <span class="pager-links">
            <?php if ($adminPage > 1): ?><a class="btn btn-secondary btn-sm" href="<?= e(admin_url(['page' => 'admin', 'q' => $adminQuery, 'p' => $adminPage - 1])) ?>">← Previous</a><?php endif; ?>
            <?php if ($adminPage < $adminPages): ?><a class="btn btn-secondary btn-sm" href="<?= e(admin_url(['page' => 'admin', 'q' => $adminQuery, 'p' => $adminPage + 1])) ?>">Next →</a><?php endif; ?>
        </span>
    </div>
    <?php endif; ?>

<?php elseif ($page === 'admin_user' && $adminUser): ?>
    <section class="page-heading"><div class="eyebrow"><a href="?page=admin">← ALL USERS</a></div><h1><?= e($adminUser['username']) ?></h1><p><?= e($adminUser['email']) ?> · <span class="badge <?= $adminUser['role'] === 'admin' ? 'badge-admin' : '' ?>"><?= e($adminUser['role']) ?></span></p></section>
    <div class="stat-grid">
        <div class="stat-card"><span>Joined</span><strong class="stat-small"><?= e($adminUser['created_at']) ?></strong></div>
        <div class="stat-card"><span>Last login</span><strong class="stat-small"><?= e($adminUser['last_login_at'] ?? 'Never') ?></strong></div>
        <div class="stat-card"><span>Recorded results</span><strong><?= count($adminResults) ?></strong></div>
        <div class="stat-card"><span>Two-step sign-in</span><strong class="stat-small"><?= (int)$adminUser['mfa_enabled'] === 1 ? 'On' : 'Off' ?></strong></div>
        <div class="stat-card"><span>Certificate</span><strong class="stat-small"><?= $adminCert ? e($adminCert['code']) : 'Not earned' ?></strong></div>
    </div>
    <?php if (!$adminResults): ?>
        <div class="notice">This user has not recorded any quiz or simulation results yet.</div>
    <?php else: ?>
    <div class="table-wrap"><table class="data-table">
        <thead><tr><th>Test</th><th>Score</th><th>Percent</th><th>Date (server time)</th></tr></thead>
        <tbody>
        <?php foreach ($adminResults as $r): ?>
            <tr>
                <td><?= $r['test_type'] === 'quiz' ? 'Quiz' : 'Simulation' ?></td>
                <td><?= (int)$r['score'] ?> / <?= (int)$r['total'] ?></td>
                <td><?= score_badge(pct($r['score'], $r['total'])) ?></td>
                <td><?= e($r['created_at']) ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php endif; ?>

<?php elseif ($page === 'forgot'): ?>
    <section class="form-card">
        <div class="eyebrow">ACCOUNT RECOVERY</div>
        <h1>Forgot your password?</h1>
        <p class="form-lead">Enter your account email and we will send you a link to choose a new password.</p>
        <?php if ($errors): ?><div class="alert alert-error" role="alert"><ul><?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
        <form method="post" action="?page=forgot" novalidate>
            <input type="hidden" name="action" value="forgot">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <div class="field"><label for="email">Email</label><input id="email" name="email" type="email" maxlength="190" required autofocus autocomplete="email" value="<?= e($old['email'] ?? '') ?>"></div>
            <button class="btn btn-primary" type="submit">Send reset link →</button>
        </form>
        <p class="form-alt"><a href="?page=login">Back to log in</a></p>
    </section>

<?php elseif ($page === 'reset'): ?>
    <section class="form-card">
        <div class="eyebrow">ACCOUNT RECOVERY</div>
        <h1>Choose a new password</h1>
        <?php if (!$resetValid): ?>
            <div class="alert alert-error" role="alert">This reset link is invalid or has expired.</div>
            <p class="form-alt"><a href="?page=forgot">Request a new link</a></p>
        <?php else: ?>
            <?php if ($errors): ?><div class="alert alert-error" role="alert"><ul><?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
            <form method="post" action="?page=reset" novalidate>
                <input type="hidden" name="action" value="reset_password">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="token" value="<?= e($resetToken) ?>">
                <div class="field"><label for="password">New password</label><input id="password" name="password" type="password" maxlength="72" required autofocus autocomplete="new-password"><small>At least 8 characters.</small></div>
                <div class="field"><label for="confirm">Confirm new password</label><input id="confirm" name="confirm" type="password" maxlength="72" required autocomplete="new-password"></div>
                <button class="btn btn-primary" type="submit">Update password →</button>
            </form>
        <?php endif; ?>
    </section>

<?php elseif ($page === 'mfa'): ?>
    <section class="form-card">
        <div class="eyebrow">TWO-STEP VERIFICATION</div>
        <h1>Enter your code</h1>
        <p class="form-lead">Open your authenticator app and type the 6-digit code for PhishWise. No phone? Use one of your recovery codes.</p>
        <?php if ($errors): ?><div class="alert alert-error" role="alert"><ul><?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
        <form method="post" action="?page=mfa" novalidate>
            <input type="hidden" name="action" value="mfa_verify">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <div class="field"><label for="code">6-digit code or recovery code</label><input id="code" name="code" type="text" maxlength="20" required autofocus autocomplete="one-time-code" inputmode="text"></div>
            <button class="btn btn-primary" type="submit">Verify →</button>
        </form>
        <p class="form-alt"><a href="?page=login">Cancel and start over</a></p>
    </section>

<?php elseif ($page === 'account' && $account): ?>
    <section class="page-heading"><div class="eyebrow">YOUR ACCOUNT</div><h1>Progress and security</h1><p>Signed in as <?= e($_SESSION['username']) ?>.</p></section>

    <section class="content-panel">
        <div class="eyebrow">YOUR PROGRESS</div>
        <h2>Completion certificate</h2>
        <div class="progress-rows">
            <div class="progress-row"><span>Quiz, best score</span><?= score_badge($account['best']['quiz']) ?></div>
            <div class="progress-row"><span>Simulation, best score</span><?= score_badge($account['best']['simulation']) ?></div>
        </div>
        <p class="muted">Score at least <?= (int)CERT_PASS_PERCENT ?>% on both to earn your certificate. Simulation scores are graded by the server.</p>
        <?php if ($account['cert']): ?>
            <p class="cert-status">✓ Certificate issued <?= e(date('F j, Y', strtotime($account['cert']['issued_at']))) ?> · ID <?= e($account['cert']['code']) ?></p>
            <a class="btn btn-primary" href="?page=certificate">View certificate →</a>
        <?php elseif ($account['eligible']): ?>
            <form class="inline-form" method="post" action="?page=account" novalidate>
                <input type="hidden" name="action" value="claim_certificate">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <div class="field"><label for="full_name">Name to print on the certificate</label><input id="full_name" name="full_name" type="text" maxlength="60" required autocomplete="name"></div>
                <button class="btn btn-primary" type="submit">Claim my certificate →</button>
            </form>
        <?php else: ?>
            <div class="hero-actions"><a class="btn btn-secondary" href="?page=simulator">Go to simulation</a><a class="btn btn-secondary" href="?page=quiz">Take the quiz</a></div>
        <?php endif; ?>
    </section>

    <section class="content-panel">
        <div class="eyebrow">TWO-STEP VERIFICATION</div>
        <h2>Authenticator app sign-in</h2>
        <?php if ($newCodes): ?>
            <div class="alert alert-success"><strong>Save your recovery codes now.</strong> Each code works once if you lose your phone. They will not be shown again.</div>
            <div class="recovery-grid"><?php foreach ($newCodes as $c): ?><code><?= e($c) ?></code><?php endforeach; ?></div>
        <?php endif; ?>

        <?php if ($account['mfa']['enabled']): ?>
            <p class="cert-status">✓ Two-step verification is on · <?= (int)$account['mfa']['codes_left'] ?> recovery code<?= $account['mfa']['codes_left'] === 1 ? '' : 's' ?> left</p>
            <div class="two-forms">
                <form class="inline-form" method="post" action="?page=account" novalidate>
                    <input type="hidden" name="action" value="mfa_new_codes">
                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                    <div class="field"><label for="pw_codes">Password</label><input id="pw_codes" name="password" type="password" maxlength="1024" required autocomplete="current-password"></div>
                    <button class="btn btn-secondary" type="submit">Create new recovery codes</button>
                </form>
                <form class="inline-form" method="post" action="?page=account" novalidate>
                    <input type="hidden" name="action" value="mfa_disable">
                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                    <div class="field"><label for="pw_off">Password</label><input id="pw_off" name="password" type="password" maxlength="1024" required autocomplete="current-password"></div>
                    <button class="btn btn-danger-outline" type="submit">Turn off two-step verification</button>
                </form>
            </div>
        <?php elseif (is_string($mfaSecret)): ?>
            <ol class="setup-steps">
                <li>Install an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password and others all work).</li>
                <li>In the app, add an account and choose <strong>enter a setup key</strong>. Use this key:
                    <code class="secret-key"><?= e(trim(chunk_split($mfaSecret, 4, ' '))) ?></code></li>
                <li>Type the 6-digit code the app shows to finish.</li>
            </ol>
            <div class="field uri-field"><label for="otp_uri">Or paste this setup link into an app that accepts links</label><input id="otp_uri" type="text" readonly value="<?= e($mfaUri) ?>"></div>
            <form class="inline-form" method="post" action="?page=account" novalidate>
                <input type="hidden" name="action" value="mfa_enable">
                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                <div class="field"><label for="code">6-digit code</label><input id="code" name="code" type="text" maxlength="7" required autocomplete="one-time-code" inputmode="numeric"></div>
                <button class="btn btn-primary" type="submit">Turn on →</button>
            </form>
            <form method="post" action="?page=account"><input type="hidden" name="action" value="mfa_cancel"><input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>"><button class="btn btn-secondary btn-sm" type="submit">Cancel setup</button></form>
        <?php else: ?>
            <p class="muted">Add a second step to sign-in: after your password you will enter a 6-digit code from an app on your phone, so a stolen password alone is not enough.</p>
            <form method="post" action="?page=account"><input type="hidden" name="action" value="mfa_begin"><input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>"><button class="btn btn-primary" type="submit">Set up two-step verification →</button></form>
        <?php endif; ?>
    </section>

<?php elseif ($page === 'certificate' && $cert): ?>
    <div class="cert-actions"><button class="btn btn-primary" type="button" data-print>Print or save as PDF</button><a class="btn btn-secondary" href="?page=account">← Back to account</a></div>
    <article class="certificate">
        <div class="cert-brand">PHISHWISE</div>
        <h1>Certificate of Completion</h1>
        <p class="cert-line">This certifies that</p>
        <div class="cert-name"><?= e($cert['full_name']) ?></div>
        <p class="cert-line">has completed the PhishWise phishing awareness training, passing both the knowledge quiz and the attack simulation.</p>
        <div class="cert-scores">
            <div><strong><?= (int)$cert['quiz_pct'] ?>%</strong><span>Quiz</span></div>
            <div><strong><?= (int)$cert['sim_pct'] ?>%</strong><span>Simulation</span></div>
        </div>
        <div class="cert-meta">
            <div><span>Issued</span><strong><?= e(date('F j, Y', strtotime($cert['issued_at']))) ?></strong></div>
            <div><span>Certificate ID</span><strong><?= e($cert['code']) ?></strong></div>
        </div>
        <p class="cert-verify">Verify this certificate at <?= $certVerifyUrl !== '' ? e($certVerifyUrl) : 'the PhishWise website (Verify page) using the ID above' ?></p>
    </article>

<?php elseif ($page === 'verify'): ?>
    <section class="form-card">
        <div class="eyebrow">CERTIFICATE CHECK</div>
        <h1>Verify a certificate</h1>
        <form method="get" action="index.php" novalidate>
            <input type="hidden" name="page" value="verify">
            <div class="field"><label for="vcode">Certificate ID</label><input id="vcode" name="code" type="text" maxlength="20" placeholder="PW-XXXX-XXXX-XXXX" value="<?= e($verifyCode) ?>" required></div>
            <button class="btn btn-primary" type="submit">Check →</button>
        </form>
        <?php if ($verifyChecked && $verifyResult): ?>
            <div class="alert alert-success" role="status"><strong>Valid certificate.</strong><br><?= e($verifyResult['full_name']) ?> completed the PhishWise training on <?= e(date('F j, Y', strtotime($verifyResult['issued_at']))) ?> (quiz <?= (int)$verifyResult['quiz_pct'] ?>%, simulation <?= (int)$verifyResult['sim_pct'] ?>%).</div>
        <?php elseif ($verifyChecked): ?>
            <div class="alert alert-error" role="alert">No certificate was found with that ID.</div>
        <?php endif; ?>
    </section>

<?php elseif ($page === 'login'): ?>
    <section class="form-card">
        <div class="eyebrow">WELCOME BACK</div>
        <h1>Log in</h1>
        <?php if ($errors): ?><div class="alert alert-error" role="alert"><ul><?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
        <form method="post" action="?page=login" novalidate>
            <input type="hidden" name="action" value="login">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <div class="field"><label for="identifier">Username or email</label><input id="identifier" name="identifier" type="text" maxlength="190" required autofocus autocomplete="username" value="<?= e($old['identifier'] ?? '') ?>"></div>
            <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" maxlength="1024" required autocomplete="current-password"></div>
            <button class="btn btn-primary" type="submit">Log in →</button>
        </form>
        <p class="form-alt"><a href="?page=forgot">Forgot your password?</a></p>
        <p class="form-alt">No account yet? <a href="?page=register">Sign up</a></p>
    </section>

<?php elseif ($page === 'register'): ?>
    <section class="form-card">
        <div class="eyebrow">JOIN PHISHWISE</div>
        <h1>Create your account</h1>
        <?php if ($errors): ?><div class="alert alert-error" role="alert"><ul><?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
        <form method="post" action="?page=register" novalidate>
            <input type="hidden" name="action" value="register">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
            <div class="field"><label for="username">Username</label><input id="username" name="username" type="text" maxlength="30" required autocomplete="username" value="<?= e($old['username'] ?? '') ?>"><small>3–30 letters, numbers, or underscores.</small></div>
            <div class="field"><label for="email">Email</label><input id="email" name="email" type="email" maxlength="190" required autocomplete="email" value="<?= e($old['email'] ?? '') ?>"></div>
            <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" maxlength="72" required autocomplete="new-password"><small>At least 8 characters. Don't reuse a password from another site.</small></div>
            <div class="field"><label for="confirm">Confirm password</label><input id="confirm" name="confirm" type="password" maxlength="72" required autocomplete="new-password"></div>
            <button class="btn btn-primary" type="submit">Create account →</button>
        </form>
        <p class="form-alt">Already registered? <a href="?page=login">Log in</a></p>
    </section>

<?php elseif ($page === 'learn'): ?>
    <section class="page-heading"><div class="eyebrow">THE ESSENTIALS</div><h1>Learn to recognize phishing.</h1><p>Phishing is a social engineering attack that tries to trick people into revealing information, opening harmful files, or taking unsafe actions.</p></section>
    <section class="lesson-grid">
        <article class="lesson-card"><span class="lesson-icon red">!</span><h2>Pressure and urgency</h2><p>Messages may threaten account closure, claim an urgent payment is due, or demand immediate action.</p><div class="example"><strong>Watch for:</strong> “Act now or lose access!”</div></article>
        <article class="lesson-card"><span class="lesson-icon purple">↗</span><h2>Lookalike links</h2><p>Attackers may use misspelled domains or link text that hides the real destination. Check the full domain before proceeding.</p><div class="example"><strong>Watch for:</strong> unfamiliar or subtly altered web addresses.</div></article>
        <article class="lesson-card"><span class="lesson-icon orange">@</span><h2>Unexpected senders</h2><p>Display names can be misleading. Inspect the full email address and be cautious of unexpected requests from familiar contacts.</p><div class="example"><strong>Watch for:</strong> a sender address that does not match the claimed organization.</div></article>
        <article class="lesson-card"><span class="lesson-icon blue">▣</span><h2>Attachments and requests</h2><p>Unexpected files, payment requests, password prompts, and requests for one-time codes deserve extra scrutiny.</p><div class="example"><strong>Watch for:</strong> unexpected attachments or requests for secrets.</div></article>
    </section>
    <section class="content-panel"><div class="eyebrow">A SIMPLE CHECKLIST</div><h2>Before you click</h2><ul class="check-list"><li><span>01</span><div><strong>Pause</strong><p>Don't let a countdown or threat rush your decision.</p></div></li><li><span>02</span><div><strong>Inspect</strong><p>Check the sender, domain, message context, and unexpected attachments.</p></div></li><li><span>03</span><div><strong>Verify independently</strong><p>Use a known website, official app, or a trusted contact method.</p></div></li><li><span>04</span><div><strong>Report</strong><p>Follow your school or organization's process for reporting suspicious messages.</p></div></li></ul><a class="btn btn-primary" href="?page=simulator">Practice with examples →</a></section>

<?php elseif ($page === 'simulator'): ?>
    <section class="page-heading"><div class="eyebrow">SAFE PRACTICE ENVIRONMENT</div><h1>Would you trust this message?</h1><p>Practice spotting the main types of phishing across email, text messages, phone calls, social media, QR codes and fake websites. Some samples are genuine, so judge each one in context.</p><div class="notice"><strong>Simulation only:</strong> All examples are fictional. Nothing here opens external links, calls numbers or asks for personal data.</div></section>
    <script type="application/json" id="sim-data"><?= json_encode(['samples' => sim_public_data(), 'progress' => sim_progress()], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?></script>
    <div class="sim-toolbar" data-csrf="<?= e(csrf_token()) ?>">
        <div id="sim-filters" class="chip-row" role="group" aria-label="Filter by channel"></div>
        <div class="sim-stats"><span id="sim-stats-text" aria-live="polite"></span><button id="sim-reset" class="btn btn-secondary btn-sm" type="button">Restart</button></div>
    </div>
    <div class="sim-layout">
        <aside class="inbox-panel"><div class="inbox-title"><span class="inbox-symbol">✉</span><div><strong>Practice inbox</strong><small>Training examples</small></div></div><div id="inbox-count" class="inbox-count"></div><div id="inbox-list" class="inbox-list"></div></aside>
        <section class="message-panel">
            <div class="message-top"><span id="channel-label" class="mail-label">SAMPLE</span><span class="fictional-tag">Fictional content</span></div>
            <div id="message-content" class="message-content"></div>
            <div class="decision-area"><h3>What would you do?</h3><p>Make a choice in this safe, fictional phishing exercise.</p><div class="decision-buttons"><button class="btn btn-danger-outline" type="button" data-decision="act">↗ Click the link</button><button class="btn btn-success-outline" type="button" data-decision="refuse">✓ Ignore / delete</button></div><div id="feedback" class="feedback-box" aria-live="polite" hidden></div><button id="next-message" class="btn btn-primary next-btn" type="button" hidden>Next sample →</button></div>
        </section>
    </div>
    <section class="bottom-banner compact-banner"><div><div class="eyebrow">READY FOR A CHALLENGE?</div><h2>Test what you've learned.</h2><p>Take the quiz to check your phishing awareness.</p></div><a class="btn btn-light" href="?page=quiz">Start quiz →</a></section>

<?php elseif ($page === 'quiz'): ?>
    <section class="page-heading"><div class="eyebrow">KNOWLEDGE CHECK</div><h1>Phishing awareness quiz</h1><p>Answer these 8 questions. Choose the safest response for each situation. Your score and explanations will appear when you submit.</p><div class="notice">Your answers are processed by this training page to calculate your score. Do not enter passwords or personal information.</div></section>
    <form class="quiz-form" method="post" action="?page=quiz">
        <input type="hidden" name="action" value="submit_quiz">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
        <?php foreach ($questions as $i => $q): ?>
        <fieldset class="question-card">
            <legend><span class="question-number"><?= e(str_pad((string)($i + 1), 2, '0', STR_PAD_LEFT)) ?></span><?= e($q['question']) ?></legend>
            <div class="options-list">
            <?php foreach ($q['options'] as $j => $option): ?>
                <label class="quiz-option"><input type="radio" name="answers[<?= (int)$i ?>]" value="<?= (int)$j ?>" required><span class="option-letter"><?= e(chr(65 + $j)) ?></span><span><?= e($option) ?></span></label>
            <?php endforeach; ?>
            </div>
        </fieldset>
        <?php endforeach; ?>
        <div class="quiz-submit"><p>Make your best choice for every question before submitting.</p><button class="btn btn-primary" type="submit">Submit answers →</button></div>
    </form>

<?php elseif ($page === 'results' && $result): ?>
    <?php $percent = (int)round(($result['score'] / max(1, $result['total'])) * 100); ?>
    <section class="results-hero"><div class="eyebrow">QUIZ COMPLETE</div><div class="score-ring"><div><strong><?= $percent ?>%</strong><span><?= (int)$result['score'] ?> of <?= (int)$result['total'] ?> correct</span></div></div><h1><?= $percent >= 80 ? 'Great awareness!' : ($percent >= 60 ? 'Good start — keep practicing.' : 'Keep learning and try again.') ?></h1><p><?= $percent >= 80 ? 'You identified most of the warning signs. Keep verifying unexpected requests.' : 'Review the explanations below, then retake the quiz to build confidence.' ?></p><div class="hero-actions centered"><a class="btn btn-primary" href="?page=quiz">Retake quiz</a><a class="btn btn-secondary" href="?page=learn">Review lessons</a></div></section>
    <section class="section"><div class="section-heading"><div><div class="eyebrow">ANSWER REVIEW</div><h2>Learn from every answer</h2></div></div>
        <div class="review-list">
        <?php foreach ($result['review'] as $i => $r): ?>
            <article class="review-card <?= $r['correct'] ? 'review-correct' : 'review-incorrect' ?>">
                <div class="review-status"><?= $r['correct'] ? '✓ Correct' : '↻ Review this' ?> <span>QUESTION <?= $i + 1 ?></span></div>
                <h3><?= e($r['question']) ?></h3>
                <p class="answer-line"><strong>Best answer:</strong> <?= e($r['options'][$r['answer']]) ?></p>
                <?php if ($r['selected'] !== null && !$r['correct']): ?><p class="answer-line muted"><strong>Your answer:</strong> <?= e($r['options'][$r['selected']]) ?></p><?php elseif ($r['selected'] === null): ?><p class="answer-line muted"><strong>Your answer:</strong> No answer selected.</p><?php endif; ?>
                <p class="explanation"><?= e($r['explanation']) ?></p>
            </article>
        <?php endforeach; ?>
        </div>
    </section>
<?php endif; ?>
</main>
<footer class="footer"><div class="footer-brand"><span class="brand-mark small-mark">P</span><strong>PhishWise</strong></div><p>Cybersecurity awareness training demo</p><p class="footer-disclaimer">For education only. Example messages are fictional and use reserved .example domains.</p></footer>
</body>
</html>
