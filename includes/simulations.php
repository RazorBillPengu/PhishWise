<?php
// The simulator's answer key lives here, on the server. The browser only gets the messages;
// it learns whether it was right (and why) after it submits each answer.

function sim_samples(): array
{
    static $s = null;
    if ($s === null) {
        $s = json_decode(file_get_contents(__DIR__ . '/simulations.json'), true, 512, JSON_THROW_ON_ERROR);
    }
    return $s;
}

function sim_index(): array
{
    $idx = [];
    foreach (sim_samples() as $s) $idx[$s['id']] = $s;
    return $idx;
}

/** Messages for the browser, without verdict, attack type, warning signs or explanation. */
function sim_public_data(): array
{
    $drop = array_flip(['verdict', 'type', 'flags', 'explanation']);
    return array_map(fn($s) => array_diff_key($s, $drop), sim_samples());
}

function sim_result_for(array $s, string $choice): array
{
    return [
        'id'          => $s['id'],
        'choice'      => $choice,
        'correct'     => $choice === $s['verdict'],
        'legit'       => $s['verdict'] === 'act',
        'type'        => $s['type'],
        'explanation' => $s['explanation'],
        'flags'       => $s['flags'],
    ];
}

function sim_reset(): void
{
    $_SESSION['sim_run'] = ['answers' => [], 'saved' => false];
}

/** What the page needs to resume a half-finished run (only questions already answered are revealed). */
function sim_progress(): array
{
    $run = $_SESSION['sim_run'] ?? ['answers' => [], 'saved' => false];
    $idx = sim_index();
    $results = [];
    foreach ($run['answers'] as $id => $choice) {
        if (isset($idx[$id])) $results[$id] = sim_result_for($idx[$id], $choice);
    }
    return ['results' => $results, 'total' => count($idx), 'saved' => (bool)$run['saved']];
}

/** Records the first answer for a message, grades it, and saves the run's score once everything is answered. */
function sim_answer(int $userId, string $id, string $choice): ?array
{
    $idx = sim_index();
    if (!isset($idx[$id]) || !in_array($choice, ['act', 'refuse'], true)) return null;
    if (!isset($_SESSION['sim_run']) || !is_array($_SESSION['sim_run'])) sim_reset();

    if (!isset($_SESSION['sim_run']['answers'][$id])) {
        $_SESSION['sim_run']['answers'][$id] = $choice;      // the first answer counts; it can't be changed
    }
    $answers = $_SESSION['sim_run']['answers'];

    $score = 0;
    foreach ($answers as $aid => $ch) {
        if (isset($idx[$aid]) && $idx[$aid]['verdict'] === $ch) $score++;
    }
    $total    = count($idx);
    $complete = count($answers) >= $total;
    if ($complete && empty($_SESSION['sim_run']['saved'])) {
        save_result($userId, 'simulation', $score, $total);
        $_SESSION['sim_run']['saved'] = true;
    }

    return [
        'ok'       => true,
        'result'   => sim_result_for($idx[$id], $answers[$id]),
        'answered' => count($answers),
        'total'    => $total,
        'score'    => $score,
        'complete' => $complete,
        'saved'    => (bool)$_SESSION['sim_run']['saved'],
    ];
}
