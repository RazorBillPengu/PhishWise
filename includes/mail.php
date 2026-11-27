<?php
// Sending email: log (testing), PHP mail(), or SMTP. No external libraries needed.

/** Public address of the site, used in emailed links. Never taken from the request on a live host. */
function app_url(): string
{
    if (APP_URL !== '') return rtrim(APP_URL, '/');
    if (is_local()) {
        $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
        $host  = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
        if (!preg_match('/^[A-Za-z0-9.\-:\[\]]+$/', $host)) $host = 'localhost';
        $dir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? ''))), '/');
        return ($https ? 'https' : 'http') . '://' . $host . $dir;
    }
    throw new RuntimeException('APP_URL is not set in includes/config.local.php, so links in emails cannot be built safely.');
}

function safe_app_url(): string
{
    try { return app_url(); } catch (Throwable $e) { return ''; }
}

function send_mail(string $to, string $subject, string $body): void
{
    $clean   = fn(string $s): string => trim(str_replace(["\r", "\n"], ' ', $s)); // blocks header injection
    $to      = $clean($to);
    $subject = $clean($subject);
    if (filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
        throw new InvalidArgumentException('Invalid recipient address.');
    }

    switch (MAIL_TRANSPORT) {
        case 'smtp':
            smtp_send($to, $subject, $body);
            break;
        case 'mail':
            $headers = 'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . ">\r\n"
                     . "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n";
            if (!mail($to, '=?UTF-8?B?' . base64_encode($subject) . '?=', $body, $headers)) {
                throw new RuntimeException('PHP mail() reported a failure.');
            }
            break;
        default: // 'log': nothing is sent, the message is written to the PHP error log
            error_log('[PhishWise mail NOT SENT, MAIL_TRANSPORT=log] To: ' . $to . ' | Subject: ' . $subject . ' | ' . str_replace("\n", ' ', $body));
    }
}

function smtp_send(string $to, string $subject, string $body): void
{
    $secure = SMTP_SECURE;
    $remote = ($secure === 'ssl' ? 'ssl://' : 'tcp://') . SMTP_HOST . ':' . SMTP_PORT;
    $fp = @stream_socket_client($remote, $errno, $errstr, 15);
    if (!$fp) throw new RuntimeException("SMTP connection failed: $errstr ($errno)");
    stream_set_timeout($fp, 15);

    $read = function () use ($fp): string {
        $data = '';
        while (($line = fgets($fp, 515)) !== false) {
            $data .= $line;
            if (strlen($line) < 4 || $line[3] === ' ') break;
        }
        return $data;
    };
    $send = function (string $line, array $okCodes) use ($fp, $read): string {
        fwrite($fp, $line . "\r\n");
        $reply = $read();
        if (!in_array((int)substr($reply, 0, 3), $okCodes, true)) {
            throw new RuntimeException('SMTP error: ' . trim($reply));
        }
        return $reply;
    };

    try {
        $banner = $read();
        if ((int)substr($banner, 0, 3) !== 220) throw new RuntimeException('SMTP error: ' . trim($banner));
        $ehlo = preg_match('/@([A-Za-z0-9.-]+)$/', MAIL_FROM, $m) ? $m[1] : 'localhost';
        $send('EHLO ' . $ehlo, [250]);
        if ($secure === 'tls') {
            $send('STARTTLS', [220]);
            if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                throw new RuntimeException('Could not start TLS with the mail server.');
            }
            $send('EHLO ' . $ehlo, [250]);
        }
        if (SMTP_USER !== '') {
            $send('AUTH LOGIN', [334]);
            $send(base64_encode(SMTP_USER), [334]);
            $send(base64_encode(SMTP_PASS), [235]);
        }
        $send('MAIL FROM:<' . MAIL_FROM . '>', [250]);
        $send('RCPT TO:<' . $to . '>', [250, 251]);
        $send('DATA', [354]);

        $headers = 'Date: ' . date('r') . "\r\n"
                 . 'From: =?UTF-8?B?' . base64_encode(MAIL_FROM_NAME) . '?= <' . MAIL_FROM . ">\r\n"
                 . 'To: <' . $to . ">\r\n"
                 . 'Subject: =?UTF-8?B?' . base64_encode($subject) . "?=\r\n"
                 . 'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $ehlo . ">\r\n"
                 . "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n";
        $text = preg_replace("/\r\n|\r|\n/", "\r\n", $body);
        $text = preg_replace('/^\./m', '..', $text);          // dot-stuffing required by SMTP
        fwrite($fp, $headers . "\r\n" . $text . "\r\n.\r\n");
        $reply = $read();
        if ((int)substr($reply, 0, 3) !== 250) throw new RuntimeException('SMTP error: ' . trim($reply));
        try { $send('QUIT', [221]); } catch (Throwable $e) { /* already delivered */ }
    } finally {
        fclose($fp);
    }
}
