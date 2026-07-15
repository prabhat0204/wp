<?php
declare(strict_types=1);

$verifyToken = getenv('VERIFY_TOKEN') ?: 'change_this_token';
$logFile = getenv('WEBHOOK_LOG_FILE') ?: __DIR__ . '/webhook.log';

function writeLog(string $message): void {
    global $logFile;
    file_put_contents($logFile, '[' . date('c') . '] ' . $message . PHP_EOL, FILE_APPEND);
}

function getQueryValue(array $params, array $keys): string {
    foreach ($keys as $key) {
        if (isset($params[$key]) && $params[$key] !== '') {
            return (string) $params[$key];
        }
    }
    return '';
}

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $query = [];
    if (!empty($_SERVER['QUERY_STRING'])) {
        parse_str($_SERVER['QUERY_STRING'], $query);
    }

    $mode = getQueryValue($query, ['hub_mode', 'hub.mode']);
    $token = getQueryValue($query, ['hub_verify_token', 'hub.verify_token']);
    $challenge = getQueryValue($query, ['hub_challenge', 'hub.challenge']);

    writeLog('GET verification request: mode=' . $mode . ' token=' . $token);

    if ($mode === 'subscribe' && $token === $verifyToken && $challenge !== '') {
        header('Content-Type: text/plain');
        echo $challenge;
        exit;
    }

    http_response_code(403);
    echo 'Forbidden';
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $payload = file_get_contents('php://input') ?: '';
    writeLog('POST payload received: ' . substr($payload, 0, 1000));

    $decoded = json_decode($payload, true);
    if (is_array($decoded)) {
        foreach ($decoded['entry'] ?? [] as $entry) {
            foreach ($entry['changes'] ?? [] as $change) {
                $value = $change['value'] ?? [];
                foreach ($value['messages'] ?? [] as $message) {
                    $from = $message['from'] ?? '';
                    $body = $message['text']['body'] ?? $message['caption'] ?? '';

                    if ($from !== '' && $body !== '') {
                        writeLog('Message from ' . $from . ': ' . $body);
                    }
                }
            }
        }
    }

    header('Content-Type: application/json');
    http_response_code(200);
    echo json_encode(['status' => 'ok']);
    exit;
}

header('Content-Type: application/json');
http_response_code(404);
echo json_encode(['status' => 'not_found']);
