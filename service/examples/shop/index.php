<?php
// A small shop that asks whether a visitor is over 18, with the verifier service beside it. The page has a form and a script, and the shop has one
// route more than before: the page that the visitor comes back to.

declare(strict_types=1);

// The check's path, as the service's settings have it. It comes from this code, never from a request: otherwise a proof of one fact could pass for another.
const CHECK = '/age-check';
// The cookie that the service gave the visitor. The name is exactly this.
const VERIFIER_COOKIE = '__Host-zeroproofly';

session_name('__Host-shop');
session_set_cookie_params(['path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

if ($path === '/age-checked') {
    // The visitor is back from the check. A result ends 60 seconds after it is first read, so what this shop decides is kept in its own session. A yes
    // that the shop already has is not asked for again: the same address opened later must not turn it into a no.
    if (!($_SESSION['over18'] ?? false) && is_over_18($_GET['code'] ?? null, cookie(VERIFIER_COOKIE))) {
        // A new session for what the visitor may now do, as after a sign-in.
        session_regenerate_id(true);
        $_SESSION['over18'] = true;
    }
    $_SESSION['asked'] = true;
    header('Location: /', true, 303);
    exit;
}

if ($path !== '/') {
    http_response_code(404);
    exit('There is no such page.');
}

/**
 * Asks the service for the result, from this server. Only a clear yes is a yes: any other reply, an error or no reply is a no.
 */
function is_over_18(mixed $code, ?string $session): bool
{
    // With no code or no cookie there is no result to ask for.
    if (!is_string($code) || $session === null) {
        return false;
    }
    // The service's private port, and the secret that only this server and the service know. Neither ever goes to a browser.
    $reply = @file_get_contents(getenv('VERIFIER') . '/zeroproofly/result', false, stream_context_create(['http' => [
        'method' => 'POST',
        'header' => "Authorization: Bearer " . getenv('VERIFIER_SECRET') . "\r\nContent-Type: application/json\r\n",
        'content' => json_encode(['check' => CHECK, 'code' => $code, 'session' => $session]),
        'timeout' => 5,
        // The service never sends this server elsewhere. PHP would follow a redirect by itself, and send the secret along to wherever it points.
        'follow_location' => 0,
    ]]));
    if ($reply === false) {
        return false;
    }
    $result = json_decode($reply, true);
    return is_array($result) && ($result['valid'] ?? null) === true;
}

/**
 * A cookie's value as the browser sent it, by its exact name. Not from $_COOKIE: PHP changes some letters of a name, and decodes the value, so
 * another cookie could pass for this one.
 */
function cookie(string $name): ?string
{
    $found = null;
    foreach (explode(';', $_SERVER['HTTP_COOKIE'] ?? '') as $part) {
        $part = ltrim($part, ' ');
        if (str_starts_with($part, $name . '=')) {
            $found = substr($part, strlen($name) + 1);
        }
    }
    return $found;
}
?>
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>A small shop</title>
<h1>A small shop</h1>
<?php if ($_SESSION['over18'] ?? false): ?>
<p id="answer">You have shown that you are over 18.</p>
<?php else: ?>
<?php if ($_SESSION['asked'] ?? false): ?>
<p id="answer">That did not show that you are over 18.</p>
<?php endif ?>
<!-- The form posts to the check's path. With the script, a browser that can ask a wallet itself does so, and any other opens the wallet with a link. -->
<form method="post" action="/age-check" data-zeroproofly>
  <button>Show that you are over 18</button>
</form>
<script src="/zeroproofly/check.js" defer></script>
<?php endif ?>
</html>
