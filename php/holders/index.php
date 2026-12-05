<?php
require_once dirname(__DIR__) . '/tokenlock/signin-ui.php';
// Token only: tokenlock_require() and tokenlock_pass(), as before. Approved Wallets (+ TOKEN): the local pass is checked
// against the signed policy for this page. Nothing below runs unless access was granted.
$visitor = tokenlock_ui_require();
$copy = tokenlock_ui_copy($visitor['mode']);
$address = isset($visitor['address']) ? $visitor['address'] : '';
$assets = (isset($visitor['assets_held']) && is_array($visitor['assets_held'])) ? $visitor['assets_held'] : array();
$expires = isset($visitor['expires_at']) ? $visitor['expires_at'] : '';
$held = $assets ? implode(', ', $assets) : '';
// Optional slot for your own content or a video: put it in holders/content.php (not shipped). It runs only after the
// check above, between the lead and "Signed in as". See php/README.md "Granted page: content or a video".
$slot = dirname(__FILE__) . '/content.php';
$hasSlot = is_file($slot) && is_readable($slot);
$slotHtml = '';
if ($hasSlot) {
    ob_start();
    include $slot;
    $slotHtml = (string) ob_get_clean();
}
$media = $slotHtml !== '' && preg_match('/<(video|iframe)\b/i', $slotHtml);
?><!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title><?php echo tokenlock_h($copy['heading']); ?></title>
  <link rel="stylesheet" href="/tokenlock/page.css">
<?php if ($media) { ?>
  <style>
    .card { max-width: 720px; }
    .tokenlock-slot video, .tokenlock-slot iframe { display: block; width: 100%; height: auto; background: #000; border-radius: 12px; border: 1px solid #F7931A; }
  </style>
<?php } ?>
<?php if ($hasSlot) { ?>
  <style>.tokenlock-slot { margin: 8px 0 28px; }</style>
<?php } ?>
</head>
<body>
  <main>
    <div class="card">
      <div class="check" aria-hidden="true">&#10003;</div>
      <h1>You&rsquo;re in</h1>
      <p class="lead"><?php echo tokenlock_h($copy['granted_lead']); ?></p>
<?php if ($hasSlot) { ?>
      <div class="tokenlock-slot"><?php echo $slotHtml; ?></div>
<?php } ?>
      <p class="meta">Signed in as</p>
      <p class="addr" title="<?php echo tokenlock_h($address); ?>"><?php echo tokenlock_h($address); ?></p>
<?php if ($copy['access_line']) { ?>
      <p class="meta">Access: Approved Wallet</p>
<?php } ?>
<?php if ($copy['held_line'] && $held !== '') { ?>
      <p class="meta">Held: <?php echo tokenlock_h($held); ?></p>
<?php } ?>
      <p><a class="signout" href="/tokenlock/signout.php">Sign out</a></p>
    </div>
  </main>
</body>
</html>
