# Device notifications

Phoenix can alert you about a waiting request even after you close the dashboard or your login expires. You need an HTTPS dashboard your device trusts and an outbound route from the server to your browser's push provider. Keep Phoenix private. You do not need a webhook, a cloud project, an inbound internet connection or another app.

## Set up a phone

1. Open the private HTTPS address you normally use for Phoenix. If passkeys are configured, use their exact origin. On iPhone or iPad, use **Add to Home Screen** and launch from that icon (iOS or iPadOS 16.4 or newer). On Android, use a browser with Web Push, such as Chrome.
2. Sign in and open **More → Settings → Notifications**. The first time, enter an operator email address and choose **Set up notifications**. Enter the address alone, without a mailto prefix. Phoenix creates its own signing key. The push provider receives the contact with each send.
3. Name this device with up to 40 letters, digits, spaces, hyphens or underscores, starting with a letter or digit. Choose what may appear on its lock screen. **Requests needing an answer** starts on. **Security alerts** and **Show agent and action** start off.
4. Tap **Allow notifications** if asked, then **Enable on this device**. Confirm with the same verification that protects Settings. A previous browser permission never enrolls you. Repeat on each device, up to 16.
5. Tap **Send test** and look for the notification. **Refresh status** shows the last attempt since startup. Provider acceptance only means the provider took the message. A test can be queued once every ten seconds across all devices.

A request normally says “A request needs your approval.” It can be for access, an SSH login, a permission change or a policy change. Detailed previews can add the requesting agent's short name and a fixed action. Use generic previews on a shared lock screen. Security notifications cover passkey activity, one-time passkey codes, password fallback, dashboard settings and, where enabled, applied permission changes and secret reveals or copies. One reveal alert covers five minutes per login and secret. Webhook options for names and links never change these previews.

The server's **Alerts** switches apply across devices. Reload Settings after changing devices to update those switches. For example, turn on **Permission change alerts** as well as device security alerts to hear about applied changes. An alert about switching alerts off goes to security destinations before the switch changes. Device management uses the dashboard's normal recent password or action-bound passkey checks. The audit log records attempts and outcomes under `dashboard.push.*` with opaque device IDs, without subscription details.

## Answering and stopping

Tap an alert to open the exact request. Connect to your private network first or use **Try again** once connected. Sign in if needed. A closed request shows its outcome or an unavailable message. Opening a notification cannot answer a request. Every approval still needs its own decision and the normal verification. Security notifications open the audit log.

**Sign out** ends access to Phoenix. Alerts continue. Use **Stop on this device** to remove the subscription, or **Remove** beside a lost device from another signed-in browser at the same address. For a lost phone, also revoke its login under **Sessions** and remove any lost passkey. Already dispatched messages may arrive. After remote removal, disconnect the old browser subscription in Settings before explicitly enabling again.

For alerts only while a signed-in dashboard is running, use **Notify while this dashboard is open** on Requests. On a device with push, the page still updates cards but leaves system notifications to the worker. This includes security-only devices, which get no request notifications. Starting enrollment pauses browser-only alerts immediately. If setup fails or you stop push, choose **Enable alerts only while open** in Settings to resume them once permission is granted and the old subscription is disconnected. A webhook configured separately continues to deliver independently.

## Network and reliability

- For TLS termination, set `dashboard.trusted_proxies` to the actual proxy addresses, preserve Host, overwrite X-Forwarded-Proto with https and keep **Reverse proxies** on. Do not trust arbitrary clients. Use a dedicated dashboard origin.
- Allow direct outbound HTTPS on port 443 to the needed provider. Supported endpoint forms are `fcm.googleapis.com/fcm/send/` or `/wp/`, `web.push.apple.com/` and `updates.push.services.mozilla.com/wpush/v1/` or `/wpush/v2/`, each with a subscription identifier. Other services including Windows WNS, redirects, outbound proxies and private destinations are unsupported. Never paste an endpoint into logs or a support ticket.
- The browser vendor can observe the subscription, timing, urgency, contact and public signing key. The notification payload is encrypted for the browser. The provider and OS control delivery, Focus modes and sounds. Requests use high urgency. No particular sound or arrival time is guaranteed.
- Delivery is best effort. Phoenix has a bounded in-memory queue, a five-second send limit and at most one short retry. It skips long Retry-After delays. Requests expire at their remaining lifetime or one day, whichever is sooner. A queued alert may be lost at restart, and a message already with the provider can outlive a decision. Check Requests and the audit log if a notification is missing.
- If blocked, allow notifications in device settings and refresh. Browsers can rotate subscriptions without warning. Delivery can stop until you check Notifications in Settings. For an expired or changed subscription, remove the old entry, disconnect it locally and enable again. Phoenix retires subscriptions on HTTP 404 or 410. Signing errors retain the entry. Check the server clock, keys and contact. Changing the dashboard address or signing identity requires a reset.

## Disable, back up and recover

Set `dashboard.web_push` to `false` in the server config and restart to stop all device operations and sends. Disabling the dashboard also stops them. Neither deletes state. This is independent of the webhook and browser-only alerts. For a rollback, disable push first, stop subscriptions if retiring push, and retain the file. An older service worker may ignore pushes. Remove the new config key when returning to an older binary.

The server stores `dashboard-push.json` beside the ACL file for **both** the file and 1Password backends. Protect the directory and back up this file securely with the rest of the data. It contains the private signing key, contact and subscription capabilities in a server-only file (mode 0600). It is outside the vault. Do not put the file in an agent-readable folder. Keep separate installations in separate directories.

**Before starting any restored copy**, disable push and the webhook or isolate outbound access. A clone with the same state can notify real devices. Restoring an old backup can also bring back revoked devices. Keep dispatch disabled until the correct production state is verified. If uncertain, start over.

If the server cannot lock the file, push stays off. Check the startup log and filesystem locking support. A failed state save, including when removing an expired subscription, pauses all sends until restart. If alerts stop, check **Refresh status**, disk space and permissions. A failed save can leave a device enrolled on disk. Verify the device list after recovery.

For damaged or missing state, stop the server and restore the known-good file with the original owner and permissions. Restart at the same HTTPS address. Phoenix never silently generates replacement keys. To reset deliberately, with the server stopped, move the old file to protected storage outside the data directory. Restart and use **Set up notifications** again. Disconnect old subscriptions and re-enroll each device. Keep the previous file secure even after a reset.
