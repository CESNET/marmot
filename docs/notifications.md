# Notifications

Marmot records every alert and resolution in the OpenWrt system log and keeps an alert history in **Services → Marmot → Alerts**. That history is useful when investigating a problem after the fact. A failed internet connection or an offline file server, however, may need attention well before anyone next opens LuCI.

Notification channels deliver [alerts](alerts.md) to a chat service, an e-mail inbox or another application. Several channels can be active at once. For example, a shared chat can carry routine updates while a separate e-mail channel delivers only critical alerts to the administrator. The local record remains available through `logread -e marmot` even if an external service is unreachable.

## Adding a channel

1. Open **Services → Marmot → Configuration → Notifications** and add a channel.
2. Select the service. Enter its webhook URL or, for [email](#email), the SMTP settings.
3. Choose the minimum severity and detail level, then **Save & Apply**.
4. Select **Send test** and check the receiver. If delivery fails, check the channel status in LuCI or run `ubus call marmot status`.

### Choosing which messages to send

The minimum severity applies to both the opening message and the resolution. With the default `info` setting, a channel receives all severities. A channel set to `warning` also receives critical alerts, while `critical` limits delivery to that severity alone.

For example, with new-device alerts enabled, a channel set to `info` receives a message when a new phone joins the network. A second channel set to `critical` stays quiet. If the WAN goes down, both channels qualify for the alert, although delivery over the internet may have to [wait for the connection to return](#delivery-problems).

### Choosing how much detail to share

A full new-device alert might identify the phone as `android-1234` and include its IP and MAC addresses. This can help an administrator find the right record, but those details may be unnecessary in a shared chat.

With `detail_level` set to `minimal`, the same message reports a new device without its network addresses or advertised hostname. The router name and any name assigned to the device in Marmot remain visible. A name such as "Reception printer" can be useful here, whereas a person's name may disclose more than intended.

To configure channels manually, use one named `notifier` section per channel in `/etc/config/marmot`. Keep this file at mode `0600` and protect configuration backups. Webhook URLs often contain secret tokens.

## Chat services

For Discord, Slack or Mattermost, choose the matching channel type and paste the incoming webhook URL. Marmot formats the message for that service and indicates severity with a color.

The following example sends warnings and critical alerts to Discord with minimal detail. Replace the placeholder URL with your incoming webhook URL.

```uci
config notifier 'chat'
    option type 'discord'
    option url 'https://discord.com/api/webhooks/<id>/<token>'
    option min_severity 'warning'
    option detail_level 'minimal'
```

After editing the file, reload Marmot and test the channel by its section name.

```sh
ubus call marmot reload
ubus call marmot test_notification '{"channel":"chat"}'
```

Discord and Slack require HTTPS. Mattermost and generic webhooks also accept HTTP, which exposes the message and URL to anyone able to observe the connection.

## Generic webhook

The `webhook` channel sends an HTTP POST with a JSON body to a receiver such as Home Assistant, Node-RED or n8n. The following example shows a full alert.

```json
{
  "schema": "marmot-alert/1",
  "status": "firing",
  "type": "new_device",
  "title": "New device",
  "summary": "New device 192.168.1.23 (android-1234)",
  "severity": "info",
  "subject": "android-1234 (00:11:22:33:44:55)",
  "details": {"ip": "192.168.1.23", "interface": "br-lan"},
  "router": "router1",
  "time": "2027-01-15T08:00:00Z"
}
```

| Field | Receiver behavior |
| --- | --- |
| `schema` | Expect a new version if a key disappears or changes meaning. Allow additional keys |
| `status` | Handle `firing`, `resolved` and `test` separately |
| `type`, `severity` | Use the [alert type](alerts.md#rules-and-defaults) and severity for routing |
| `title`, `summary` | Display the human-readable message |
| `subject` | May be empty for a router-wide problem |
| `details` | Keys depend on the alert type and detail level |
| `router`, `time` | Identify the source router. Time can be absent until the clock is usable |

## Email

Install `marmot-mod-email` from the same build as `marmotd`. The channel type appears once the daemon loads the plugin. Supply a hostname matching the server certificate, a login, a sender and one to ten recipients.

```uci
config notifier 'mail'
    option type 'email'
    option server 'smtp.example.com'
    option security 'starttls'
    option username 'router@example.com'
    option password '<password>'
    option from 'router@example.com'
    list to 'admin@example.com'
```

`starttls` upgrades the connection on port 587 by default. Choose `tls` for encryption from the start on port 465. Set `port` only to override these defaults. The server must offer PLAIN authentication after TLS is established. Marmot verifies the certificate before sending credentials. It does not support cleartext submission.

## Muting notifications

During a switch replacement, several links and watched devices may go offline together. To keep a record of the maintenance without sending a message for each change, mute notifications on **Overview**. Choose a duration of up to a day or leave notifications muted until they are turned back on.

The first command below mutes all channels for an hour. Run the second command only if the work finishes early.

```sh
ubus call marmot notifications_mute '{"mute":true,"minutes":60}'
ubus call marmot notifications_mute '{"mute":false}'
```

Muting clears the delivery queues. Marmot continues to log alerts and allows test messages through, so a new channel can be tested during maintenance. When the mute ends, delivery resumes with the next change. For example, if a switch is still offline when notifications resume, its recovery message can arrive even though the original outage message was suppressed.

A mute survives a restart. Its end time depends on the router's clock, so a clock correction after boot can shorten or extend the mute.

## Delivery problems

A WAN outage presents a particular problem for a router that sends alerts over the internet. Marmot can detect the outage immediately, but the message may have to wait for the very connection it reports as down. After connectivity returns, an outage notification and its resolution can arrive close together. Check the times in the alert history to see how long the interruption lasted.

- **Missing channel or failed test:** Check `ubus call marmot status` for invalid sections, plugin availability and the latest error. For SMTP, the failing step and reply code help distinguish login and recipient problems.
- **TLS errors:** Check the router clock, server hostname, `ca-bundle` and a `libustream-ssl` backend. Custom firmware may omit the TLS backend.
- **Delayed or missing messages:** Temporary network and server failures cause retries with increasing delays up to 15 minutes. Each channel queues up to 100 messages in RAM. A full queue drops the oldest message, and restarting the daemon loses pending deliveries. Permanent errors can discard messages.
- **Duplicates:** A receiver may accept a message just before the connection fails. A retry can deliver it again. Make automated receivers tolerate duplicates.

[UCI reference](marmot.uci.example) · [Back to Marmot](../README.md)
