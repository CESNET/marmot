# Delegating access to Marmot

In a home network, the person who looks after the network usually also administers the router. In a school or small business, several people may need to investigate problems, even though only one of them is responsible for configuring OpenWrt.

For example, a teacher looking after a computer classroom may need to check which computers are online and whether a network cable has been disconnected. A separate LuCI login can provide that information while keeping the firewall settings and network credentials out of reach.

## Choosing a role

For the classroom example, the viewer role is sufficient. If the teacher also needs to label the computers or acknowledge an expected change to a switch port, the operator role allows those actions. Only an administrator needs access to Marmot's configuration.

These roles are suggested combinations of permissions. In LuCI, the permissions are assigned through two rpcd ACL groups. `luci-app-marmot` covers **Overview**, **Alerts**, **Devices** and **Ports**. The second group, `luci-app-marmot-config`, covers **Configuration**, including credentials. The root login already has full access.

| Role | `luci-app-marmot` | `luci-app-marmot-config` | `luci-base` |
| --- | --- | --- | --- |
| Viewer | readonly | denied | readonly |
| Operator | full | denied | readonly |
| Administrator | full | full | full |

- **Viewer** can inspect graphs, alert history, device identities, addresses and [flow observations](flows.md#privacy-and-retention). Controls that make changes are disabled.
- **Operator** can also name, watch and forget devices, edit thresholds, manage ignore rules, disregard port alerts and mute notifications.
- **Administrator** can also edit settings, access stored credentials and send test messages. Saving UCI changes requires full `luci-base` access.

## Creating a login

1. Install `luci-app-acl` and open **System → ACL Settings**.
2. Select **Add** and enter a login name.
3. Under **Password variant**, choose **Use encrypted password hash** and enter a password. The other option uses an existing system account from `/etc/shadow`.
4. Leave **Access level** at **individual**. Keep the default read access for `luci-mod-status-index` and `unauthenticated`.
5. Set the three groups in the table for the chosen role. Leave unrelated groups denied.
6. Select **Save**, then **Save & Apply**. Sign in with the new account in a separate browser session and verify which tabs and actions it can access.

If **Save & Apply** reports **Access denied** for an administrator, check both `luci-app-marmot-config` and `luci-base`. The latter provides the shared LuCI calls that apply UCI changes.

## Protecting credentials

LuCI grants read access to an entire UCI package at a time. This means that someone who can inspect the configuration of a notification channel can also read the webhook URL or SMTP password stored there. The same applies to SNMP communities. The configuration ACL also grants read access to network and wireless configuration. Keep it denied for viewers and operators.

Permissions from other groups can provide indirect access to the same information. For example, a viewer with read access to `luci-mod-system-flash` can download a configuration backup containing `/etc/config/marmot`. Full access to system settings, SSH keys, cron, mounts, init scripts, firmware or package management can provide control over the router.

In particular, review `luci-mod-system-config`, `luci-mod-system-ssh`, `luci-mod-system-cron`, `luci-mod-system-mounts`, `luci-mod-system-init`, `luci-mod-system-flash` and `luci-app-package-manager` before granting them to a restricted login.

## API clients

The same groups govern authenticated [ubus API](ubus.md#calling-marmot-from-another-application) requests through uhttpd's `/ubus` endpoint. An integration using `session.login` to read status, devices or measurements can use the viewer role. Give each integration only the permissions it needs. See the [LuCI ACL definitions](../luci-app-marmot/root/usr/share/rpcd/acl.d/luci-app-marmot.json) for the method lists.

[Back to Marmot](../README.md)
