# luci-app-marmot

Sources of the LuCI web interface for Marmot: the views, the configuration form, and the ACL and
menu files.

The views:

- **Overview:** a status line (devices online, clock), the warnings, the mute of the notifications,
  the current problems, tiles of top talkers, CPU, memory, temperature and Wi-Fi channel load, the
  recent activity and the modules.
- **Alerts:** the open and the past alerts, each with its own pages, and the ignore rules.
- **Devices** and a page per device (`device?mac=…`): identity, names and addresses, a timeline of
  presence and port, the open TCP ports on a timeline of the hours in which the device answered
  as a server, the traffic, the alerts of the device, and its name, notes, watched flag and
  traffic thresholds and severity. With the flows module, the page also shows guesses of the
  operating system (marked experimental), the model, and a chart of the flow statistics of the
  last 24 hours whose hours can be selected for their totals, peers and services.
- **Ports** and a page per port (`port?port=…&switch=…`): the router ports and the ports of the
  managed switches, the history of the WAN interface, and for a port its link timeline, link
  changes, traffic and alerts.
- **Configuration:** General, Notifications, Modules, Switches (with the snmp module), Blocklists
  (with the flows module) and Advanced.

Every view refreshes what it shows every 10 seconds (series that change once a minute every 60),
and keeps what the user typed. The charts use [uPlot](https://github.com/leeoniya/uPlot) 1.6.32
(MIT licence, `htdocs/luci-static/resources/marmot/uplot/`), served by the router itself.

Shared code is in `htdocs/luci-static/resources/marmot/`: `api.js` (every call of the ubus API),
`format.js`, `elements.js` (tables, badges, links), `alerts.js`, `chart.js`, `flows.js`,
`vendors.js`, `marmot.css`, and the builders of the configuration tabs in `config/`.
