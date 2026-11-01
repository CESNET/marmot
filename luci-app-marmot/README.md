# luci-app-marmot

Sources of the LuCI web interface for Marmot: the configuration form, the overview, devices, ports
and alerts views, and the ACL and menu files.

The devices view lists the open TCP ports of a device (with their SSH banners) when the flows module
runs. It also shows what the flows tell about the device: guesses of its operating system from
three sources (marked experimental), its model, and the flow statistics of the last 24 hours with
the top peers and services, and a dialog with a chart and the peers and services of each hour. The overview shows the counters of the module in its row of the module
table, and the Advanced tab of the configuration has the thresholds of the scan detection.
