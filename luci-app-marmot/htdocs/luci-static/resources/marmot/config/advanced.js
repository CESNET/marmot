'use strict';
'require baseclass';
'require form';
'require uci';
'require marmot.api as api';
'require marmot.config.options as options';

/* Adds the options of the rules of the analyzer modules to the Advanced tab of @p s. A hold in
 * minutes that is not set is the general one, @p holdMin. */
function addAnalyzers(s, holdMin) {
    const hold = (module, name, title) => options.addModuleNumber(s, module, name, title,
        _('Minutes the condition must hold, or must be gone, before it is reported.'), 1, 1440,
        holdMin);

    options.addHeading(s, 'inventory_rules', _('Inventory rules'));
    options.addModuleFlag(s, 'inventory_rules', 'new_device_enabled', _('New device'),
        _('Off by default. When on, alert about a device that is seen for the first time.'),
        false);
    options.addModuleFlag(s, 'inventory_rules', 'device_gone_enabled', _('Watched device gone'),
        _('Alert when a watched device goes offline.'));
    options.addModuleFlag(s, 'inventory_rules', 'ip_without_lease_enabled',
        _('Address without lease'),
        _('Alert about a device with an IPv4 address but no DHCP lease. Turn off without DHCP.'));
    options.addModuleNumber(s, 'inventory_rules', 'lease_grace_min', _('Lease grace'),
        _('Minutes without a lease until it is reported.'), 1, 1440, 30);
    options.addModuleFlag(s, 'inventory_rules', 'new_open_port_enabled', _('New open port'),
        _('Alert when a device opens a port that was not seen before.'));
    options.addModuleNumber(s, 'inventory_rules', 'service_learning_h', _('Service learning'),
        _('Hours after a device\'s first known open port during which new ports are learned without an alert.'),
        1, 720, 24);

    options.addHeading(s, 'link_rules', _('Link rules'));
    options.addModuleFlag(s, 'link_rules', 'port_down_enabled', _('Port down'),
        _('Alert when a port loses its carrier.'));
    options.addModuleFlag(s, 'link_rules', 'speed_changed_enabled', _('Speed changed'),
        _('Alert when a link runs at another speed than the expected one of its port, its first valid speed.'));
    options.addModuleFlag(s, 'link_rules', 'error_rate_enabled', _('Error rate'),
        _('Alert when a port counts many errors.'));
    options.addModuleNumber(s, 'link_rules', 'error_percent', _('Errors'),
        _('Percent of the packets that are errors, with at least 10 errors per minute.'), 1,
        100, 1);
    hold('link_rules', 'error_hold_min', _('Error hold'));
    options.addModuleFlag(s, 'link_rules', 'wan_down_enabled', _('WAN down'),
        _('Alert when the WAN interface is down or its port has no carrier.'));
    options.addModuleFlag(s, 'link_rules', 'device_moved_enabled', _('Device moved'),
        _('Alert when a device appears on another wired port.'));

    options.addHeading(s, 'resource_rules', _('Resource rules'));
    options.addModuleFlag(s, 'resource_rules', 'cpu_high_enabled', _('CPU load'),
        _('Alert about a high CPU load.'));
    options.addModuleNumber(s, 'resource_rules', 'cpu_percent', _('CPU load from'),
        _('Percent of the CPU.'), 1, 100, 95);
    hold('resource_rules', 'cpu_high_hold_min', _('CPU hold'));
    options.addModuleFlag(s, 'resource_rules', 'ram_high_enabled', _('Memory use'),
        _('Alert about a high memory use.'));
    options.addModuleNumber(s, 'resource_rules', 'ram_percent', _('Memory use from'),
        _('Percent of the memory.'), 1, 100, 90);
    hold('resource_rules', 'ram_high_hold_min', _('Memory hold'));
    options.addModuleFlag(s, 'resource_rules', 'temperature_high_enabled', _('Temperature'),
        _('Alert about a high temperature. A router without sensors never alerts.'));
    options.addModuleNumber(s, 'resource_rules', 'temperature_c', _('Temperature from'),
        _('Degrees Celsius.'), 1, 150, 95);
    hold('resource_rules', 'temperature_high_hold_min', _('Temperature hold'));
    options.addModuleFlag(s, 'resource_rules', 'storage_low_enabled', _('Flash storage'),
        _('Alert when the flash storage is almost full.'));
    options.addModuleNumber(s, 'resource_rules', 'flash_free_percent', _('Flash free under'),
        _('Percent of the flash that is free.'), 1, 99, 5);
    hold('resource_rules', 'storage_low_hold_min', _('Storage hold'));

    options.addHeading(s, 'load_rules', _('Load rules'));
    options.addModuleFlag(s, 'load_rules', 'wan_saturated_enabled', _('WAN saturated'),
        _('Alert when the WAN is used up to its speed. Needs the speeds on the General tab.'));
    options.addModuleNumber(s, 'load_rules', 'wan_percent', _('WAN use from'),
        _('Percent of the speed of the WAN.'), 1, 100, 95);
    hold('load_rules', 'wan_saturated_hold_min', _('WAN hold'));
    const rates = [
        [ 'device_download_mbps', _('Device download') ],
        [ 'device_upload_mbps', _('Device upload') ]
    ];

    for (const [ name, title ] of rates)
        options.addModuleNumber(s, 'load_rules', name, title,
            _('Alert when a device is at this rate in Mbit/s or more. It is all the routed traffic of the device. Off if not set. A device can set its own on the Devices page.'),
            1, 100000, _('off'));

    const severity = s.taboption('advanced', form.ListValue, 'device_traffic_severity',
        _('Device traffic severity'),
        _('Severity of the alerts about the traffic of a device. A device can set its own on the Devices page.'));

    for (const [ name, title ] of api.SEVERITIES)
        severity.value(name, title);
    severity.default = 'warning';
    options.inModule(severity, 'load_rules');
    hold('load_rules', 'device_traffic_hold_min', _('Device traffic hold'));
    options.addModuleFlag(s, 'load_rules', 'wifi_channel_overloaded_enabled', _('Wi-Fi channel'),
        _('Alert when the channel of a radio is busy most of the time.'));
    options.addModuleNumber(s, 'load_rules', 'wifi_busy_percent', _('Channel busy from'),
        _('Percent of the time.'), 1, 100, 90);
    hold('load_rules', 'wifi_channel_overloaded_hold_min', _('Channel hold'));
}

/* Adds the options of the module flows to the Advanced tab of @p s: the detection of scans and the
 * limits of the blocklists. */
function addFlows(s) {
    options.addHeading(s, 'flows', _('Scan detection'));
    options.addModuleNumber(s, 'flows', 'scan_ports', _('Ports of one host'),
        _('Alert when a device fails to connect to this many ports of one host within 5 minutes.'),
        2, 1000, 50);
    options.addModuleNumber(s, 'flows', 'scan_hosts_inside', _('Hosts inside'),
        _('Alert when a device fails to connect to the same port on this many hosts of the monitored networks within 5 minutes.'),
        2, 1000, 10);
    options.addModuleNumber(s, 'flows', 'scan_hosts_outside', _('Hosts outside'),
        _('Alert when a device fails to connect to the same port on this many hosts outside the monitored networks within 5 minutes.'),
        2, 1000, 30);

    options.addHeading(s, 'flows_blocklists', _('Blocklists'));
    options.addModuleNumber(s, 'flows', 'blocklist_max_entries', _('Most blocklist entries'),
        _('The entries of all blocklists together. A list that does not fit is cut.'), 1024,
        131072, 16384);
    options.addModuleNumber(s, 'flows', 'blocklist_max_kib', _('Blocklist file size'),
        _('The size of the files of all blocklists together, in KiB. A download that does not fit is rejected, and a download needs as much again while it runs. The files are in /tmp, which is RAM, so a large value can take the memory of the router.'),
        64, 0, 2048);
}

/* Adds the options of the Advanced tab to @p s. */
function add(s) {
    options.addNumber(s, 'advanced', 'max_devices', _('Most devices'),
        _('The device limit of the inventory, lowered to what the memory holds.'), 2, 0,
        _('by memory'));
    options.addNumber(s, 'advanced', 'inventory_max_kib', _('Inventory file size'),
        _('The size of the inventory file, in KiB.'), 64, 0, _('5 % of the storage'));
    options.addNumber(s, 'advanced', 'alerts_max_kib', _('Alert file size'),
        _('The size of the alerts file, in KiB.'), 64, 0, _('2.5 % of the storage'));
    options.addNumber(s, 'advanced', 'offline_after_min', _('Offline after'),
        _('Minutes without a sighting until a device is offline.'), 2, 1440, 10);
    options.addNumber(s, 'advanced', 'forget_after_days', _('Forget after'),
        _('Days without a sighting until a device that has no name, note or mark is forgotten.'),
        1, 3650, 30);
    options.addNumber(s, 'advanced', 'snapshot_interval_min', _('Save every'),
        _('Minutes between the writes of the inventory and the alerts.'), 15, 10080, 240);
    options.addNumber(s, 'advanced', 'important_snapshot_interval_min', _('Save sooner every'),
        _('Minutes between the writes after a new device or an alert, at most the interval above.'),
        1, 1440, 15);
    options.addNumber(s, 'advanced', 'flap_window_min', _('Flap window'),
        _('WAN, port, offline device, switch and DHCP lease alerts clear only after the problem has been gone this long, so a short flap sends no messages. Measured problems use the hold time instead. 0 clears them at once.'),
        0, 60, 5);
    options.addNumber(s, 'advanced', 'max_alerts', _('Alerts kept'),
        _('The number of alerts in the history. Marmotd must be restarted to use a new value.'),
        100, 10000, 1000);
    options.addNumber(s, 'advanced', 'max_annotations', _('Most annotations'),
        _('The number of device names and notes, at most half of the devices.'), 1, 0,
        _('half of the devices'));
    options.addNumber(s, 'advanced', 'max_ignore_rules', _('Most ignore rules'),
        _('The number of ignore rules.'), 1, 1000, 100);
    options.addNumber(s, 'advanced', 'mount_wait_s', _('Wait for the storage'),
        _('Seconds to wait at start for a disk that is not mounted yet, 0 does not wait. Marmotd must be restarted to use a new value.'),
        0, 3600, 120);

    addAnalyzers(s, uci.get('marmot', 'main', 'hold_min') || '15');
}

return baseclass.extend({
    add,
    addFlows
});
