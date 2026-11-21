'use strict';
'require form';
'require tools.widgets as widgets';
'require poll';
'require rpc';
'require uci';
'require ui';
'require view';
'require marmot.common as common';

const callTestNotification = rpc.declare({
    object: 'marmot',
    method: 'test_notification',
    params: [ 'channel' ],
    reject: true
});

function delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

/* Returns the channels that marmotd reports, by name. Without the daemon there are none. */
function channelsOf(status) {
    const channels = {};

    for (const channel of status.channels || [])
        channels[channel.name] = channel;

    return channels;
}

/* Adds the number option @p name to the tab @p tab of @p section, from @p min to @p max (0 for
 * no maximum), and describes it with @p text, the range and the @p fallback that the daemon
 * uses. */
function addNumber(section, tab, name, title, text, min, max, fallback) {
    const o = section.taboption(tab, form.Value, name, title,
        text + ' ' + (max ? _('From %d to %d.').format(min, max) : _('At least %d.').format(min)));

    o.datatype = max ? 'and(uinteger,range(%d,%d))'.format(min, max)
        : 'and(uinteger,min(%d))'.format(min);
    o.placeholder = fallback;
    o.optional = true;

    return o;
}

/* Makes the option @p o an option of the section of the module @p module. The section is made
 * when it is first changed, because uci.set ignores a section that does not exist. */
function inModule(o, module) {
    const write = o.write;

    o.ucisection = module;
    o.write = function(section_id, value) {
        if (uci.get('marmot', module) == null)
            uci.add('marmot', 'module', module);

        return write.call(this, section_id, value);
    };

    return o;
}

/* Adds the number option @p name of the module @p module to the Advanced tab of @p section. */
function addModuleNumber(section, module, name, title, text, min, max, fallback) {
    return inModule(addNumber(section, 'advanced', name, title, text, min, max, fallback), module);
}

/* Adds the switch @p name of the module @p module to the Advanced tab of @p section, which is on
 * by default. */
function addModuleFlag(section, module, name, title, text) {
    const o = section.taboption('advanced', form.Flag, name, title, text);

    o.default = o.enabled;

    return inModule(o, module);
}

/* Adds a heading with the title @p title to the Advanced tab of @p section. */
function addHeading(section, name, title) {
    const o = section.taboption('advanced', form.DummyValue, '_heading_' + name);

    o.render = () => E('h4', {}, [ title ]);
}

/* Adds the options of the rules of the analyzer modules to the Advanced tab of @p s. A hold in
 * minutes that is not set is the general one, @p holdMin. */
function addAnalyzers(s, holdMin) {
    const hold = (module, name, title) => addModuleNumber(s, module, name, title,
        _('Minutes the condition must hold, or must be gone, before it is reported.'), 1, 1440,
        holdMin);

    addHeading(s, 'inventory_rules', _('Inventory rules'));
    addModuleFlag(s, 'inventory_rules', 'new_device_enabled', _('New device'),
        _('Alert about a device that is seen for the first time.'));
    addModuleFlag(s, 'inventory_rules', 'device_gone_enabled', _('Important device gone'),
        _('Alert when a device marked important goes offline.'));
    addModuleFlag(s, 'inventory_rules', 'ip_without_lease_enabled', _('Address without lease'),
        _('Alert about a device with an IPv4 address but no DHCP lease. Turn off without DHCP.'));
    addModuleNumber(s, 'inventory_rules', 'lease_grace_min', _('Lease grace'),
        _('Minutes without a lease until it is reported.'), 1, 1440, 30);
    addModuleFlag(s, 'inventory_rules', 'new_open_port_enabled', _('New open port'),
        _('Alert when a device opens a port that was not seen before.'));
    addModuleNumber(s, 'inventory_rules', 'service_learning_h', _('Service learning'),
        _('Hours after a device\'s first known open port during which new ports are learned without an alert.'),
        1, 720, 24);

    addHeading(s, 'link_rules', _('Link rules'));
    addModuleFlag(s, 'link_rules', 'port_down_enabled', _('Port down'),
        _('Alert when a port loses its carrier.'));
    addModuleFlag(s, 'link_rules', 'speed_changed_enabled', _('Speed changed'),
        _('Alert when a link runs at another speed than the expected one of its port, its first valid speed.'));
    addModuleFlag(s, 'link_rules', 'error_rate_enabled', _('Error rate'),
        _('Alert when a port counts many errors.'));
    addModuleNumber(s, 'link_rules', 'error_percent', _('Errors'),
        _('Percent of the packets that are errors, with at least 10 errors per minute.'), 1,
        100, 1);
    hold('link_rules', 'error_hold_min', _('Error hold'));
    addModuleFlag(s, 'link_rules', 'wan_down_enabled', _('WAN down'),
        _('Alert when the WAN interface is down or its port has no carrier.'));
    addModuleFlag(s, 'link_rules', 'device_moved_enabled', _('Device moved'),
        _('Alert when a device appears on another wired port.'));

    addHeading(s, 'resource_rules', _('Resource rules'));
    addModuleFlag(s, 'resource_rules', 'cpu_high_enabled', _('CPU load'),
        _('Alert about a high CPU load.'));
    addModuleNumber(s, 'resource_rules', 'cpu_percent', _('CPU load from'),
        _('Percent of the CPU.'), 1, 100, 95);
    hold('resource_rules', 'cpu_high_hold_min', _('CPU hold'));
    addModuleFlag(s, 'resource_rules', 'ram_high_enabled', _('Memory use'),
        _('Alert about a high memory use.'));
    addModuleNumber(s, 'resource_rules', 'ram_percent', _('Memory use from'),
        _('Percent of the memory.'), 1, 100, 90);
    hold('resource_rules', 'ram_high_hold_min', _('Memory hold'));
    addModuleFlag(s, 'resource_rules', 'temperature_high_enabled', _('Temperature'),
        _('Alert about a high temperature. A router without sensors never alerts.'));
    addModuleNumber(s, 'resource_rules', 'temperature_c', _('Temperature from'),
        _('Degrees Celsius.'), 1, 150, 95);
    hold('resource_rules', 'temperature_high_hold_min', _('Temperature hold'));
    addModuleFlag(s, 'resource_rules', 'storage_low_enabled', _('Flash storage'),
        _('Alert when the flash storage is almost full.'));
    addModuleNumber(s, 'resource_rules', 'flash_free_percent', _('Flash free under'),
        _('Percent of the flash that is free.'), 1, 99, 5);
    hold('resource_rules', 'storage_low_hold_min', _('Storage hold'));

    addHeading(s, 'load_rules', _('Load rules'));
    addModuleFlag(s, 'load_rules', 'wan_saturated_enabled', _('WAN saturated'),
        _('Alert when the WAN is used up to its speed. Needs the speeds on the General tab.'));
    addModuleNumber(s, 'load_rules', 'wan_percent', _('WAN use from'),
        _('Percent of the speed of the WAN.'), 1, 100, 95);
    hold('load_rules', 'wan_saturated_hold_min', _('WAN hold'));
    const rates = [
        [ 'device_download_info_mbps', _('Device download info') ],
        [ 'device_download_warning_mbps', _('Device download warning') ],
        [ 'device_download_critical_mbps', _('Device download critical') ],
        [ 'device_upload_info_mbps', _('Device upload info') ],
        [ 'device_upload_warning_mbps', _('Device upload warning') ],
        [ 'device_upload_critical_mbps', _('Device upload critical') ]
    ];

    for (const [ name, title ] of rates)
        addModuleNumber(s, 'load_rules', name, title,
            _('Alert when a device is at this rate in Mbit/s or more. It is all the routed traffic of the device. Off if not set. A device can set its own on the Devices page.'),
            1, 100000, _('off'));
    hold('load_rules', 'device_traffic_hold_min', _('Device traffic hold'));
    addModuleFlag(s, 'load_rules', 'wifi_channel_overloaded_enabled', _('Wi-Fi channel'),
        _('Alert when the channel of a radio is busy most of the time.'));
    addModuleNumber(s, 'load_rules', 'wifi_busy_percent', _('Channel busy from'),
        _('Percent of the time.'), 1, 100, 90);
    hold('load_rules', 'wifi_channel_overloaded_hold_min', _('Channel hold'));
}

/* Adds the options of the detection of scans of the module flows to the Advanced tab of @p s. */
function addScanDetection(s) {
    addHeading(s, 'flows', _('Scan detection'));
    addModuleNumber(s, 'flows', 'scan_ports', _('Ports of one host'),
        _('Alert when a device fails to connect to this many ports of one host within 5 minutes.'),
        2, 1000, 50);
    addModuleNumber(s, 'flows', 'scan_hosts_inside', _('Hosts inside'),
        _('Alert when a device fails to connect to the same port on this many hosts of the monitored networks within 5 minutes.'),
        2, 1000, 10);
    addModuleNumber(s, 'flows', 'scan_hosts_outside', _('Hosts outside'),
        _('Alert when a device fails to connect to the same port on this many hosts outside the monitored networks within 5 minutes.'),
        2, 1000, 30);
}

/* Whether @p name is a host name, by the rule of marmotd: labels of 1 to 63 letters, digits and
 * hyphens with no hyphen at either end, at most 253 characters in all. */
function validHostName(name) {
    return name.length >= 1 && name.length <= 253 &&
        name.split('.').every(label => /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
}

/* Whether @p name is the name of an e-mail server: a host name whose last label is not a number,
 * which rules out every form of an address (127.1 and 2130706433 too). The certificate of the
 * server is matched by name. */
function validServer(name) {
    return validHostName(name) && !/^[0-9]+$/.test(name.slice(name.lastIndexOf('.') + 1));
}

/* Whether @p address is an e-mail address, by the rule of marmotd: at most 254 characters, a
 * local part of at most 64 characters that is a dot-atom, an at sign and a host name. */
function validAddress(address) {
    const at = address.indexOf('@');
    const atom = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+";

    if (at < 0 || address.length > 254 || at > 64)
        return false;

    return new RegExp('^' + atom + '(\\.' + atom + ')*$').test(address.slice(0, at)) &&
        validHostName(address.slice(at + 1));
}

/* The most bytes of the username and of the password of an e-mail channel. */
const MAX_LOGIN_BYTES = 128;

/* Checks that @p value, a username or a password, is at most MAX_LOGIN_BYTES bytes in UTF-8. */
function validLogin(section_id, value) {
    return new TextEncoder().encode(value).length <= MAX_LOGIN_BYTES ||
        _('Expecting: %s').format(_('at most %d bytes').format(MAX_LOGIN_BYTES));
}

/* The most recipients of an e-mail channel. */
const MAX_RECIPIENTS = 10;

/* The longest name of a switch, which is the name of its section. */
const MAX_SWITCH_NAME = 64;

/* The title and the text of each module that marmotd reports, by its name. */
const MODULES = {
    links: {
        title: _('Interfaces (links)'),
        text: _('Reads the networks and the router ports with their link state, counters and the ' +
            'WAN rate. When it is off, they stop updating. The alerts about them ("Port down", ' +
            '"Speed changed", "High error rate", "WAN down" and "WAN saturated") are closed as ' +
            'no longer monitored and nothing is raised from the last known state. Discovery can ' +
            'go on with the last known networks. After a restart of marmotd with the module ' +
            'off, only known devices on managed switches may still be seen.')
    },
    neighbors: {
        title: _('Neighbors (neighbors)'),
        text: _('Finds devices in the neighbor table and the bridge FDB, tells the router port ' +
            'of each and probes important devices that went quiet. When it is off, Marmot stops ' +
            'tracking which router port each device is connected to. Wi-Fi associations and ' +
            'observed DHCP leases still find devices and managed switches still see known ones. ' +
            'A wired device that none of them sees may go offline and, if it is important, may ' +
            'raise "Device gone".')
    },
    dhcp: {
        title: _('DHCP leases (dhcp)'),
        text: _('Reads the DHCP leases with their host names and client IDs. When it is off, ' +
            'they stop updating. "IP address without lease" is closed as no longer monitored ' +
            'and not raised, so a valid IPv4 address raises no false one. A device with a ' +
            'randomized MAC address may still raise an extra "New device".')
    },
    wifi: {
        title: _('Wi-Fi (wifi)'),
        text: _('Provides the stations associated with the access points and how busy each ' +
            'radio channel is. When it is off, the Wi-Fi stations are no longer tracked, the ' +
            'channel load is not measured and "Wi-Fi channel overloaded" is not raised.')
    },
    traffic: {
        title: _('Device traffic (traffic)'),
        text: _('Counts the bytes each device received and sent, from the connection tracking ' +
            'of the router. When it is off, the traffic of the devices is not measured and ' +
            '"Device traffic" is not raised.')
    },
    system: {
        title: _('Router resources (system)'),
        text: _('Reads the CPU load, memory use, load average, temperature and flash storage of ' +
            'the router. When it is off, these readings stop and the router resource alerts are ' +
            'not raised.')
    },
    link_rules: {
        title: _('Link alerts (link_rules)'),
        text: _('Raises the alerts "Port down", "Speed changed", "WAN down", "High error rate" ' +
            'and "Device moved". When it is off, none of them is raised and the open ones are ' +
            'closed as no longer monitored.')
    },
    inventory_rules: {
        title: _('Device alerts (inventory_rules)'),
        text: _('Raises the alerts "New device", "Device gone", "IP address without lease" and ' +
            '"New open port". When it is off, none of them is raised and the open ones are ' +
            'closed as no longer monitored.')
    },
    load_rules: {
        title: _('Load alerts (load_rules)'),
        text: _('Raises the alerts "WAN saturated", "Device traffic" and "Wi-Fi channel ' +
            'overloaded". When it is off, none of them is raised and the open ones are closed ' +
            'as no longer monitored.')
    },
    resource_rules: {
        title: _('Router resource alerts (resource_rules)'),
        text: _('Raises the alerts "High CPU load", "High memory use", "High temperature" and ' +
            '"Low storage". When it is off, none of them is raised and the open ones are closed ' +
            'as no longer monitored.')
    },
    flows: {
        title: _('Flows (flows)'),
        text: _('Analyzes the network flows for the open ports, SSH banners, mDNS names, ' +
            'operating systems and models of the devices, keeps their flow statistics and ' +
            'raises "Scan". When it is off, none of that is updated, the flow statistics are ' +
            'dropped, and "Scan" and "New open port" are not raised.')
    },
    snmp: {
        title: _('Switches (snmp)'),
        text: _('Polls the managed switches over SNMP for their ports, LLDP neighbors and the ' +
            'switch port of each device. When it is off, the switch ports are no longer ' +
            'monitored. The alerts about them ("Port down", "Speed changed", "High error rate" ' +
            'and "Switch unreachable") are closed as no longer monitored, and a device that ' +
            'falls back to its router port raises no false "Device moved".')
    }
};

/* Adds the list of the switches of the module snmp to the Modules tab of @p s. */
function addSwitches(s) {
    const o = s.taboption('modules', form.SectionValue, '_switches', form.GridSection,
        'snmp_target');
    const n = o.subsection;

    n.addremove = true;
    n.anonymous = false;
    n.nodescriptions = true;
    n.addbtntitle = _('Add switch');
    n.modaltitle = section_id => _('Switch') + ' » ' + section_id;
    n.description = _('The managed switches that the module snmp polls. The name of a row is the ' +
        'name of the switch in Marmot.');

    // The name is the name of the section, which the form checks as a name in the configuration.
    const add = n.handleAdd;

    n.handleAdd = function(ev, name) {
        if (name && name.length > MAX_SWITCH_NAME) {
            common.notify(_('The name can have at most %d characters.').format(MAX_SWITCH_NAME),
                'warning');
            return null;
        }

        return add.call(this, ev, name);
    };

    let f = n.option(form.Value, 'address', _('Address'),
        _('The IPv4 or IPv6 address of the switch, not a host name.'));
    f.datatype = 'ipaddr("nomask")';
    f.rmempty = false;

    f = n.option(form.Value, 'community', _('Community'),
        _('The SNMPv2c community, for reading. It travels in clear text.'));
    f.rmempty = false;
    f.modalonly = true;

    f = n.option(form.Value, 'port', _('Port'), _('The UDP port of the agent.'));
    f.datatype = 'range(1,65535)';
    f.placeholder = '161';
    f.optional = true;

    f = n.option(form.Value, 'interval_s', _('Interval'),
        _('Seconds from the end of a poll to the start of the next. From %d to %d.')
            .format(10, 120));
    f.datatype = 'and(uinteger,range(10,120))';
    f.placeholder = '60';
    f.optional = true;
}

return view.extend({
    load() {
        return Promise.all([ L.resolveDefault(common.callStatus(), {}), uci.load('marmot') ]);
    },

    render([ status ]) {
        this.channels = channelsOf(status);
        this.modules = {};
        for (const module of status.modules || [])
            this.modules[module.name] = module;

        const m = new form.Map('marmot', _('Marmot configuration'),
            _('Every alert and every resolution is written to the system log. The notification channels add the alerts to external services.'));

        const s = m.section(form.NamedSection, 'main', 'main');

        s.tab('general', _('General'));
        s.tab('notifications', _('Notifications'));
        s.tab('modules', _('Modules'));
        s.tab('advanced', _('Advanced'));

        let o = s.taboption('general', widgets.NetworkSelect, 'network',
            _('Monitored networks'), _('The networks whose devices are watched.'));
        o.multiple = true;
        o.nocreate = true;
        o.novirtual = true;
        o.default = 'lan';
        o.optional = true;

        o = s.taboption('general', widgets.NetworkSelect, 'wan_interface',
            _('WAN interface'),
            _('The network that is the WAN. Its outages and its load are watched.'));
        o.nocreate = true;
        o.novirtual = true;
        o.default = 'wan';
        o.optional = true;

        o = s.taboption('general', form.Value, 'storage', _('Storage directory'),
            _('Where the state is kept. A USB disk or NAS keeps more history. Marmotd must be restarted to use a new one.'));
        o.placeholder = '/etc/marmot';
        o.optional = true;
        o.validate = (section_id, value) =>
            value === '' || /^\/\S*$/.test(value) ||
                _('Expecting: %s').format(_('an absolute path'));

        addNumber(s, 'general', 'hold_min', _('Hold time'),
            _('Measured problems (CPU, memory, temperature, storage, WAN and device traffic, port errors, Wi-Fi channel) must last this long before they alert, and must be gone this long before they clear.'),
            1, 1440, 15);

        inModule(addNumber(s, 'general', 'wan_download_mbps', _('WAN download speed'),
            _('The speed of the WAN in Mbit/s. Without it the WAN rules are off.'), 1, 100000,
            _('not set')), 'load_rules');
        inModule(addNumber(s, 'general', 'wan_upload_mbps', _('WAN upload speed'),
            _('The speed of the WAN in Mbit/s. Without it the WAN rules are off.'), 1, 100000,
            _('not set')), 'load_rules');

        o = s.taboption('notifications', form.SectionValue, '_notifiers', form.GridSection,
            'notifier');

        const n = o.subsection;

        n.addremove = true;
        n.anonymous = false;
        n.nodescriptions = true;
        n.addbtntitle = _('Add channel');

        n.renderRowActions = (section_id) => {
            const tdEl = form.GridSection.prototype.renderRowActions.call(n, section_id,
                _('Edit'));

            tdEl.lastChild.prepend(E('button', {
                'class': 'cbi-button cbi-button-neutral',
                'click': ui.createHandlerFn(this, 'handleTest', n, section_id),
                'disabled': n.map.readonly || null
            }, [ _('Send test') ]), ' ');

            return tdEl;
        };

        n.modaltitle = section_id => _('Notification channel') + ' » ' + section_id;

        o = n.option(form.Flag, 'enabled', _('Enabled'));
        o.default = o.enabled;
        o.editable = true;

        o = n.option(form.ListValue, 'type', _('Type'));
        o.value('discord', _('Discord'));
        o.value('slack', _('Slack'));
        o.value('mattermost', _('Mattermost'));
        o.value('webhook', _('Generic webhook'));
        // The type is missing without the plugin and while marmotd waits for the storage.
        if ((status.channel_types || []).includes('email'))
            o.value('email', _('E-mail'));
        o.default = 'discord';
        o.rmempty = false;
        // The type decides whether http:// is allowed, so the URL is checked again.
        o.onchange = function(ev, section_id) {
            const url = this.section.getUIElement(section_id, 'url');

            if (url)
                url.triggerValidation();
        };

        o = n.option(form.Value, 'url', _('Webhook URL'),
            _('The address of the webhook. Mattermost and a generic webhook also accept http:// ' +
                'for a server in the local network, the messages then cross the network ' +
                'unencrypted.'));
        o.rmempty = false;
        o.modalonly = true;
        for (const type of [ 'discord', 'slack', 'mattermost', 'webhook' ])
            o.depends('type', type);
        // A function, so that this is the option of the dialog, whose section holds the type.
        o.validate = function(section_id, value) {
            const type = this.section.formvalue(section_id, 'type');

            if ((type === 'mattermost' || type === 'webhook') && /^http:\/\/\S+$/.test(value))
                return true;

            return /^https:\/\/\S+$/.test(value) ||
                _('Expecting: %s').format(_('an address starting with https://'));
        };

        o = n.option(form.Value, 'server', _('SMTP server'),
            _('The host name of the server, not its address. Its certificate must be valid for it.'));
        o.depends('type', 'email');
        o.rmempty = false;
        o.modalonly = true;
        o.validate = (section_id, value) => validServer(value) ||
            _('Expecting: %s').format(_('a host name'));

        o = n.option(form.ListValue, 'security', _('Security'),
            _('Both encrypt the connection and check the certificate of the server.'));
        o.depends('type', 'email');
        o.value('starttls', _('STARTTLS, port 587'));
        o.value('tls', _('TLS, port 465'));
        o.default = 'starttls';
        o.rmempty = false;
        o.modalonly = true;

        o = n.option(form.Value, 'port', _('Port'),
            _('Optional. The default is 587 for STARTTLS and 465 for TLS.'));
        o.depends('type', 'email');
        o.datatype = 'range(1,65535)';
        o.optional = true;
        o.modalonly = true;

        o = n.option(form.Value, 'username', _('Username'));
        o.depends('type', 'email');
        o.rmempty = false;
        o.maxlength = MAX_LOGIN_BYTES;
        o.validate = validLogin;
        o.modalonly = true;

        o = n.option(form.Value, 'password', _('Password'));
        o.depends('type', 'email');
        o.password = true;
        o.rmempty = false;
        o.maxlength = MAX_LOGIN_BYTES;
        o.validate = validLogin;
        o.modalonly = true;

        o = n.option(form.Value, 'from', _('Sender'), _('The address that the messages come from.'));
        o.depends('type', 'email');
        o.rmempty = false;
        o.modalonly = true;
        o.validate = (section_id, value) => validAddress(value) ||
            _('Expecting: %s').format(_('an e-mail address'));

        o = n.option(form.DynamicList, 'to', _('Recipients'),
            _('The addresses that get the messages, 1 to 10.'));
        o.depends('type', 'email');
        o.rmempty = false;
        o.modalonly = true;
        o.validate = function(section_id, value) {
            // The list itself is validated too, with an empty value. Only an entry is checked.
            if (value === '')
                return true;

            const others = (this.formvalue(section_id) || []).filter(v => v !== value);

            if (others.length >= MAX_RECIPIENTS)
                return _('Expecting: %s').format(_('at most 10 addresses'));

            return validAddress(value) || _('Expecting: %s').format(_('an e-mail address'));
        };

        o = n.option(form.ListValue, 'min_severity', _('Least serious alert'));
        o.value('info', _('Info'));
        o.value('warning', _('Warning'));
        o.value('critical', _('Critical'));
        o.default = 'info';

        o = n.option(form.ListValue, 'detail_level', _('Details'),
            _('Minimal sends no addresses, host names or details, only the alert and a device by ' +
                'the name you gave it, for chat services that must not get the data of people.'));
        o.value('full', _('Full'));
        o.value('minimal', _('Minimal'));
        o.default = 'full';
        o.modalonly = true;

        o = n.option(form.DummyValue, '_delivery', _('Delivery'));
        o.renderWidget = (section_id) => E('span', {
            'class': 'marmot-delivery',
            'data-channel': section_id
        }, [ this.deliveryText(section_id) ]);

        // Every module that marmotd reports has its switch.
        for (const module of status.modules || []) {
            const name = module.name;

            const known = common.ownValue(MODULES, name);
            const state = '%h'.format(this.moduleText(name));

            o = s.taboption('modules', form.Flag, '_mod_' + name,
                known ? known.title : '%h'.format(name),
                known ? '%s<br />%s'.format(known.text, state) : state);
            o.ucioption = 'enabled';
            o.default = o.enabled;
            inModule(o, name);
        }

        addNumber(s, 'advanced', 'max_devices', _('Most devices'),
            _('The device limit of the inventory, lowered to what the memory holds.'), 2, 0,
            _('by memory'));
        addNumber(s, 'advanced', 'inventory_max_kib', _('Inventory size'),
            _('The size of the inventory file, in KiB.'), 64, 0, _('5 % of the storage'));
        addNumber(s, 'advanced', 'alerts_max_kib', _('Alerts size'),
            _('The size of the alerts file, in KiB.'), 64, 0, _('2.5 % of the storage'));
        addNumber(s, 'advanced', 'offline_after_min', _('Offline after'),
            _('Minutes without a sighting until a device is offline.'), 2, 1440, 10);
        addNumber(s, 'advanced', 'forget_after_days', _('Forget after'),
            _('Days without a sighting until a device that has no name, note or mark is forgotten.'),
            1, 3650, 30);
        addNumber(s, 'advanced', 'snapshot_interval_min', _('Save every'),
            _('Minutes between the writes of the inventory and the alerts.'), 15, 10080, 240);
        addNumber(s, 'advanced', 'important_snapshot_interval_min', _('Save sooner every'),
            _('Minutes between the writes after a new device or an alert, at most the interval above.'),
            1, 1440, 15);
        addNumber(s, 'advanced', 'flap_window_min', _('Flap window'),
            _('WAN, port, offline device, switch and DHCP lease alerts clear only after the problem has been gone this long, so a short flap sends no messages. Measured problems use the hold time instead. 0 clears them at once.'),
            0, 60, 5);
        addNumber(s, 'advanced', 'max_alerts', _('Alerts kept'),
            _('The number of alerts in the history. Marmotd must be restarted to use a new value.'),
            100, 10000, 1000);
        addNumber(s, 'advanced', 'max_annotations', _('Most annotations'),
            _('The number of device names and notes, at most half of the devices.'), 1, 0,
            _('half of the devices'));
        addNumber(s, 'advanced', 'max_ignore_rules', _('Most ignore rules'),
            _('The number of ignore rules.'), 1, 1000, 100);
        addNumber(s, 'advanced', 'mount_wait_s', _('Wait for the storage'),
            _('Seconds to wait at start for a disk that is not mounted yet, 0 does not wait. Marmotd must be restarted to use a new value.'),
            0, 3600, 120);

        addAnalyzers(s, uci.get('marmot', 'main', 'hold_min') || '15');

        // The options of the module are shown while marmotd lists it.
        if (this.modules.flows)
            addScanDetection(s);

        // So are the switches of the module snmp, also when it is off or has failed.
        if (this.modules.snmp)
            addSwitches(s);

        poll.add(() => common.callStatus().then(next => {
            this.channels = channelsOf(next);
            this.updateDelivery();
        }), 10);

        return m.render();
    },

    /* Returns how the module @p name is doing, as text. */
    moduleText(name) {
        const module = this.modules[name];

        if (!module)
            return _('Not known to marmotd');

        return module.enabled ? (module.message ? '%s: %s'.format(module.state, module.message)
            : module.state) : _('disabled');
    },

    /* Returns how the channel @p name is doing, as text. */
    deliveryText(name) {
        const channel = this.channels[name];

        if (!channel)
            return _('Not known to marmotd yet');

        const parts = [ _('%d sent').format(channel.sent || 0) ];

        if (channel.last_success)
            parts.push(_('last success %s').format(common.formatTime(channel.last_success)));
        if (channel.last_error)
            parts.push(_('last error: %s').format(channel.last_error));

        return parts.join(', ');
    },

    /* Shows the delivery of every channel row. */
    updateDelivery() {
        for (const el of document.querySelectorAll('.marmot-delivery'))
            el.textContent = this.deliveryText(el.getAttribute('data-channel'));
    },

    /* Sends a test message to the channel @p section_id and shows how it went. */
    async handleTest(section, section_id) {
        // The daemon tests the channel that it has loaded, not what the form shows.
        const changes = await uci.changes();
        const edited = section.children.some(o => o.getUIElement(section_id)?.isChanged());

        if (edited || (changes.marmot || []).length > 0) {
            common.notify(_('There are unsaved changes. Save and apply them, then send the test.'),
                'warning');
            return;
        }

        if (!channelsOf(await common.callStatus())[section_id]) {
            common.notify(_('Marmotd does not know this channel yet. Save and apply it first.'),
                'warning');
            return;
        }

        try {
            await callTestNotification(section_id);
        } catch (e) {
            common.notify(_('The test failed: %s').format(e.message || e), 'danger');
            return;
        }

        // A helper process of marmotd sends the request. It gives up after 10 seconds and is
        // killed after 15.
        for (let tries = 0; tries < 20; tries++) {
            await delay(1000);
            const now = channelsOf(await common.callStatus())[section_id];

            if (!now)
                break;
            this.channels[section_id] = now;
            this.updateDelivery();

            if (now.test_state == 'sent') {
                common.notify(_('The test message was sent.'), 'info');
                return;
            }
            if (now.test_state == 'failed') {
                common.notify(_('The test message failed: %s').format(now.test_error), 'danger');
                return;
            }
        }

        common.notify(_('There is no answer from the service yet.'), 'warning');
    }
});
