'use strict';
'require baseclass';
'require form';
'require marmot.config.options as options';
'require marmot.elements as elements';
'require marmot.format as format';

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
            'of each and probes watched devices that went quiet. When it is off, Marmot stops ' +
            'tracking which router port each device is connected to. Wi-Fi associations and ' +
            'observed DHCP leases still find devices and managed switches still see known ones. ' +
            'A wired device that none of them sees may go offline and, if it is watched, may ' +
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
            'radio channel is. When it is off, the Wi-Fi stations are no longer tracked and the ' +
            'channel load is not measured. "Wi-Fi channel overloaded" is closed as no longer ' +
            'monitored and not raised.')
    },
    traffic: {
        title: _('Device traffic (traffic)'),
        text: _('Counts the bytes each device received and sent, from the connection tracking ' +
            'of the router. When it is off, the traffic of the devices is not measured. "Device ' +
            'traffic" is closed as no longer monitored and not raised.')
    },
    system: {
        title: _('Router resources (system)'),
        text: _('Reads the CPU load, memory use, load average, temperature and flash storage of ' +
            'the router. When it is off, these readings stop. The router resource alerts ("High CPU ' +
            'load", "High memory use", "High temperature" and "Low storage") are closed as no ' +
            'longer monitored and not raised.')
    },
    link_rules: {
        title: _('Link alerts (link_rules)'),
        text: _('Raises the alerts "Port down", "Speed changed", "WAN down", "High error rate" ' +
            'and "Device moved". When it is off, none of them is raised and the open ones are ' +
            'closed as no longer monitored.')
    },
    inventory_rules: {
        title: _('Device alerts (inventory_rules)'),
        text: _('Raises the alerts "New device" (off by default), "Device gone", ' +
            '"IP address without lease" and "New open port". When it is off, none of them is ' +
            'raised and the open ones are closed as no longer monitored.')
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
            'operating systems and models of the devices, keeps their flow statistics, ' +
            'raises "Scan" and, with the blocklists that you add, "Contact with a listed ' +
            'address". When it is off, none of that is updated, the flow statistics are ' +
            'dropped, the blocklists are not used, and "Scan", "Contact with a listed ' +
            'address" and "New open port" are not raised.')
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

return baseclass.extend({
    /* Tells whether @p name is the name of a module, installed or not. */
    known(name) {
        return format.ownValue(MODULES, name) != null;
    },

    /* Returns the title of the module @p name, or the name if it has none. */
    title(name) {
        const known = format.ownValue(MODULES, name);

        return known ? known.title : name;
    },

    /* Returns the markup of the element that update() fills with the state of the module @p name. */
    stateMarkup(name) {
        return '<span class="marmot-module-state" data-module="%h"></span>'.format(name);
    },

    /* Adds the switch of every module that marmotd reports to the Modules tab of @p s. The state
     * of a module comes first, filled in by update(), then the description. */
    add(s, status) {
        // Every module that marmotd reports has its switch.
        for (const module of status.modules || []) {
            const name = module.name;

            const known = format.ownValue(MODULES, name);
            const state = this.stateMarkup(name);

            const o = s.taboption('modules', form.Flag, '_mod_' + name,
                known ? known.title : '%h'.format(name),
                known ? '%s%s'.format(state, known.text) : state);
            o.ucioption = 'enabled';
            o.default = o.enabled;
            options.inModule(o, name);
        }
    },

    /* Shows how every module is doing, in the elements of the states inside @p root, as the
     * badge of its state and its message. The message comes from the daemon, so it is only set as
     * text. */
    update(status, root) {
        const modules = {};

        for (const module of status.modules || [])
            modules[module.name] = module;

        for (const el of root.querySelectorAll('.marmot-module-state')) {
            const module = format.ownValue(modules, el.getAttribute('data-module'));

            if (!module)
                el.textContent = _('Not known to marmotd');
            else
                el.replaceChildren(elements.moduleBadge(module), ' ',
                    E('span', { 'class': 'marmot-module-message' }, [ module.message || '' ]));
        }
    }
});
