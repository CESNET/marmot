'use strict';
'require form';
'require tools.widgets as widgets';
'require poll';
'require uci';
'require view';
'require marmot.api as api';
'require marmot.config.advanced as advanced';
'require marmot.config.blocklists as blocklists';
'require marmot.config.modules as modules';
'require marmot.config.notifications as notifications';
'require marmot.config.options as options';
'require marmot.config.switches as switches';

return view.extend({
    load() {
        return Promise.all([ L.resolveDefault(api.callStatus(), {}), uci.load('marmot') ]);
    },

    render([ status ]) {
        this.status = status;
        notifications.setChannels(status);
        blocklists.setCounters(status);
        this.modules = {};
        for (const module of status.modules || [])
            this.modules[module.name] = module;

        const m = new form.Map('marmot', _('Marmot configuration'),
            _('Every alert and every resolution is written to the system log. The notification channels add the alerts to external services.'));

        const s = m.section(form.NamedSection, 'main', 'main');

        s.tab('general', _('General'));
        s.tab('notifications', _('Notifications'));
        s.tab('modules', _('Modules'));
        // The switches are shown while marmotd lists the module snmp, also when it is off or has
        // failed.
        if (this.modules.snmp)
            s.tab('switches', _('Switches'));
        // The blocklists are shown while marmotd lists the module flows.
        if (this.modules.flows)
            s.tab('blocklists', _('Blocklists'));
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

        options.addNumber(s, 'general', 'hold_min', _('Hold time'),
            _('Measured problems (CPU, memory, temperature, storage, WAN and device traffic, port errors, Wi-Fi channel) must last this long before they alert, and must be gone this long before they clear. In minutes.'),
            1, 1440, 15);

        options.inModule(options.addNumber(s, 'general', 'wan_download_mbps',
            _('WAN download speed'),
            _('The speed of the WAN in Mbit/s. Without it the WAN rules are off.'), 1, 100000,
            _('not set')), 'load_rules');
        options.inModule(options.addNumber(s, 'general', 'wan_upload_mbps',
            _('WAN upload speed'),
            _('The speed of the WAN in Mbit/s. Without it the WAN rules are off.'), 1, 100000,
            _('not set')), 'load_rules');

        notifications.add(s, status);

        modules.add(s, status);

        advanced.add(s);

        // The options of the module are shown while marmotd lists it.
        if (this.modules.flows)
            advanced.addFlows(s);

        if (this.modules.snmp)
            switches.add(s);

        if (this.modules.flows)
            blocklists.add(s);

        poll.add(() => this.load().then(([ next ]) => {
            this.status = next;
            notifications.setChannels(next);
            notifications.updateDelivery();
            blocklists.setCounters(next);
            blocklists.updateState();
            modules.update(next, document);
        }), 10);

        return m.render().then(node => {
            modules.update(status, node);

            // The Modules, Switches and Blocklists tabs are made from the status.
            return status.version ? node : E('div', {}, [
                E('div', { 'class': 'alert-message warning' }, [
                    _('Marmot is unavailable. The state of the modules and the managed switches ' +
                        'is shown while it runs.')
                ]),
                node
            ]);
        });
    },

    // Saving and resetting draw the form again, which empties the module states.
    handleSave(ev) {
        return this.super('handleSave', [ ev ]).then(() => modules.update(this.status, document));
    },

    handleReset(ev) {
        return this.super('handleReset', [ ev ]).then(() => modules.update(this.status, document));
    }
});
