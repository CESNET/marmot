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

/* Shows @p text as a notification of the kind @p type, which is info, warning or danger. */
function notify(text, type) {
    ui.addNotification(null, E('p', {}, [ text ]), type);
}

/* Adds the number option @p name to the Advanced tab of @p section, from @p min to @p max (0 for
 * no maximum), and describes it with @p text, the range and the @p fallback that the daemon
 * uses. */
function addNumber(section, name, title, text, min, max, fallback) {
    const o = section.taboption('advanced', form.Value, name, title,
        text + ' ' + (max ? _('From %d to %d.').format(min, max) : _('At least %d.').format(min)));

    o.datatype = max ? 'and(uinteger,range(%d,%d))'.format(min, max)
        : 'and(uinteger,min(%d))'.format(min);
    o.placeholder = fallback;
    o.optional = true;

    return o;
}

return view.extend({
    load() {
        return L.resolveDefault(common.callStatus(), {});
    },

    render(status) {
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

        o = s.taboption('general', form.Value, 'storage', _('Storage directory'),
            _('Where the state is kept. A USB disk or NAS keeps more history. Marmotd must be restarted to use a new one.'));
        o.placeholder = '/etc/marmot';
        o.optional = true;
        o.validate = (section_id, value) =>
            value === '' || /^\/\S*$/.test(value) ||
                _('Expecting: %s').format(_('an absolute path'));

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
        o.default = 'discord';
        o.rmempty = false;

        o = n.option(form.Value, 'url', _('Webhook URL'), _('The address of the webhook.'));
        o.rmempty = false;
        o.modalonly = true;
        o.validate = (section_id, value) =>
            /^https:\/\/\S+$/.test(value) ||
                _('Expecting: %s').format(_('an address starting with https://'));

        o = n.option(form.ListValue, 'min_severity', _('Least serious alert'));
        o.value('info', _('Info'));
        o.value('warning', _('Warning'));
        o.value('critical', _('Critical'));
        o.default = 'info';

        o = n.option(form.DummyValue, '_delivery', _('Delivery'));
        o.renderWidget = (section_id) => E('span', {
            'class': 'marmot-delivery',
            'data-channel': section_id
        }, [ this.deliveryText(section_id) ]);

        // Every module that marmotd reports has its switch. The section of the module is made
        // when it is first changed, because uci.set ignores a section that does not exist.
        for (const module of status.modules || []) {
            const name = module.name;

            o = s.taboption('modules', form.Flag, '_mod_' + name, '%h'.format(name),
                '%h'.format(this.moduleText(name)));
            o.ucisection = name;
            o.ucioption = 'enabled';
            o.default = o.enabled;
            o.write = function(section_id, value) {
                if (uci.get('marmot', name) == null)
                    uci.add('marmot', 'module', name);

                return form.Flag.prototype.write.call(this, section_id, value);
            };
        }

        addNumber(s, 'max_devices', _('Most devices'),
            _('The device limit of the inventory, lowered to what the memory holds.'), 2, 0,
            _('by memory'));
        addNumber(s, 'inventory_max_kib', _('Inventory size'),
            _('The size of the inventory file, in KiB.'), 64, 0, _('5 % of the storage'));
        addNumber(s, 'alerts_max_kib', _('Alerts size'),
            _('The size of the alerts file, in KiB.'), 64, 0, _('2.5 % of the storage'));
        addNumber(s, 'offline_after_min', _('Offline after'),
            _('Minutes without a sighting until a device is offline.'), 2, 1440, 10);
        addNumber(s, 'forget_after_days', _('Forget after'),
            _('Days without a sighting until a device that has no name, note or mark is forgotten.'),
            1, 3650, 30);
        addNumber(s, 'snapshot_interval_min', _('Save every'),
            _('Minutes between the writes of the inventory and the alerts.'), 15, 10080, 240);
        addNumber(s, 'important_snapshot_interval_min', _('Save sooner every'),
            _('Minutes between the writes after a new device or an alert, at most the interval above.'),
            1, 1440, 15);
        addNumber(s, 'flap_window_min', _('Hold back a resolution for'),
            _('Minutes that the end of a problem waits before it is reported, 0 reports it at once.'),
            0, 60, 5);
        addNumber(s, 'max_alerts', _('Alerts kept'),
            _('The number of alerts in the history. Marmotd must be restarted to use a new value.'),
            100, 10000, 1000);
        addNumber(s, 'max_annotations', _('Most annotations'),
            _('The number of device names and notes, at most half of the devices.'), 1, 0,
            _('half of the devices'));
        addNumber(s, 'max_ignore_rules', _('Most ignore rules'),
            _('The number of ignore rules.'), 1, 1000, 100);
        addNumber(s, 'mount_wait_s', _('Wait for the storage'),
            _('Seconds to wait at start for a disk that is not mounted yet, 0 does not wait. Marmotd must be restarted to use a new value.'),
            0, 3600, 120);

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
            notify(_('There are unsaved changes. Save and apply them, then send the test.'),
                'warning');
            return;
        }

        if (!channelsOf(await common.callStatus())[section_id]) {
            notify(_('Marmotd does not know this channel yet. Save and apply it, then send the test.'),
                'warning');
            return;
        }

        try {
            await callTestNotification(section_id);
        } catch (e) {
            notify(_('The test failed: %s').format(e.message || e), 'danger');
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
                notify(_('The test message was sent.'), 'info');
                return;
            }
            if (now.test_state == 'failed') {
                notify(_('The test message failed: %s').format(now.test_error), 'danger');
                return;
            }
        }

        notify(_('There is no answer from the service yet.'), 'warning');
    }
});
