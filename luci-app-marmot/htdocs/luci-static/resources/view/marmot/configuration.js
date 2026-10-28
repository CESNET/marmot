'use strict';
'require form';
'require poll';
'require rpc';
'require uci';
'require ui';
'require view';

const callStatus = rpc.declare({
    object: 'marmot',
    method: 'status',
    expect: { '': {} }
});

const callTestNotification = rpc.declare({
    object: 'marmot',
    method: 'test_notification',
    params: [ 'channel' ],
    reject: true
});

function delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

/* Formats the epoch seconds @p seconds as a date and time of the browser. */
function formatTime(seconds) {
    return new Date(seconds * 1000).toLocaleString();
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

return view.extend({
    load() {
        return L.resolveDefault(callStatus(), {});
    },

    render(status) {
        this.channels = channelsOf(status);

        const m = new form.Map('marmot', _('Marmot configuration'),
            _('Every alert and every resolution is written to the system log. The notification channels below add the alerts to external services.'));

        const s = m.section(form.GridSection, 'notifier', _('Notification channels'));
        s.addremove = true;
        s.anonymous = false;
        s.nodescriptions = true;
        s.addbtntitle = _('Add channel');

        s.renderRowActions = (section_id) => {
            const tdEl = form.GridSection.prototype.renderRowActions.call(s, section_id,
                _('Edit'));

            tdEl.lastChild.prepend(E('button', {
                'class': 'cbi-button cbi-button-neutral',
                'click': ui.createHandlerFn(this, 'handleTest', s, section_id),
                'disabled': s.map.readonly || null
            }, [ _('Send test') ]), ' ');

            return tdEl;
        };

        s.modaltitle = section_id => _('Notification channel') + ' » ' + section_id;

        let o = s.option(form.Flag, 'enabled', _('Enabled'));
        o.default = o.enabled;
        o.editable = true;

        o = s.option(form.ListValue, 'type', _('Type'));
        o.value('discord', _('Discord'));
        o.default = 'discord';
        o.rmempty = false;

        o = s.option(form.Value, 'url', _('Webhook URL'),
            _('The address of the webhook. It contains a secret token, so it is hidden until shown with the button.'));
        o.password = true;
        o.rmempty = false;
        o.modalonly = true;
        o.validate = (section_id, value) =>
            /^https:\/\/\S+$/.test(value) ||
                _('Expecting: %s').format(_('an address starting with https://'));

        o = s.option(form.ListValue, 'min_severity', _('Least serious alert'));
        o.value('info', _('Info'));
        o.value('warning', _('Warning'));
        o.value('critical', _('Critical'));
        o.default = 'info';

        o = s.option(form.DummyValue, '_delivery', _('Delivery'));
        o.renderWidget = (section_id) => E('span', {
            'class': 'marmot-delivery',
            'data-channel': section_id
        }, [ this.deliveryText(section_id) ]);

        poll.add(() => callStatus().then(next => {
            this.channels = channelsOf(next);
            this.updateDelivery();
        }), 10);

        return m.render();
    },

    /* Returns how the channel @p name is doing, as text. */
    deliveryText(name) {
        const channel = this.channels[name];

        if (!channel)
            return _('Not known to marmotd yet');

        const parts = [ _('%d sent').format(channel.sent || 0) ];

        if (channel.last_success)
            parts.push(_('last success %s').format(formatTime(channel.last_success)));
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

        if (!channelsOf(await callStatus())[section_id]) {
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
            const now = channelsOf(await callStatus())[section_id];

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
