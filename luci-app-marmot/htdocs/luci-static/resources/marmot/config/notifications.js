'use strict';
'require baseclass';
'require form';
'require ui';
'require uci';
'require marmot.api as api';
'require marmot.config.names as names';
'require marmot.elements as elements';
'require marmot.format as format';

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

/* Returns the label of the value of the list option that this is, for a cell of the grid, or the
 * value itself if it has none. */
function choiceText(section_id) {
    const value = this.cfgvalue(section_id) ?? this.default;
    const choices = this.transformChoices() || {};

    return '%h'.format(choices[value] ?? value);
}

/* The most recipients of an e-mail channel. */
const MAX_RECIPIENTS = 10;

return baseclass.extend({
    channels: {},

    /* Takes the channels from the status @p status that marmotd reported. */
    setChannels(status) {
        this.channels = channelsOf(status);
    },

    /* Adds the notifiers of @p status to the Notifications tab of @p s. */
    add(s, status) {
        let o = s.taboption('notifications', form.SectionValue, '_notifiers', form.GridSection,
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

        elements.namePlaceholder(n, _('Name'));
        names.check(n, 0);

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
        o.textvalue = choiceText;
        // The type decides whether http:// is allowed, so the URL is checked again.
        o.onchange = function(ev, section_id) {
            const url = this.section.getUIElement(section_id, 'url');

            if (url)
                url.triggerValidation();
        };

        o = n.option(form.Value, 'url', _('Webhook URL'),
            _('The address of the webhook, which has a secret token in it. In Discord: Server ' +
                'Settings \u2192 Integrations \u2192 Webhooks \u2192 New Webhook \u2192 Copy ' +
                'Webhook URL. In Slack: an app with Incoming Webhooks. In Mattermost: ' +
                'Integrations \u2192 Incoming Webhooks. ' +
                'Mattermost and a generic webhook also accept http:// for a server in the ' +
                'local network, the messages then cross the network unencrypted.'));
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
        for (const [ name, title ] of api.SEVERITIES)
            o.value(name, title);
        o.default = 'info';
        o.textvalue = choiceText;

        o = n.option(form.ListValue, 'detail_level', _('Details'),
            _('Minimal sends no addresses, host names or details, only the alert and a device by ' +
                'the name you gave it, for chat services that must not get the data of people.'));
        o.value('full', _('Full'));
        o.value('minimal', _('Minimal'));
        o.default = 'full';
        o.modalonly = true;

        o = n.option(form.DummyValue, '_delivery', _('Delivery'));
        // The cell of the list and the dialog show the same, which updateDelivery() refreshes.
        o.renderWidget = o.textvalue = (section_id) => E('span', {
            'class': 'marmot-delivery',
            'data-channel': section_id
        }, [ this.deliveryText(section_id) ]);
    },

    /* Returns how the channel @p name is doing, as text. */
    deliveryText(name) {
        const channel = this.channels[name];

        if (!channel)
            return _('Not known to marmotd yet');

        const parts = [ _('%d sent').format(channel.sent || 0) ];

        // Only the newer of the last delivery and the last failure. A failure wins a tie, and one
        // without a time, so that a problem is never hidden.
        const delivered = channel.last_success;
        const failed = channel.last_error && !(delivered && channel.last_error_time &&
            delivered > channel.last_error_time);

        if (failed)
            parts.push(channel.last_error_time
                ? _('last failed %s: %s').format(format.formatTime(channel.last_error_time),
                    channel.last_error)
                : _('last failed: %s').format(channel.last_error));
        else if (delivered)
            parts.push(_('last delivered %s').format(format.formatTime(delivered)));
        // A test message is no delivery, so it is shown when there is nothing else to show.
        else if (channel.test_state === 'sent')
            parts.push(_('test message sent'));
        else if (channel.test_state === 'failed')
            parts.push(_('test message failed: %s').format(channel.test_error));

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
            elements.notify(
                _('There are unsaved changes. Save and apply them, then send the test.'),
                'warning');
            return;
        }

        if (!channelsOf(await api.callStatus())[section_id]) {
            elements.notify(_('Marmotd does not know this channel yet. Save and apply it first.'),
                'warning');
            return;
        }

        try {
            await api.callTestNotification(section_id);
        } catch (e) {
            // The daemon refuses a test with status 8 while one of the channel is running.
            elements.notify(/ubus code 8\b/.test(String(e && e.message))
                ? _('A test of this channel is still running.')
                : _('The test failed: %s').format(api.errorText(e)), 'danger');
            return;
        }

        // A helper process of marmotd sends the request. It gives up after 10 seconds and is
        // killed after 15.
        for (let tries = 0; tries < 20; tries++) {
            await delay(1000);
            const now = channelsOf(await api.callStatus())[section_id];

            if (!now)
                break;
            this.channels[section_id] = now;
            this.updateDelivery();

            if (now.test_state == 'sent') {
                elements.notify(_('The test message was sent.'), 'info');
                return;
            }
            if (now.test_state == 'failed') {
                elements.notify(_('The test message failed: %s').format(now.test_error), 'danger');
                return;
            }
        }

        elements.notify(_('There is no answer from the service yet.'), 'warning');
    }
});
