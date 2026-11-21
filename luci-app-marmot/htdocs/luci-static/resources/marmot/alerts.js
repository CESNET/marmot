'use strict';
'require baseclass';
'require ui';
'require marmot.api as api';
'require marmot.elements as elements';
'require marmot.format as format';

/* The kind of the badge of a severity. */
const SEVERITY_KINDS = {
    critical: 'danger',
    warning: 'warning',
    info: 'info'
};

/* The kind of the badge of a state of an alert, by the closure of a closed alert. */
const STATE_KINDS = {
    open: 'danger',
    pending: 'warning',
    recovered: 'ok',
    untracked: 'muted',
    ignored: 'muted',
    disregarded: 'muted',
    event: 'info'
};

return baseclass.extend({
    /* Returns the button that disregards the open alert @p alert, or an empty text if it cannot be
     * disregarded. @p readonly disables it, and @p done is called after the alert was
     * disregarded. */
    disregardButton(alert, readonly, done) {
        if (!alert.disregardable)
            return '';

        return E('button', {
            'class': 'cbi-button',
            'disabled': readonly ? true : null,
            'click': ev => {
                ev.stopPropagation();
                this.showDisregard(alert, done);
            }
        }, [ _('Disregard') ]);
    },

    /* Asks before the alert @p alert is disregarded. */
    showDisregard(alert, done) {
        const texts = {
            port_down: _('Accept that this port stays disconnected? Its next disconnection after the link comes back alerts again.'),
            speed_changed: _('Accept the current speed of this port as its expected speed? A later change, also back to the former speed, alerts again.')
        };
        const text = format.ownValue(texts, alert.alert_type) || _('Disregard this alert?');

        ui.showModal(_('Disregard alert'), [
            E('p', {}, [ text ]),
            E('div', { 'class': 'right' }, [
                E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Cancel') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-positive',
                    'click': ui.createHandlerFn(this, 'handleDisregard', alert.id, done)
                }, [ _('Disregard') ])
            ])
        ]);
    },

    /* Disregards the alert @p id and calls @p done. */
    handleDisregard(id, done) {
        return api.callAlertDisregard(id).then(() => {
            ui.hideModal();
            return done();
        }).catch(e => {
            ui.hideModal();
            elements.notify(_('The alert could not be disregarded: %s').format(e.message || e),
                'danger');
        });
    },

    /* Returns the state of @p alert as text. */
    stateText(alert) {
        if (alert.open) {
            return alert.resolution_pending ? _('open, resolution pending') : _('open');
        }

        if (alert.resolved) {
            if (alert.closure == 'ignored')
                return _('ignored');

            if (alert.closure == 'disregarded')
                return _('disregarded');

            return alert.closure == 'untracked' ? _('no longer monitored') : _('resolved');
        }

        return _('event');
    },

    /* Returns the badge of the state of @p alert. */
    stateBadge(alert) {
        const key = alert.open ? (alert.resolution_pending ? 'pending' : 'open')
            : (alert.resolved ? alert.closure : 'event');

        return elements.badge(format.ownValue(STATE_KINDS, key) || 'ok', this.stateText(alert));
    },

    /* Returns the alert type @p type as words, such as "New device". The labels are the
     * titles of src/core/alert_type.cc. */
    typeLabel(type) {
        const labels = {
            new_device: _('New device'),
            device_gone: _('Device gone'),
            ip_without_lease: _('IP address without lease'),
            new_open_port: _('New open port'),
            port_down: _('Port down'),
            speed_changed: _('Speed changed'),
            error_rate: _('High error rate'),
            wan_down: _('WAN down'),
            device_moved: _('Device moved'),
            cpu_high: _('High CPU load'),
            ram_high: _('High memory use'),
            temperature_high: _('High temperature'),
            storage_low: _('Low storage'),
            wan_saturated: _('WAN saturated'),
            device_traffic: _('Device traffic'),
            wifi_channel_overloaded: _('Wi-Fi channel overloaded'),
            scan: _('Scan'),
            switch_unreachable: _('Switch unreachable')
        };

        return format.ownValue(labels, type) || String(type || '').replace(/_/g, ' ');
    },

    /* Returns the subject @p subject of an alert as text. */
    subjectText(subject) {
        switch (subject ? subject.kind : 'none') {
        case 'mac':
            return subject.mac;
        case 'ip':
            return subject.ip;
        case 'port':
            return subject.switch ? '%s / %s'.format(subject.switch, subject.port) : subject.port;
        case 'switch':
            return _('switch %s').format(subject.switch);
        case 'network':
            return _('network %s').format(subject.network);
        default:
            return _('router');
        }
    },

    /* Returns the kind of the badge of the severity @p severity. */
    severityKind(severity) {
        return format.ownValue(SEVERITY_KINDS, severity) || 'muted';
    },

    /* Returns the label of the severity of @p alert, with the highest one it reached if that is
     * above the current one. */
    severityLabel(alert) {
        const order = [ 'info', 'warning', 'critical' ];
        const higher = order.indexOf(alert.peak) > order.indexOf(alert.severity);

        return E('span', {}, [
            elements.badge(this.severityKind(alert.severity), format.orDash(alert.severity)),
            higher ? ' ' + _('highest: %s').format(alert.peak) : ''
        ]);
    }
});
