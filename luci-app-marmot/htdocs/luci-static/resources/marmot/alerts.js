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

/* Returns the details of @p alert as lines of "name: value". The text comes from the network, so
 * it is only set as text. */
function detailsOf(alert) {
    const lines = [];

    for (const key of Object.keys(alert.details || {}))
        lines.push(E('div', {}, [ '%s: %s'.format(key, alert.details[key]) ]));

    return E('div', {}, lines.length ? lines : [ '-' ]);
}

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

    /* Returns the button that asks what the alert @p alert is to be ignored for. @p readonly
     * disables it, and @p done is called after the rule was added. */
    ignoreButton(alert, readonly, done) {
        return E('button', {
            'class': 'cbi-button',
            'disabled': readonly ? true : null,
            'click': () => this.showIgnore(alert, done)
        }, [ _('Ignore') ]);
    },

    /* Asks what the alert @p alert is to be ignored for. */
    showIgnore(alert, done) {
        const subject = alert.subject && alert.subject.kind !== 'none' ? alert.subject : null;
        const options = [];

        if (subject)
            options.push(E('option', { 'value': 'subject' }, [
                _('This type for %s').format(this.subjectText(subject))
            ]));
        options.push(E('option', { 'value': 'type' }, [ _('This type everywhere') ]));

        const choice = E('select', { 'class': 'cbi-input-select' }, options);

        ui.showModal(_('Ignore alerts'), [
            E('p', {}, [ _('Alerts of the type "%s" are no longer raised.')
                .format(this.typeLabel(alert.alert_type)) ]),
            choice,
            E('div', { 'class': 'right' }, [
                E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Cancel') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-positive',
                    'click': ui.createHandlerFn(this, 'handleIgnore', alert.alert_type,
                        choice, subject, done)
                }, [ _('Ignore') ])
            ])
        ]);
    },

    /* Adds an ignore rule for the type @p type, with the subject @p subject if @p choice says
     * so, and calls @p done. */
    handleIgnore(type, choice, subject, done) {
        const subjectArg = choice.value === 'subject' ? subject : undefined;

        return api.callIgnoreAdd(type, subjectArg).then(() => {
            ui.hideModal();
            return done();
        }).catch(e => {
            ui.hideModal();
            elements.notify(_('The ignore rule could not be added: %s').format(api.errorText(e)),
                'danger');
        });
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
            elements.notify(_('The alert could not be disregarded: %s').format(api.errorText(e)),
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

    /* Returns the cell of the subject @p subject of an alert: a link to the page of the device
     * for a device, else the text. */
    subjectCell(subject) {
        if (subject && subject.kind === 'mac')
            return elements.deviceLink(subject.mac, subject.mac);

        if (subject && subject.kind === 'port')
            return elements.portLink(subject.switch, subject.port, this.subjectText(subject));

        return this.subjectText(subject);
    },

    /* Returns the class that tints the row of the open alert @p alert by its severity. */
    rowClass(alert) {
        return 'marmot-row-' + alert.severity;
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
    },

    /* Returns the sections of the newest open alerts @p open and past alerts @p past (replies of
     * the call alerts) of one subject, with a link to the page of all alerts. @p readonly
     * disables the buttons, and @p done is called after one changed an alert. */
    sections(open, past, readonly, done) {
        const openColumns = [ 'severity', 'type', 'summary', 'details', 'since', 'duration',
            'count', 'state', 'actions' ];
        const pastColumns = [ 'severity', 'type', 'summary', 'details', 'first', 'duration',
            'count', 'state' ];
        const openTable = this.alertTable(openColumns);
        const pastTable = this.alertTable(pastColumns);

        this.fillAlerts(openTable, openColumns, open.alerts || [], _('None'), {
            actions: alert => E('span', {}, [
                this.disregardButton(alert, readonly, done),
                ' ',
                this.ignoreButton(alert, readonly, done)
            ]),
            rowClass: alert => this.rowClass(alert)
        });
        this.fillAlerts(pastTable, pastColumns, past.alerts || [], _('None'));

        return [
            E('div', { 'class': 'cbi-section' }, [ E('h4', {}, [ _('Open alerts') ]), openTable ]),
            E('div', { 'class': 'cbi-section' }, [ E('h4', {}, [ _('Past alerts') ]), pastTable ]),
            E('p', {}, [ E('a', { 'href': L.url('admin/services/marmot/alerts') },
                [ _('All alerts') ]) ])
        ];
    },

    /* Returns how long @p alert lasted, until now if it is open, or '-' for an event. */
    durationText(alert) {
        const end = alert.open ? Date.now() / 1000 : alert.resolved;

        return end ? format.formatDuration(end - alert.first) : '-';
    },

    /* Returns the columns of an alert table, by id, as [ title, cell function ]. The cells of the
     * column actions are made by @p extra.actions. */
    columnsOf(extra) {
        return {
            severity: [ _('Severity'), alert => this.severityLabel(alert) ],
            type: [ _('Type'), alert => this.typeLabel(alert.alert_type) ],
            subject: [ _('Subject'), alert => this.subjectCell(alert.subject) ],
            summary: [ _('Summary'), alert => format.orDash(alert.summary) ],
            details: [ _('Details'), alert => detailsOf(alert) ],
            first: [ _('First'), alert => format.formatTime(alert.first) ],
            // The same as first, under the title that a list of open alerts uses.
            since: [ _('Since'), alert => format.formatTime(alert.first) ],
            last: [ _('Last'), alert => format.formatTime(alert.last) ],
            when: [ _('When'), alert => format.formatTime(alert.resolved || alert.first) ],
            duration: [ _('Duration'), alert => this.durationText(alert) ],
            count: [ _('Count'), alert => String(alert.count || 1) ],
            state: [ _('State'), alert => this.stateBadge(alert) ],
            actions: [ '', alert => extra.actions(alert) ]
        };
    },

    /* Returns an empty table of alerts with the columns @p columns, a list of the ids of
     * columnsOf(). */
    alertTable(columns) {
        const defs = this.columnsOf({});

        return elements.makeTable(columns.map(id => defs[id][0]));
    },

    /* Fills the table @p table of alerts, made by alertTable() for @p columns, with the alerts
     * @p list, or shows @p empty. @p extra.actions(alert) makes the cells of the column actions,
     * @p extra.onclick(alert) makes a row a link, and @p extra.rowClass(alert) gives its class. */
    fillAlerts(table, columns, list, empty, extra) {
        extra = extra || {};

        const defs = this.columnsOf(extra);

        elements.fillTable(table, list.map(alert => ({
            cells: columns.map(id => defs[id][1](alert)),
            onclick: extra.onclick && (() => extra.onclick(alert)),
            class: extra.rowClass && extra.rowClass(alert)
        })), empty);
    }
});
