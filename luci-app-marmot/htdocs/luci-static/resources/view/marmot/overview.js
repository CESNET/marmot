'use strict';
'require view';
'require rpc';
'require poll';
'require marmot.common as common';

const callStatus = rpc.declare({
    object: 'marmot',
    method: 'status',
    expect: { '': {} }
});

const callAlerts = rpc.declare({
    object: 'marmot',
    method: 'alerts',
    params: [ 'state', 'limit' ],
    expect: { alerts: [] }
});

/* Returns the alert type as words, such as "new device". */
function typeName(type) {
    return String(type || '').replace(/_/g, ' ');
}

/* Returns the cells of an alert. The text comes from the network, so it is only set as text. */
function alertCells(alert, withState) {
    const cells = [
        E('span', { 'class': 'label' }, [ common.orDash(alert.severity) ]),
        typeName(alert.alert_type),
        common.orDash(alert.summary),
        common.formatTime(alert.first)
    ];

    if (withState)
        cells.push(alert.open ? _('open') : (alert.resolved ? _('resolved') : _('event')));

    return cells;
}

return view.extend({
    /* Reads what the daemon reports. Without the daemon the lists are empty. */
    load() {
        return callStatus().then(status => status.version
            ? Promise.all([ status, callAlerts('open', 50), callAlerts('all', 10) ])
            : [ status, [], [] ]);
    },

    render([ status, open, recent ]) {
        this.notices = E('div');
        this.summary = E('table', { 'class': 'table' });
        this.open_table = common.makeTable([ _('Severity'), _('Type'), _('Summary'), _('Since') ]);
        this.recent_table = common.makeTable([ _('Severity'), _('Type'), _('Summary'), _('Since'),
            _('State') ]);
        this.module_table = common.makeTable([ _('Module'), _('State'), _('Message') ]);

        const root = E('div', {}, [
            E('h2', {}, [ _('Marmot') ]),
            this.notices,
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Network') ]), this.summary ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Open alerts') ]),
                this.open_table ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Recent alerts') ]),
                this.recent_table ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Modules') ]),
                this.module_table ])
        ]);

        this.update(status, open, recent);

        poll.add(() => this.load().then(([ s, o, r ]) => this.update(s, o, r)), 10);

        return root;
    },

    /* Shows what the daemon reports, in the parts that change. */
    update(status, open, recent) {
        this.updateNotices(status);

        const counters = status.counters || {};
        const time = status.time || {};
        const rows = [
            [ _('Devices'), _('%d of %d').format(counters.devices || 0, counters.device_limit || 0) ],
            [ _('Open alerts'), String(counters.open_alerts || 0) ],
            [ _('Clock'), time.state === 'synced' ? _('synchronized') : common.orDash(time.state) ]
        ];
        while (this.summary.rows.length > 0)
            this.summary.deleteRow(0);
        for (const [ name, value ] of rows)
            this.summary.appendChild(E('tr', { 'class': 'tr' }, [
                E('td', { 'class': 'td left', 'width': '33%' }, [ name ]),
                E('td', { 'class': 'td left' }, [ value ])
            ]));

        common.fillTable(this.open_table, open.map(alert => alertCells(alert, false)),
            _('No open alerts'));
        common.fillTable(this.recent_table, recent.map(alert => alertCells(alert, true)),
            _('No alerts yet'));
        common.fillTable(this.module_table, (status.modules || []).map(module => [
            common.orDash(module.name),
            module.enabled ? common.orDash(module.state) : _('disabled'),
            common.orDash(module.message)
        ]), _('No modules'));
    },

    /* Shows the warnings of the daemon. */
    updateNotices(status) {
        const notices = [];

        if (!status.version)
            notices.push(E('div', { 'class': 'alert-message warning' }, [
                _('marmotd is not running.')
            ]));

        for (const warning of status.warnings || [])
            notices.push(E('div', { 'class': 'alert-message warning' }, [ warning ]));

        this.notices.replaceChildren(...notices);
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
