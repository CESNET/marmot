'use strict';
'require view';
'require rpc';
'require poll';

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

/* Returns @p value, or '-' if it is missing. */
function orDash(value) {
    return value === undefined || value === null || value === '' ? '-' : value;
}

/* Formats the epoch seconds @p seconds as a date and time of the browser. */
function formatTime(seconds) {
    return seconds ? new Date(seconds * 1000).toLocaleString() : '-';
}

/* Returns the alert type as words, such as "new device". */
function typeName(type) {
    return String(type || '').replace(/_/g, ' ');
}

/* Returns a table with the header cells @p titles, for the rows to be added to. */
function makeTable(titles) {
    return E('table', { 'class': 'table' }, [
        E('tr', { 'class': 'tr table-titles' },
            titles.map(title => E('th', { 'class': 'th' }, [ title ])))
    ]);
}

/* Replaces the rows of @p table with @p rows, which are arrays of cells, or shows @p empty.
 * Every cell is passed to E() inside an array, so a string becomes a text node and network
 * text is never read as markup. */
function fillTable(table, rows, empty) {
    while (table.rows.length > 1)
        table.deleteRow(1);

    if (rows.length === 0) {
        table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
            E('td', { 'class': 'td', 'colspan': table.rows[0].cells.length }, [
                E('em', {}, [ empty ])
            ])
        ]));
        return;
    }

    for (const cells of rows)
        table.appendChild(E('tr', { 'class': 'tr' },
            cells.map(cell => E('td', { 'class': 'td' }, [ cell ]))));
}

/* Returns the cells of an alert. The text comes from the network, so it is only set as text. */
function alertCells(alert, withState) {
    const cells = [
        E('span', { 'class': 'label' }, [ orDash(alert.severity) ]),
        typeName(alert.alert_type),
        orDash(alert.summary),
        formatTime(alert.first)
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
        this.open_table = makeTable([ _('Severity'), _('Type'), _('Summary'), _('Since') ]);
        this.recent_table = makeTable([ _('Severity'), _('Type'), _('Summary'), _('Since'),
            _('State') ]);
        this.module_table = makeTable([ _('Module'), _('State'), _('Message') ]);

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
            [ _('Clock'), time.state === 'synced' ? _('synchronized') : orDash(time.state) ]
        ];
        while (this.summary.rows.length > 0)
            this.summary.deleteRow(0);
        for (const [ name, value ] of rows)
            this.summary.appendChild(E('tr', { 'class': 'tr' }, [
                E('td', { 'class': 'td left', 'width': '33%' }, [ name ]),
                E('td', { 'class': 'td left' }, [ value ])
            ]));

        fillTable(this.open_table, open.map(alert => alertCells(alert, false)),
            _('No open alerts'));
        fillTable(this.recent_table, recent.map(alert => alertCells(alert, true)),
            _('No alerts yet'));
        fillTable(this.module_table, (status.modules || []).map(module => [
            orDash(module.name),
            module.enabled ? orDash(module.state) : _('disabled'),
            orDash(module.message)
        ]), _('No modules'));
    },

    /* Shows the learning notice and the warnings of the daemon. */
    updateNotices(status) {
        const notices = [];

        if (!status.version)
            notices.push(E('div', { 'class': 'alert-message warning' }, [
                _('marmotd is not running.')
            ]));

        if (status.learning)
            notices.push(E('div', { 'class': 'alert-message info' }, [
                status.learning_until
                    ? _('Learning the network until %s. Devices found until then are recorded without notifications.')
                        .format(formatTime(status.learning_until))
                    : _('Learning the network. Devices found now are recorded without notifications.')
            ]));

        for (const warning of status.warnings || [])
            notices.push(E('div', { 'class': 'alert-message warning' }, [ warning ]));

        this.notices.replaceChildren(...notices);
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
