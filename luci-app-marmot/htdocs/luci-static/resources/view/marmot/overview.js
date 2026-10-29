'use strict';
'require view';
'require rpc';
'require poll';
'require marmot.common as common';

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

/* Tells whether the module @p name is running. */
function moduleRunning(status, name) {
    return (status.modules || []).some(module =>
        module.name === name && module.enabled && module.state === 'running');
}

return view.extend({
    /* Reads what the running modules measure, for the tiles. A tile is null when its module does
     * not answer. */
    loadTiles(status) {
        const tiles = { system: null, talkers: null, wifi: null };
        const jobs = [];

        if (moduleRunning(status, 'system'))
            jobs.push(common.listSeries('system').then(list => {
                if (list === null)
                    return;
                tiles.system = {};
                return Promise.all([ 'cpu', 'mem', 'temp' ].filter(id =>
                    list.some(series => series.id === id)).map(id =>
                        common.getSeries('system', id, 3600, 60).then(series => {
                            tiles.system[id] = series ? series.points : [];
                        })));
            }));

        if (moduleRunning(status, 'traffic'))
            jobs.push(common.listSeries('traffic').then(list => {
                if (list === null)
                    return;
                const sums = {};

                for (const series of list) {
                    const mac = series.id.split('/')[0];

                    if (series.last)
                        sums[mac] = (sums[mac] || 0) + series.last;
                }

                const top = Object.keys(sums).sort((a, b) => sums[b] - sums[a]).slice(0, 5);

                return Promise.all(top.map(mac => common.callDevice(mac))).then(devices => {
                    tiles.talkers = top.map((mac, i) => ({
                        name: devices[i].name || mac,
                        rate: sums[mac]
                    }));
                });
            }));

        if (moduleRunning(status, 'wifi'))
            jobs.push(common.listSeries('wifi').then(list => {
                tiles.wifi = list === null ? null : list.filter(series =>
                    series.id.endsWith('/busy') && series.last !== undefined);
            }));

        return Promise.all(jobs).then(() => tiles);
    },

    /* Reads what the daemon reports. Without the daemon the lists are empty. */
    loadLists() {
        return common.callStatus().then(status => status.version
            ? Promise.all([ status, callAlerts('open', 50), callAlerts('all', 10) ])
            : [ status, [], [] ]);
    },

    load() {
        return this.loadLists().then(([ status, open, recent ]) =>
            this.loadTiles(status).then(tiles => [ status, open, recent, tiles ]));
    },

    render([ status, open, recent, tiles ]) {
        this.notices = E('div');
        this.tiles = E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:1em' });
        this.summary = E('table', { 'class': 'table' });
        this.open_table = common.makeTable([ _('Severity'), _('Type'), _('Summary'), _('Since') ]);
        this.recent_table = common.makeTable([ _('Severity'), _('Type'), _('Summary'), _('Since'),
            _('State') ]);
        this.module_table = common.makeTable([ _('Module'), _('State'), _('Message') ]);

        const root = E('div', {}, [
            E('h2', {}, [ _('Marmot') ]),
            this.notices,
            this.tiles,
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Network') ]), this.summary ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Open alerts') ]),
                this.open_table ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Recent alerts') ]),
                this.recent_table ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Modules') ]),
                this.module_table ])
        ]);

        this.update(status, open, recent);
        this.updateTiles(tiles);

        poll.add(() => this.loadLists().then(([ s, o, r ]) => this.update(s, o, r)), 10);
        // The series change once a minute.
        poll.add(() => this.loadTiles(this.status).then(t => this.updateTiles(t)), 60);

        return root;
    },

    /* Shows what the daemon reports, in the parts that change. */
    update(status, open, recent) {
        this.status = status;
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

    /* Returns a tile with the title @p title and the nodes @p content. */
    tile(title, content) {
        return E('div', { 'class': 'cbi-section', 'style': 'flex:1 1 14em;margin:0' }, [
            E('h3', {}, [ title ]),
            E('div', {}, content)
        ]);
    },

    /* Returns a tile with the last value of a system series and its sparkline of an hour. */
    seriesTile(title, points, format) {
        const last = points.length ? points[points.length - 1][1] : null;

        return this.tile(title, [
            E('strong', { 'style': 'font-size:150%' }, [ last === null ? '-' : format(last) ]),
            ' ',
            common.sparkline(points)
        ]);
    },

    /* Shows the tiles of the modules that answer. */
    updateTiles(tiles) {
        const shown = [];

        if (tiles.system) {
            const system = tiles.system;

            if (system.cpu)
                shown.push(this.seriesTile(_('CPU'), system.cpu, common.formatPercent));
            if (system.mem)
                shown.push(this.seriesTile(_('Memory'), system.mem, common.formatPercent));
            if (system.temp)
                shown.push(this.seriesTile(_('Temperature'), system.temp,
                    v => '%.1f °C'.format(v)));
        }

        if (tiles.talkers)
            shown.push(this.tile(_('Top talkers'), [ tiles.talkers.length
                ? E('table', { 'class': 'table' }, tiles.talkers.map(talker =>
                    E('tr', { 'class': 'tr' }, [
                        E('td', { 'class': 'td' }, [ talker.name ]),
                        E('td', { 'class': 'td right' }, [ common.formatRate(talker.rate) ])
                    ])))
                : E('em', {}, [ _('No traffic yet') ]) ]));

        if (tiles.wifi && tiles.wifi.length)
            shown.push(this.tile(_('Wi-Fi channel load'), [
                E('table', { 'class': 'table' }, tiles.wifi.map(radio =>
                    E('tr', { 'class': 'tr' }, [
                        E('td', { 'class': 'td' }, [ radio.id.split('/')[0] ]),
                        E('td', { 'class': 'td right' }, [ common.formatPercent(radio.last) ])
                    ])))
            ]));

        this.tiles.replaceChildren(...shown);
    },

    /* Shows the warnings of the daemon. */
    updateNotices(status) {
        const notices = [];

        if (!status.version)
            notices.push(E('div', { 'class': 'alert-message warning' }, [
                _('marmotd is not running.')
            ]));

        // Time that is not synchronized and storage that is unavailable are in the warnings.
        const system = (status.modules || []).find(module => module.name === 'system');

        if (system && system.state === 'running' && system.message === 'flash almost full')
            notices.push(E('div', { 'class': 'alert-message warning' }, [
                _('The flash storage is almost full.')
            ]));

        for (const warning of status.warnings || [])
            notices.push(E('div', { 'class': 'alert-message warning' }, [ warning ]));

        this.notices.replaceChildren(...notices);
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
