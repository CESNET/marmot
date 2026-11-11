'use strict';
'require view';
'require poll';
'require rpc';
'require ui';
'require marmot.common as common';

const PROBLEMS_SHOWN = 10;
const RECENT_SHOWN = 10;

/* The lengths of a mute that can be chosen, in minutes, where null mutes until it is lifted. */
const MUTE_CHOICES = [
    [ 15, _('15 minutes') ],
    [ 60, _('1 hour') ],
    [ 180, _('3 hours') ],
    [ 480, _('8 hours') ],
    [ 1440, _('24 hours') ],
    [ null, _('Until turned back on') ]
];

const callNotificationsMute = rpc.declare({
    object: 'marmot',
    method: 'notifications_mute',
    params: [ 'mute', 'minutes' ],
    reject: true
});

/* Returns when something last happened to @p alert: it closed, or it opened. */
function activityOf(alert) {
    return alert.resolved || alert.first;
}

/* Returns the cells of an alert, with its state and the time of its activity if @p past is set,
 * else with the time it opened. The text comes from the network, so it is only set as text. */
function alertCells(alert, past) {
    const cells = [
        common.severityLabel(alert),
        common.typeLabel(alert.alert_type),
        common.orDash(alert.summary),
        common.formatTime(past ? activityOf(alert) : alert.first)
    ];

    if (past)
        cells.push(common.stateText(alert));

    return cells;
}

/* Returns the periods in which the up log @p log (oldest first) of an interface says that it was
 * down, newest first, as { start, seconds }. The last period lasts until now if it is not over,
 * and then has no seconds. */
function outagesOf(log) {
    const outages = [];

    log.forEach((entry, i) => {
        if (entry.up)
            return;

        const next = log[i + 1];

        outages.push({ start: entry.since, seconds: next ? next.since - entry.since : null });
    });

    return outages.reverse();
}

/* Tells whether the module @p name is running. */
function moduleRunning(status, name) {
    return (status.modules || []).some(module =>
        module.name === name && module.enabled && module.state === 'running');
}

/* Returns the message of the module @p module, with the counters of the module flows. */
function moduleMessage(module) {
    const message = common.orDash(module.message);
    const counters = module.counters;

    if (module.name !== 'flows' || !module.enabled || !counters)
        return message;

    const text = _('%d records, %d dropped, %d malformed').format(counters.records || 0,
        counters.dropped || 0, counters.malformed || 0);

    return module.message ? '%s (%s)'.format(module.message, text) : text;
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
            ? Promise.all([ status, common.callAlerts('open', 0, PROBLEMS_SHOWN),
                common.callAlerts('resolved', 0, RECENT_SHOWN), common.callPorts(0, 1) ])
            : [ status, {}, {}, {} ]);
    },

    load() {
        return this.loadLists().then(([ status, open, recent, ports ]) =>
            this.loadTiles(status).then(tiles => [ status, open, recent, ports, tiles ]));
    },

    render([ status, open, recent, ports, tiles ]) {
        this.readonly = !L.hasViewPermission();
        this.notices = E('div');
        this.mute = E('div');
        this.tiles = E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:1em' });
        this.summary = E('table', { 'class': 'table' });
        this.problem_table = common.makeTable([ _('Severity'), _('Type'), _('Summary'),
            _('Since'), '' ]);
        this.problem_note = E('p');
        this.outage_table = common.makeTable([ _('Down since'), _('Duration') ]);
        this.outages = E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('WAN outages') ]),
            this.outage_table ]);
        this.recent_table = common.makeTable([ _('Severity'), _('Type'), _('Summary'), _('When'),
            _('State') ]);
        this.module_table = common.makeTable([ _('Module'), _('State'), _('Message') ]);

        const root = E('div', {}, [
            E('h2', {}, [ _('Marmot') ]),
            this.notices,
            this.tiles,
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Network') ]), this.summary ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Notifications') ]),
                this.mute ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Current problems') ]),
                this.problem_note, this.problem_table ]),
            this.outages,
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Recent activity') ]),
                this.recent_table ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Modules') ]),
                this.module_table ])
        ]);

        this.update(status, open, recent, ports);
        this.updateTiles(tiles);

        poll.add(() => this.refresh(), 10);
        // The series change once a minute.
        poll.add(() => this.loadTiles(this.status).then(t => this.updateTiles(t)), 60);

        return root;
    },

    /* Reads and shows what the daemon reports. */
    refresh() {
        return this.loadLists().then(([ s, o, r, p ]) => this.update(s, o, r, p));
    },

    /* Shows what the daemon reports, in the parts that change. */
    update(status, open, recent, ports) {
        const problems = open.alerts || [];

        this.status = status;
        this.updateNotices(status);
        this.updateMute(status);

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

        this.problem_note.replaceChildren(
            _('%d open.').format(open.total || 0), ' ',
            E('a', { 'href': L.url('admin/services/marmot/alerts') + '?state=open' },
                [ _('Alerts') ]));
        common.fillTable(this.problem_table,
            problems.slice(0, PROBLEMS_SHOWN).map(alert => ({
                cells: alertCells(alert, false).concat([
                    common.disregardButton(alert, this.readonly, () => this.refresh())
                ]),
                onclick: () => location.assign(L.url('admin/services/marmot/alerts') +
                    '?state=open')
            })), _('No current problems'));

        common.fillTable(this.recent_table,
            (recent.alerts || []).map(alert => alertCells(alert, true)),
            _('No activity yet'));

        const wan_name = ((status.config || {}).wan_interface) || 'wan';
        const wan = (ports.interfaces || []).find(item => item.network === wan_name);

        this.outages.style.display = wan ? '' : 'none';
        if (wan)
            common.fillTable(this.outage_table,
                outagesOf(wan.up || []).slice(0, 10).map(outage => [
                    common.formatTime(outage.start),
                    outage.seconds === null ? _('still down') : '%t'.format(outage.seconds)
                ]), _('No outages'));
        common.fillTable(this.module_table, (status.modules || []).map(module => [
            common.orDash(module.name),
            module.enabled ? common.orDash(module.state) : _('disabled'),
            moduleMessage(module)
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

    /* Shows whether the notifications are muted, with the control that changes it. The control is
     * built again only when the mute changes, so that a poll keeps the choice of the user. */
    updateMute(status) {
        const key = status.version ? JSON.stringify(status.mute || null) : 'none';

        if (key === this.mute_key)
            return;
        this.mute_key = key;

        if (!status.version) {
            this.mute.replaceChildren('-');
            return;
        }

        const mute = status.mute;

        if (mute) {
            this.mute.replaceChildren(E('p', {}, [
                mute.until ? _('Muted until %s.').format(common.formatTime(mute.until))
                    : _('Muted until turned back on.'), ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-action',
                    'disabled': this.readonly ? true : null,
                    'click': ui.createHandlerFn(this, 'handleMute', false, undefined)
                }, [ _('Unmute') ])
            ]));
            return;
        }

        const choice = E('select', { 'class': 'cbi-input-select' }, MUTE_CHOICES.map(
            ([ minutes, label ]) => E('option', { 'value': minutes || '' }, [ label ])));

        this.mute.replaceChildren(E('p', {}, [
            _('Notifications are sent. The alerts are always recorded and logged.'), ' ',
            choice, ' ',
            E('button', {
                'class': 'cbi-button cbi-button-neutral',
                'disabled': this.readonly ? true : null,
                'click': ui.createHandlerFn(this, () =>
                    this.handleMute(true, choice.value ? +choice.value : undefined))
            }, [ _('Mute') ])
        ]));
    },

    /* Mutes the notifications for @p minutes, or until they are turned back on without, or lifts
     * the mute if @p mute is false. */
    handleMute(mute, minutes) {
        return callNotificationsMute(mute, minutes)
            .then(() => this.loadLists())
            .then(([ s, o, r, p ]) => this.update(s, o, r, p))
            .catch(e => common.notify(_('The mute could not be changed: %s')
                .format(e.message || e), 'danger'));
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
