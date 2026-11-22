'use strict';
'require view';
'require poll';
'require ui';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.chart as chart';
'require marmot.config.modules as modules';
'require marmot.elements as elements';
'require marmot.format as format';

const PROBLEMS_SHOWN = 10;
const RECENT_SHOWN = 10;

/* The columns of the tables of the current problems and of the recent activity. */
const PROBLEM_COLUMNS = [ 'severity', 'type', 'summary', 'since', 'duration', 'actions' ];
const RECENT_COLUMNS = [ 'severity', 'type', 'summary', 'when', 'duration', 'state' ];

/* The lengths of a mute that can be chosen, in minutes, where null mutes until it is lifted. */
const MUTE_CHOICES = [
    [ 15, _('15 minutes') ],
    [ 60, _('1 hour') ],
    [ 180, _('3 hours') ],
    [ 480, _('8 hours') ],
    [ 1440, _('24 hours') ],
    [ null, _('Until turned back on') ]
];

/* Tells whether the module @p name is running. */
function moduleRunning(status, name) {
    return (status.modules || []).some(module =>
        module.name === name && module.enabled && module.state === 'running');
}

/* Returns the message of the module @p module, with the counters of the module flows. */
function moduleMessage(module) {
    const message = format.orDash(module.message);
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
            jobs.push(api.listSeries('system').then(list => {
                if (list === null)
                    return;
                tiles.system = {};
                return Promise.all([ 'cpu', 'mem', 'temp' ].filter(id =>
                    list.some(series => series.id === id)).map(id =>
                        api.getSeries('system', id, 3600, 60).then(series => {
                            tiles.system[id] = series ? series.points : [];
                        })));
            }));

        if (moduleRunning(status, 'traffic'))
            jobs.push(api.listSeries('traffic').then(list => {
                if (list === null)
                    return;
                const sums = {};

                for (const series of list) {
                    const mac = series.id.split('/')[0];

                    if (series.last)
                        sums[mac] = (sums[mac] || 0) + series.last;
                }

                const top = Object.keys(sums).sort((a, b) => sums[b] - sums[a]).slice(0, 5);

                return Promise.all(top.map(mac =>
                    L.resolveDefault(api.callDevice(mac), {}))).then(devices => {
                    tiles.talkers = top.map((mac, i) => ({
                        mac,
                        name: devices[i].name || mac,
                        rate: sums[mac]
                    }));
                });
            }));

        if (moduleRunning(status, 'wifi'))
            jobs.push(api.listSeries('wifi').then(list => {
                tiles.wifi = list === null ? null : list.filter(series =>
                    series.id.endsWith('/busy') && series.last !== undefined);
            }));

        return Promise.all(jobs).then(() => tiles);
    },

    /* Reads what the daemon reports. Without the daemon the status is empty and so are the
     * lists. */
    load() {
        return L.resolveDefault(api.callStatus(), {}).then(status => status.version
            ? Promise.all([ status,
                L.resolveDefault(api.callAlerts('open', 0, PROBLEMS_SHOWN), {}),
                L.resolveDefault(api.callAlerts('resolved', 0, RECENT_SHOWN), {}) ])
            : [ status, {}, {} ]);
    },

    render(data) {
        this.readonly = !L.hasViewPermission();
        this.notices = E('div');
        this.mute = E('div');
        this.tiles = E('div', { 'class': 'marmot-tiles' });
        this.status_line = E('p');
        this.problem_table = alerts.alertTable(PROBLEM_COLUMNS);
        this.problem_note = E('p');
        this.recent_table = alerts.alertTable(RECENT_COLUMNS);
        this.module_table = elements.makeTable([ _('Module'), _('State'), _('Message') ]);

        const root = E('div', {}, [
            E('h2', {}, [ _('Marmot') ]),
            this.status_line,
            this.notices,
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Notifications') ]),
                this.mute ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Current problems') ]),
                this.problem_note, this.problem_table ]),
            this.tiles,
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Recent activity') ]),
                this.recent_table ]),
            E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Modules') ]),
                this.module_table ])
        ]);

        this.update(data);

        poll.add(() => this.load().then(next => this.update(next)), 10);
        // The series change once a minute.
        const refreshTiles = () => this.loadTiles(this.status).then(t => this.updateTiles(t));

        refreshTiles();
        poll.add(refreshTiles, 60);

        return root;
    },

    /* Shows what the daemon reports, in the parts that change. */
    update([ status, open, recent ]) {
        const problems = open.alerts || [];

        this.status = status;
        this.updateNotices(status);
        this.updateMute(status);

        const counters = status.counters || {};
        const time = status.time || {};

        this.status_line.replaceChildren(
            _('Devices: %s online of %d').format(format.orDash(counters.devices_online),
                counters.devices || 0),
            counters.device_limit ? ' ' + _('(limit %d)').format(counters.device_limit) : '',
            ' \u00b7 ',
            _('Clock:'), ' ', elements.clockBadge(time.state));

        this.problem_note.replaceChildren(
            _('%d open.').format(open.total || 0), ' ',
            E('a', { 'href': L.url('admin/services/marmot/alerts') },
                [ _('Alerts') ]));
        alerts.fillAlerts(this.problem_table, PROBLEM_COLUMNS,
            problems.slice(0, PROBLEMS_SHOWN), _('No current problems'), {
                actions: alert => alerts.disregardButton(alert, this.readonly,
                    () => this.load().then(data => this.update(data))),
                onclick: () => location.assign(L.url('admin/services/marmot/alerts')),
                rowClass: alert => alerts.rowClass(alert)
            });

        alerts.fillAlerts(this.recent_table, RECENT_COLUMNS, recent.alerts || [],
            _('No activity yet'));

        elements.fillTable(this.module_table, (status.modules || []).map(module => [
            module.name ? modules.title(module.name) : '-',
            elements.moduleBadge(module),
            moduleMessage(module)
        ]), _('No modules'));
    },

    /* Returns a tile with the title @p title and the nodes @p content. */
    tile(title, content) {
        return E('div', { 'class': 'cbi-section marmot-tile' }, [
            E('h3', {}, [ title ]),
            E('div', {}, content)
        ]);
    },

    /* Returns a tile with the last value of a system series and its sparkline of an hour. */
    seriesTile(title, points, show) {
        const last = points.length ? points[points.length - 1][1] : null;

        return this.tile(title, [
            E('strong', { 'class': 'marmot-tile-value' }, [ last === null ? '-' : show(last) ]),
            ' ',
            chart.sparkline(points)
        ]);
    },

    /* Shows the tiles of the modules that answer. */
    updateTiles(tiles) {
        const shown = [];

        if (tiles.talkers)
            shown.push(this.tile(_('Top talkers'), [ tiles.talkers.length
                ? E('table', { 'class': 'table' }, tiles.talkers.map(talker =>
                    E('tr', { 'class': 'tr' }, [
                        E('td', { 'class': 'td' }, [
                            elements.deviceLink(talker.mac, talker.name)
                        ]),
                        E('td', { 'class': 'td right' }, [ format.formatRate(talker.rate) ])
                    ])))
                : E('em', {}, [ _('No traffic yet') ]) ]));

        if (tiles.system) {
            const system = tiles.system;

            if (system.cpu)
                shown.push(this.seriesTile(_('CPU'), system.cpu, format.formatPercent));
            if (system.mem)
                shown.push(this.seriesTile(_('Memory'), system.mem, format.formatPercent));
            if (system.temp)
                shown.push(this.seriesTile(_('Temperature'), system.temp,
                    v => '%.1f °C'.format(v)));
        }

        if (tiles.wifi && tiles.wifi.length)
            shown.push(this.tile(_('Wi-Fi channel load'), [
                E('table', { 'class': 'table' }, tiles.wifi.map(radio =>
                    E('tr', { 'class': 'tr' }, [
                        E('td', { 'class': 'td' }, [ radio.id.split('/')[0] ]),
                        E('td', { 'class': 'td right' }, [ format.formatPercent(radio.last) ])
                    ])))
            ]));

        this.tiles.replaceChildren(...shown);
    },

    /* Shows whether the notifications are muted, with the control that changes it. The control is
     * built again only when the mute changes, so that a poll keeps the choice of the user. */
    updateMute(status) {
        // The daemon reads the channels once the storage is ready, so they are unknown before.
        const known = status.version && (status.storage || {}).state !== 'waiting';
        const channels = (status.channels || []).some(channel => channel.enabled);
        const key = known ? JSON.stringify([ channels, status.mute || null ]) : 'none';

        if (key === this.mute_key)
            return;
        this.mute_key = key;

        if (!known) {
            this.mute.replaceChildren('-');
            return;
        }

        if (!channels) {
            this.mute.replaceChildren(E('p', {}, [
                _('No notification channel is enabled. The alerts are recorded and logged. A ' +
                    'channel is added or enabled under Configuration \u2192 Notifications.')
            ]));
            return;
        }

        const mute = status.mute;

        if (mute) {
            this.mute.replaceChildren(E('p', {}, [
                mute.until ? _('Muted until %s.').format(format.formatTime(mute.until))
                    : _('Muted until turned back on.'), ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-action',
                    'disabled': this.readonly ? true : null,
                    'click': ui.createHandlerFn(this, 'handleMute', false, undefined)
                }, [ _('Unmute') ])
            ]));
            return;
        }

        const choice = E('select', {
            'class': 'cbi-input-select',
            'disabled': this.readonly ? true : null
        }, MUTE_CHOICES.map(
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
        return api.callNotificationsMute(mute, minutes)
            .then(() => this.load())
            .then(data => this.update(data))
            .catch(e => elements.notify(_('The mute could not be changed: %s')
                .format(api.errorText(e)), 'danger'));
    },

    /* Shows the warnings of the daemon. */
    updateNotices(status) {
        const notices = [];

        if (!status.version)
            notices.push(E('div', { 'class': 'alert-message warning' }, [
                _('Marmot is unavailable.')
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
