'use strict';
'require view';
'require poll';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.chart as chart';
'require marmot.elements as elements';
'require marmot.format as format';

/* The periods of the charts of the traffic, in seconds, with their titles. */
const PERIODS = [
    [ 3600, _('Traffic of the last hour') ],
    [ 86400, _('Traffic of the last 24 hours') ]
];

/* Returns a section of the detail with the title @p title. */
function section(title, content) {
    return E('div', { 'class': 'cbi-section' }, [ E('h4', {}, [ title ]), content ]);
}

/* Returns the state of the link of @p port as a badge. */
function linkBadge(port) {
    if (!port.link_now)
        return elements.badge('muted', _('unknown'));

    return port.link_now.carrier ? elements.badge('ok', _('up'))
        : elements.badge('danger', _('down'));
}

/* Returns the speed of @p port as text. */
function speedText(port) {
    const speed = port.link_now && port.link_now.carrier ? port.link_now.speed_mbps : 0;

    return speed ? _('%d Mbit/s').format(speed) : '-';
}

/* Returns the devices @p devices on a port as links to their pages. */
function deviceLinks(devices) {
    const cell = [];

    for (const device of devices) {
        if (cell.length > 0)
            cell.push(', ');
        cell.push(elements.deviceLink(device.mac, device.name || device.mac));
    }

    return cell.length > 0 ? E('span', {}, cell) : '-';
}

/* Returns the text of the link @p link, such as "up, 1000 Mbit/s full". */
function linkIntervalText(link) {
    if (!link.carrier)
        return _('down');

    const speed = link.speed_mbps ? _('%d Mbit/s').format(link.speed_mbps) : '';
    const duplex = link.duplex && link.duplex !== 'unknown' ? link.duplex : '';

    return [ _('up'), [ speed, duplex ].filter(Boolean).join(' ') ].filter(Boolean).join(', ');
}

/* Returns a table of the link changes @p entries, newest first. */
function linkTable(entries) {
    const table = elements.makeTable([ _('Link'), _('Speed'), _('Duplex'), _('Since') ]);

    elements.fillTable(table, entries.map(entry => [
        entry.carrier ? _('up') : _('down'),
        entry.speed_mbps ? _('%d Mbit/s').format(entry.speed_mbps) : '-',
        format.orDash(entry.duplex),
        format.formatTime(entry.since)
    ]), _('None'));

    return table;
}

/* Returns a table of the alerts of the port @p port, which are its open alerts among @p open and
 * the others among the newest alerts @p recent. */
function alertTable(open, recent, port) {
    const mine = open.concat(recent.filter(alert => !alert.open)).filter(alert => {
        const subject = alert.subject || {};

        return subject.kind === 'port' && (subject.switch || '') === (port.switch || '') &&
            subject.port === port.port;
    });

    const columns = [ 'type', 'summary', 'since', 'duration', 'state' ];
    const table = alerts.alertTable(columns);

    alerts.fillAlerts(table, columns, mine, _('None'));

    return table;
}

return view.extend({
    /* Reads the port of the page address and its alerts. The last item is why there is no port:
     * missing if the daemon answers, else unavailable. */
    async load() {
        const query = new URLSearchParams(location.search);

        this.switchId = query.get('switch') || '';
        this.port = query.get('port') || '';

        await chart.load();

        try {
            const [ reply, open, recent ] = await Promise.all([
                api.callPorts(0, 1, this.switchId || undefined, this.port),
                L.resolveDefault(api.callAlerts('open', 0, 100), {}),
                L.resolveDefault(api.callAlerts('all', 0, 100), {})
            ]);

            if ((reply.ports || []).length === 0)
                return [ null, {}, {}, 'missing' ];

            return [ reply.ports[0], open, recent ];
        } catch {
            const status = await L.resolveDefault(api.callStatus(), {});

            return [ null, {}, {}, status.version ? 'missing' : 'unavailable' ];
        }
    },

    render(data) {
        this.title = E('h2');
        this.notice = E('div');
        this.body = E('div');

        this.update(data);

        poll.add(() => this.load().then(next => this.update(next)), 10);
        // The series change once a minute.
        poll.add(() => this.updateTraffic(), 60);

        return E('div', {}, [
            E('p', {}, [ E('a', { 'href': L.url('admin/services/marmot/ports') },
                [ '← ' + _('Ports') ]) ]),
            this.title,
            this.notice,
            this.body
        ]);
    },

    /* Shows the port @p port with its alerts @p open and @p recent, or why there is none. The
     * charts are made once, with the first port. */
    update([ port, open, recent, problem ]) {
        this.notice.replaceChildren(problem === 'unavailable'
            ? E('div', { 'class': 'alert-message warning' }, [ _('Marmot is unavailable.') ])
            : '');

        if (problem === 'missing') {
            this.built = false;
            this.title.textContent = '';
            this.body.replaceChildren(E('p', {}, [ _('No such port') ]));
            return;
        }

        // The next poll tries again, and what is shown stays.
        if (problem)
            return;

        if (!this.built)
            this.build();

        this.title.textContent = port.switch
            ? _('Port %s of switch %s').format(port.port, port.switch)
            : _('Port %s').format(port.port);

        const now = Date.now() / 1000;
        const log = port.link || [];
        const first = Math.min(now - 60, ...log.map(entry => entry.since));

        this.details.replaceChildren(this.detailTable(port));
        this.changes.replaceChildren(section(_('Link changes'),
            linkTable(log.slice().reverse())));
        this.alerts.replaceChildren(section(_('Alerts of this port'),
            alertTable(open.alerts || [], recent.alerts || [], port)));
        this.timeline.setData([ { label: _('Link'), intervals: chart.intervals(log,
            entry => entry.carrier ? 'ok' : 'danger', linkIntervalText,
            port.link_now !== undefined, port.last_seen || 0, now) } ], first, now);
    },

    /* Makes the parts that update() does not draw again, the charts. */
    build() {
        this.details = E('div');
        this.timeline = chart.timeline();
        this.changes = E('div');
        this.alerts = E('div');
        this.traffic = PERIODS.map(([ , title ]) => {
            const traffic = chart.trafficChart(null, null);
            const el = section(title, traffic.el);

            el.hidden = true;

            return { traffic, el };
        });

        this.body.replaceChildren(
            this.details,
            section(_('Link'), this.timeline.el),
            this.changes,
            ...this.traffic.map(item => item.el),
            this.alerts);
        this.built = true;

        this.updateTraffic();
    },

    /* Shows the traffic series of the periods in the charts. The router ports are series of the
     * module links, the ones of a switch of snmp. */
    updateTraffic() {
        if (!this.built)
            return Promise.resolve();

        const module = this.switchId ? 'snmp' : 'links';
        const id = this.switchId ? this.switchId + '/' + this.port : this.port;

        return Promise.all(PERIODS.map(([ period ], i) => Promise.all([
            api.getSeries(module, id + '/rx', period, 120),
            api.getSeries(module, id + '/tx', period, 120)
        ]).then(([ rx, tx ]) => {
            this.traffic[i].el.hidden = !(rx || tx);
            this.traffic[i].traffic.update(rx, tx);
        })));
    },

    /* Returns the table of the state of the port @p port. */
    detailTable(port) {
        const counters = port.counters || {};
        const rows = [
            [ _('Link'), linkBadge(port) ],
            [ _('Speed'), speedText(port) ],
            [ _('Duplex'), format.orDash(port.link_now ? port.link_now.duplex : '') ],
            [ _('Errors'), '%d / %d'.format(counters.rx_errors || 0, counters.tx_errors || 0) ],
            [ _('Devices'), deviceLinks(port.devices || []) ]
        ];

        if (port.switch)
            rows.push([ _('Neighbor'), format.orDash(port.neighbor) ]);

        return E('table', { 'class': 'table' }, rows.map(([ title, value ]) =>
            E('tr', { 'class': 'tr' }, [
                E('td', { 'class': 'td left', 'width': '33%' }, [ title ]),
                E('td', { 'class': 'td left' }, [ value ])
            ])));
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
